---
id: binary-pwn-sandbox-escape-python-runner-fixed-script-race-overwrite
title: 在线 Python 执行器固定 run.py 文件名 + 先写后执行：多请求竞态用 open 覆盖待执行脚本，让子进程执行无审计钩子的任意代码
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: python-runner-fixed-script-filename-race-overwrite
tags:
- python
- pyjail
- sandbox-escape
- race-condition
- toctou
- code-runner
- audit-hook
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:54:20+08:00'
  notes: 已通读原文并核对：固定run.py写入subprocess.run后os.remove、open事件名长4不在黑名单故写文件放行、100线程并发制造写-读交错、恶意脚本覆盖后无addaudithook,步骤与原文方法二及竞态脚本一致；卡片已按未端到端复跑标注confidence medium,合理；与unidecode卡互补(注入点vs文件竞态)；无比赛名/source/版本声明；dedup无同链卡
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-python-runner-fixed-script-race-overwrite/
draft: false
kb_aliases:
- run.py 竞态
- 固定临时文件名竞态
- 执行前覆盖脚本
- 沙箱文件写竞态
- open 事件绕过
- 代码运行器 TOCTOU
---

## 一句话结论

在线 Python 执行器把每次请求的 `审计钩子代码 + 用户代码` 写入**固定文件名** `run.py`，再 `subprocess.run(['python', 'run.py'])` 执行；文件名可预测且与用户代码同目录可写，而被执行的用户代码仍能 `open('run.py','wb').write(...)`（`open` 事件在该题的审计规则下放行），于是多线程持续并发提交，让一个请求的恶意覆盖落在另一个请求"服务端写完脚本、子进程尚未读取"的时间窗内——受害子进程直接执行被整体替换的脚本，连审计钩子一起被覆盖掉，等于无沙箱执行任意命令。

## 原理

- **固定文件名 + 先写后执行**：服务端逻辑是 `open("run.py","w").write(钩子代码 + 用户代码)` → `subprocess.run(['python','run.py'])` → `os.remove('run.py')`。路径固定、无随机名、无 `O_EXCL`、无锁、无独占目录，所有并发请求共享同一文件。
- **写住读之间的窗口**：服务端写完后，子进程要经历 fork/exec 与 CPython 启动（site 初始化等）才打开脚本读取；这段时间里文件内容可被同目录的任何进程改写。谁能写？就是正在运行的"用户代码"——它在被执行的子进程里以同一用户身份运行，当前工作目录相同。
- **覆盖即去掉钩子**：审计钩子代码是服务端拼在脚本开头的；攻击者把整个 `run.py` 覆盖成自己的脚本后，受害子进程读到的新内容里没有任何 `addaudithook`，后续 `os.popen(...)`、读文件等操作不再触发审计事件。当前攻击者自己的进程已经解析过旧脚本，覆盖对它无影响；真正被执行的是**别的请求**稍后启动的子进程。
- **审计事件是否拦得住**：该题钩子限制事件名长度 `len(event_name) > 4` 与黑名单（popen/input/eval/exec/compile/memoryview）。`open` 事件名长度恰为 4 且不在黑名单，故写入动作放行；同理，写文件后可继续在恶意脚本里执行命令（此时钩子已不存在）。
- **为何需要并发**：单请求的写入晚于自己的读取，无法影响自己；用数十上百个线程不断请求，制造"写-读"交错，总有一次恶意覆盖先于目标子进程读取。文章用 100 线程循环提交并过滤响应。
- **边界**：竞态是否成功取决于执行器启动脚本的时间窗、并发度与文件删除时机；若执行器使用唯一临时文件、`O_EXCL`、只读目录或从 stdin 执行，则此手法失效。

## 触发条件

- 在线代码执行/判题/沙箱服务把用户代码落到固定或可预测的文件名（如 `run.py`），再以子进程执行该文件。
- 工作目录对执行用户可写，且用户代码允许调用 `open`/文件写入（或存在其它可写文件原语）。
- 审计钩子/沙箱只作用于脚本内部逻辑，脚本文件本身可被并发请求覆盖；没有每请求独立目录或文件锁。
- 攻击者能并发发送多个请求（线程/异步）。
- 若前端还有字符过滤，需要先获得能在沙箱内执行代码的注入点（如全角+unidecode 绕过，见关联卡）。

## 利用步骤

1. 确认执行器的落盘路径与执行命令（固定 `run.py`、同目录 `python run.py`、运行后可写）。
2. 通过前端过滤绕过拿到代码执行，注入写文件语句：`open('run.py','wb').write(<恶意脚本字节>)`；恶意脚本不含审计钩子，直接 `import os; print(os.popen('dd if=/flag').read())`。
3. 为躲开字符黑名单，文件名与内容用 hex/bytes 还原（如 `bytes.fromhex('72756e2e7079')` = `run.py`）。
4. 起 100 左右线程持续 POST 同一 payload，使各请求的"服务端写脚本"与"子进程读脚本"交错。
5. 过滤响应：排除正常输出与报错，等待某个子进程执行恶意脚本返回命令回显，即拿到 flag。

## PoC

```python
import json, threading, requests

data = {"blocks": {"blocks": [{"type": "print", "inputs": {"TEXT": {"block": {
    "type": "text", "fields": {"TEXT": "<经全角/unidecode 绕过的注入文本>"}}}}}]}}

def worker():
    while True:
        r = requests.post(URL + "/blockly_json", data=json.dumps(data),
                          headers={"Content-Type": "application/json"})
        out = r.text
        if out and "flag" in out:          # 命中恶意脚本回显
            print(out); break

threads = [threading.Thread(target=worker) for _ in range(100)]
[t.start() for t in threads]
[t.join() for t in threads]
```

注入文本（归一化后）关键片段：

```python
')  # 闭合生成器包裹的字符串
open(bytes.fromhex('72756e2e7079').decode(), 'wb').write(
    bytes.fromhex('696d706f7274206f730a7072696e74286f732e706f70656e282764642069663d2f666c616727292e726561642829'))
('  # 重新打开字符串使整体语法闭合
```

## 变体与关联

- 注入点的获得：可视化积木/代码生成器的全角+unidecode 绕过见 [[binary-pwn-sandbox-escape-unidecode-check-before-normalize-fullwidth-codegen-injection]]。
- 审计钩子本身的其他绕过（覆盖 len/set、`__loader__.load_module`+`fork_exec`）见 [[binary-pwn-sandbox-escape-python-audit-hook-bypass]]、[[binary-pwn-sandbox-escape-python-audit-hook-load-module-posixsubprocess]]；本卡的思路是"绕过钩子所在的那个文件"，把钩子整体覆盖掉。
- 变体：可预测的临时目录/文件名还可配合符号链接（写 `/tmp/predictable` 指向敏感文件）或覆盖配置文件；先写后执行的模式在编译型运行器（写入 `main.c` 再 gcc）中同样成立。
- 关联：文件删除/共享 fd 类沙箱技巧见 [[binary-pwn-sandbox-escape-inherited-fd-read-deleted-file]]；通用竞态思路可参考 TOCTOU 类卡片。

## 检测与防御

- 执行器侧：每个请求用 `tempfile.mkstemp()`/`mkdtemp()` 生成不可预测路径，以 `O_EXCL` 创建；执行时直接使用已打开的 fd（`os.fexecve`、`/proc/self/fd/N`）或把代码从 stdin 传给解释器（`python -c`/`python -`），避免"路径-读取"之间的二次打开。
- 权限侧：子进程工作目录只读或独立 0700 目录，运行用户不可写脚本所在目录；脚本文件创建后立即设为只读（对执行用户）。
- 检测：同一脚本路径短时间内被多个进程写入/删除；请求日志中出现固定临时文件名相关操作；并发提交模式与异常 flag 回显。
- 通用：审计钩子/源码过滤都只是进程内防护，沙箱最终应落到独立进程/容器、seccomp、低权限用户与文件系统隔离。
