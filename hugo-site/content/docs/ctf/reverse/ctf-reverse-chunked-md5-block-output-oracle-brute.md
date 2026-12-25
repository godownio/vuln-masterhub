---
id: ctf-reverse-chunked-md5-block-output-oracle-brute
title: 分块魔改 MD5 依赖前块状态无法离线复现：让程序输出每块摘要，按 4 字符块子进程枚举匹配
type: scenario
domain: ctf
path: ctf/reverse
technique: chunked-md5-block-output-oracle-brute
tags:
- ctf
- reverse
- md5
- bruteforce
- oracle
- subprocess
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1137
  verified_at: '2026-12-13T08:53:12+08:00'
  notes: 已对照原文全文与图02/03核对：v6=(*a1>>3)&0x3F、120/56-v6补长分支与伪代码一致；10块目标摘要与数字集4位枚举子进程oracle脚本与原文一致；无比赛名与source字段
url: /docs/ctf/reverse/ctf-reverse-chunked-md5-block-output-oracle-brute/
draft: false
kb_aliases:
- 分块 MD5 爆破
- 每块 4 字符枚举
- 子进程 oracle 爆破
- 魔改 MD5 padding 分支
- 输出分段摘要匹配
---

## 一句话结论

程序把输入按 4 字符分块、每块做一次"padding 长度依赖上一块内部状态"的魔改 MD5，并把各块 32 字符 hex 摘要依次输出时，魔改使离线复现代价很高；直接把原程序当 oracle：第一块是标准 MD5 先查表反查（如 1485），之后保持已恢复前缀不变、对当前块枚举 4 位字符集，逐个起子进程送入候选、按 `out[i*32:(i+1)*32]` 与目标摘要比对，命中即固定该块继续下一块。

## 原理

- **分块 + 状态链**：第 i 块摘要依赖前 i-1 块留下的参数 `a1`——伪代码中 `v6 = (*a1 >> 3) & 0x3F`，`v6 >= 0x38` 时补长取 `120 - v6`、否则取 `56 - v6`，随后 `memcpy/填充` 都围绕 `a1` 展开。所以每块摘要不是当前 4 字符的纯函数，而是"已固定前缀 + 当前块"的函数；前缀固定后，当前块仍是唯一变量，可以逐块线性推进而不是 40 字符的笛卡尔积。
- **oracle 无需理解魔改**：程序自己会把每块的 32 字符摘要打印出来（或在调试器里把"错误输出"patch 成打印结果）。脚本按提示串切分 stdout，取第 i 段 32 字符 hex 与程序内硬编码的目标摘要表比较，命中即为当前块正确值——完全绕开魔改 padding 的离线复刻。
- **第一块捷径**：首块未魔改，是标准 MD5，可直接用彩虹表/在线反查 4 位数字（如 `7fb8ceb3bd59c7956b1df66729296a4c` → `1485`）。
- **为什么不用 IDAPython**：在 IDA 里对候选逐个 `patch_byte` + `step_over` + 读结果，会发现读到的总是上一次成功时的值——调试器不会因 patch 回到干净的"重新执行本次加密"状态，结果不可信（原文实测失败）；进程级 oracle 每次全新加载，行为确定。
- **为什么可行**：每块候选空间仅 10^4（数字集），10 块合计约 10^5 次进程调用，本地可接受；每块命中即剪枝，总开销线性。

## 触发条件

- 输入按固定长度（如 4 字节）分块，逐块更新哈希状态；块间通过内部状态耦合，魔改使哈希无法用标准库离线重算。
- 程序输出（或可 patch 输出）每块的摘要/中间值，且能定位每块目标摘要的硬编码常量表。
- 单块字符集较小（纯数字、小写等），4 字符枚举空间在可接受范围。
- 程序可从 stdin 反复调用，输出稳定。

## 利用步骤

1. 逆向确认分块长度、魔改点（如 padding 分支由上一块状态决定）与目标摘要表；确认每块摘要的输出位置。
2. 若程序不输出中间摘要，patch 失败分支/格式化输出，把每块计算结果打印出来（x64dbg/IDA 均可）。
3. 第一块用标准 MD5 反查恢复（彩虹表/在线库）。
4. 对后续每块：保持已恢复前缀与其余位置占位符不变，枚举字符集 `itertools.product`，起子进程送入完整长度候选串，截取 `out[i*32:(i+1)*32]` 与目标摘要比对，命中即固定该块。
5. 全部块拼接得到完整输入，回填程序验证。

## PoC

```python
import itertools, string, subprocess

targets = [  # 程序内目标摘要表，逐块
    "7fb8ceb3bd59c7956b1df66729296a4c",
    "f182395ed4eaa34bf53fa0507e124c28",
    # ...
]
exe = r"chall.exe"
data = "1485" + "0" * (4 * (len(targets) - 1))   # 全长占位模板

for i in range(1, len(targets)):
    for chars in itertools.product(string.digits, repeat=4):
        trial = data[:i * 4] + "".join(chars) + data[(i + 1) * 4:]
        p = subprocess.run([exe], input=trial, capture_output=True, text=True)
        out = p.stdout.split("plz input your flag:", 1)[-1].strip()
        if out[i * 32:(i + 1) * 32] == targets[i]:
            data = trial
            print(f"[+] block {i}: {''.join(chars)}")
            break
print(data)
```

## 变体与关联

- 若程序不输出中间摘要，可在比较指令处下断点读取计算值，或 patch 比较后跳转把结果打印出来，再走子进程 oracle。
- 与逐字符加盐 MD5 爆破的区别：那种场景哈希可离线计算；本场景哈希依赖运行时状态，必须以原程序为 oracle。
- 块内字符集大（如 62^4）时，可先用格式前缀、语义约束或符号执行缩小范围，再回到子进程匹配。
- 若每块摘要不在输出中，且程序只给最终成功/失败，需改用 gdb 断点或时间侧信道 oracle。

## 检测与防御

- 校验实现应避免把每块中间摘要暴露到输出；对 CTF 出题而言，逐块回显中间值会把指数级恢复降为线性。
- 哈希校验应绑定整段输入并加入随机 salt，避免"固定前缀后可逐块剪枝"。
