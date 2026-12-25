---
id: code-analysis-source-audit-python-command-exec-sink-inventory
title: Python 命令/代码执行危险函数审计清单：os.system/os.popen、subprocess.*、commands.*、popen2.*、eval/exec、pickle/shelve/marshal、yaml.load
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: python-command-exec-sink-inventory-audit
tags:
- python
- code-audit
- sink-inventory
- command-execution
- rce
- deserialization
- eval
- sast
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1541
  verified_at: '2026-12-22T16:42:49+08:00'
  notes: 已对照原文核对：各模块危险函数清单（os/subprocess/popen2/commands/eval-exec/pickle/shelve/marshal/yaml）与 id 级 PoC 逐条对应原文；审计步骤与防御建议与原文一致；dedup top 候选为局部模糊测试 harness 卡，非同链；原文无版本、无图
url: /docs/code-analysis/static/source-audit/code-analysis-source-audit-python-command-exec-sink-inventory/
draft: false
kb_aliases:
- Python 命令执行危险函数
- Python 代码审计 sink 清单
- Python 命令执行审计
- os.system 审计
- subprocess 危险函数
- eval exec 审计
- pickle yaml 危险函数
- Python RCE sink 清单
---

## 一句话结论

白盒审计 Python 项目时，命令/代码执行面可以按一组固定的危险函数清单快速定位：`os.system`/`os.popen`（及 popen2-4）、`subprocess.Popen`/`call`/`check_call`/`check_output`、`popen2.*`、`commands.getoutput`/`getstatusoutput`、`eval`/`exec`，以及可导致命令执行的反序列化入口 `pickle.loads`/`load`/`Unpickler`/`cPickle.*`/`shelve.open`/`marshal.load(s)`、`yaml.load`/`load_all`；对每个命中点用 `id` 级最小 PoC 验证参数是否可由外部控制。

## 原理

- 这些函数的共同点是「字符串/字节即代码」：`os.system`/`os.popen` 把字符串交给 shell 执行；`subprocess.*` 在 `shell=True` 或参数可控时执行外部程序；`commands.*`/`popen2.*` 是 Python 2 的同类封装；`eval`/`exec` 把字符串交给 Python 解析器；`pickle`/`shelve`/`marshal`/`yaml.load` 在反序列化时按数据里的指令调用任意可调用对象（pickle 的 `__reduce__`/GLOBAL opcode、yaml 的 `!!python/object/apply`）。审计要回答的核心问题是「外部可控数据有没有流到这些调用的参数里」，而不是函数本身是否存在。
- 按模块的 sink 清单：
  - **os**：`os.system`、`os.popen`、`os.popen2`、`os.popen3`、`os.popen4`（后三者 Python 2 已废弃）。
  - **subprocess / popen2**：`subprocess.Popen`、`subprocess.call`、`subprocess.check_call`、`subprocess.check_output`；`popen2.popen2`/`popen2.popen3`/`popen2.popen4`、`popen2.Popen3`/`popen2.Popen4`。
  - **commands**（Python 2）：`commands.getoutput`、`commands.getstatusoutput`。
  - **eval / exec**：把字符串当 Python 表达式/语句执行。
  - **pickle / shelve / marshal**：`pickle.loads`、`pickle.load`、`pickle.Unpickler`、`cPickle.loads`、`cPickle.load`、`cPickle.Unpickler`、`shelve.open`、`marshal.load`、`marshal.loads`。pickle 文档说明对象可提供 `__reduce__()` 决定如何被 pickle：返回的 (callable, args) 会在反序列化重建时被调用，因此 `pickle.loads` 直接等价于代码执行原语。
  - **yaml**：`yaml.load`、`yaml.load_all`（旧版默认 Loader 会构造 `!!python/object/apply` 等 python 标签）。
- 为什么清单式审计有效：命令执行/反序列化 RCE 的根因几乎都收敛到这几类 API；先按函数名 grep 得到候选点，再回溯参数来源（请求参数、header、cookie、上传内容、队列、缓存、文件、配置），就能覆盖大部分命令执行面。原文即按此结构为每个函数给出最小可执行验证。

## 触发条件

- Python 源码中调用上述任一危险函数；
- 其参数（或拼接进参数的数据）来自外部可控输入：HTTP 参数/header/cookie/上传内容、消息队列、缓存、文件、配置等；
- 对 `eval`/`exec` 而言，即使 `__builtins__` 被删减，也可通过对象图遍历（子类遍历找 `catch_warnings` 的 globals）重新拿到 `eval`/`__import__`（见关联卡）。

## 利用步骤

1. 按模块 grep 危险函数（同时覆盖 Python 2 老代码）：
   ```text
   os\.(system|popen)
   subprocess\.(Popen|call|check_call|check_output)
   popen2\. | commands\.(getoutput|getstatusoutput)
   eval\( | exec\(
   pickle\.(loads?|Unpickler) | cPickle\. | shelve\.open | marshal\.loads?
   yaml\.load(_all)?\(
   ```
2. 对每个命中点回溯参数：是常量还是拼接了外部输入；`shell=True`、字符串拼接/格式化是最直接的注入点；`subprocess` 传列表且 `shell=False` 时看列表元素是否可控。
3. 对 `eval`/`exec` 看是否直接执行外部输入，或外部输入能否闭合/注释拼接字符串。
4. 用 `id`（或 DNS/HTTP 回连）做最小 PoC 验证，确认命令执行。
5. 反序列化入口：确认数据可被攻击者控制后构造 payload——pickle 用 `__reduce__` 或 GLOBAL/REDUCE opcode，yaml 用 `!!python/object/apply`（见 PoC 与关联卡）。

## PoC

```python
# os
import os
os.system("id")
os.popen("id").read()

# subprocess / popen2
import subprocess
subprocess.Popen("id")

# commands（Python 2）
import commands
commands.getoutput('id')

# eval / exec
eval("os.system('id')")
exec("os.system('id')")

# pickle：协议 0 最小 opcode 载荷（GLOBAL cos system + STRING 'id' + TUPLE + REDUCE）
import pickle
pickle.loads(b"cos\nsystem\n(S'id'\ntR.")

# yaml.load（旧版默认 Loader）
import yaml
yaml.load('!!python/object/apply:os.system ["id"]')
```

## 变体与关联

- pickle `__reduce__` payload 生成器（`return (os.popen, (cmd,))` + `cPickle.dumps` + base64）与协议 0 opcode 最小载荷：[[web-python-deserialization-pickle-reduce-payload-generator-opcode]]
- yaml.load `!!python/object/apply` 原理与版本边界：[[web-python-deserialization-pyyaml-default-loader-object-apply-rce]]
- eval/exec 拼接注入与注释截断：[[web-python-eval-exec-concat-expression-injection]]
- eval 沙箱（`__builtins__` 删减）经子类遍历逃逸：[[binary-pwn-sandbox-escape-python-jail-subclass-traversal]]
- 变体：`subprocess` 列表参数 + `shell=True`、`os.popen` 管道注入、Python 2 `commands`/`popen2`/`cPickle` 属于历史模块，审计老代码时仍会命中。

## 检测与防御

- 检测：CI/SAST 中按上述 sink 清单 grep；生产环境审计 `subprocess`/`os.system` 调用与外部输入的拼接；日志/WAF 关注带 `;`、`|`、`$()`、反引号的参数。
- 防御：优先 `subprocess.run([...], shell=False)` 且不拼接用户输入；必须用 shell 时做严格白名单；禁止对用户输入 `eval`/`exec`；用 `json`/XML 替代 `pickle`/`marshal`（原文开发建议）；YAML 用 `yaml.safe_load`/`yaml.safe_load_all`；服务最小权限运行；反序列化入口加签名或类型白名单。
