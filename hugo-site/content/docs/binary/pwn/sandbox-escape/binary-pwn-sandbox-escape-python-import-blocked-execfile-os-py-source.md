---
id: binary-pwn-sandbox-escape-python-import-blocked-execfile-os-py-source
title: Python 2 沙箱把 import 通路全删后：直接 execfile('/usr/lib/python2.7/os.py') 执行模块源码，把 system/getcwd 等 os 函数引入当前命名空间；execfile 被禁则 open().read()+exec
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: python-import-blocked-execfile-os-py-source-exec
tags:
- python
- pyjail
- sandbox-escape
- import-bypass
- execfile
- python2
- exec
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1505
  verified_at: '2026-12-22T04:55:53+08:00'
  notes: 已对照原文核对：sys/os/reload 全删后 execfile('/usr/lib/python2.7/os.py') 引入 os 函数并 system('cat /etc/passwd')/getcwd()，及 execfile 被禁时 open+read+exec，与原文一致；--force 的 dedup_review 已记载且理由成立。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-python-import-blocked-execfile-os-py-source/
draft: false
kb_aliases:
- execfile os.py
- 直接执行模块源码模拟 import
- import 全禁 execfile 逃逸
- open+read+exec os.py
- Python 2 execfile 执行标准库源码
---

## 一句话结论

当沙箱把 import 相关通路全删（`sys`、`os`、`reload` 等都被干掉，无法再通过 import / reload 拿回模块）时，Python 2 仍可用内建 `execfile('/usr/lib/python2.7/os.py')` 直接执行 os 模块的源码文件——模块源码在当前命名空间里执行，`system`、`getcwd` 等 os 函数被直接定义出来，随后 `system('cat /etc/passwd')` 即可执行命令；若 `execfile` 也被禁，还可 `open(path).read()` 后 `exec` 同一份源码。

## 原理

- **import 模块本质是执行模块源码**：导出一个模块 = 创建模块对象并执行其源代码；因此只要知道标准库模块源码的路径并能在当前环境执行它，就绕开了 import 机制本身（不需要 `__import__`/`importlib`/`sys.modules`）。
- **`execfile` 是 Python 2 内建**：`execfile('/usr/lib/python2.7/os.py')` 读取并执行该文件，文件里的 `from posix import *`、函数定义等在当前全局命名空间就地生效——原文实测执行后直接 `system('cat /etc/passwd')` 输出 passwd 内容，`getcwd()` 返回 `/usr/lib/python2.7`，说明 os 的函数已进入当前环境。
- **os.py 路径在类 Unix 系统上基本固定**：原文指出 Python 2 的 os 模块源码几乎都在 `/usr/lib/python2.7/os.py`（发行版/安装方式不同需按 `sys.path` 或已知路径调整）。
- **`execfile` 被禁时的等价写法**：`open(path).read()` 读源码再 `exec`，语义相同。
- **边界（原文的说法）**：若防御者直接把文件系统里的包源码删掉，则既不能 import 也不能执行；但 os/sys 这类模块依赖 posix/nt 等 C 模块实现，且大量第三方模块依赖 os/sys，直接删文件可能搞崩其他模块，原文认为这是「很危险的行为，需要非常谨慎」。

## 触发条件

- Python 2.x 沙箱已封死 import 恢复路径（`sys`/`os`/`reload`/`__import__` 等被删或禁用），但未禁用 `execfile`（或 `open`+`exec`）。
- 目标机上有可读的 os.py 源文件（类 Unix 常见路径 `/usr/lib/python2.7/os.py`），且知道/能猜出路径。
- 沙箱允许执行顶层语句与内建函数调用。

## 利用步骤

1. 确认 import 恢复路线已断（sys/os/reload 均不可用）。
2. 直接执行模块源码：`execfile('/usr/lib/python2.7/os.py')`。
3. 使用被引入当前环境的函数：`system('cat /etc/passwd')`、`getcwd()` 等。
4. 若 `execfile` 被过滤，改 `exec(open('/usr/lib/python2.7/os.py').read())`。

## PoC

```python
# 原文实测（Python 2.7 交互会话）
>>> execfile('/usr/lib/python2.7/os.py')
>>> system('cat /etc/passwd')
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
...
>>> getcwd()
'/usr/lib/python2.7'
```

```python
# execfile 被禁时的变体
exec(open('/usr/lib/python2.7/os.py').read())
system('cat /etc/passwd')
```

## 变体与关联

- 同思路「读 os.py 源码 exec 模拟 import」的极端过滤场景：[[binary-pwn-sandbox-escape-pyjail-bytes-comprehension-common-exp]]（引号/加号/逗号/点号与 `import`/`exec`/`str` 等被禁时，用 bytes 嵌套推导造串、`list(open(path))` 读 os.py、`exec` 模拟 import；本卡是 import 通路全删、直接 `execfile` 的 Python 2 场景，触发/过程/环境不同，按 append_scenario 对比后入库）。
- 其他 import 受阻后的恢复路线：[[binary-pwn-sandbox-escape-python-sys-modules-path-string-import-recovery]]（sys.modules 路径字符串）、[[binary-pwn-sandbox-escape-python-deleted-builtins-module-recovery]]（reload builtins）、[[binary-pwn-sandbox-escape-python-jail-subclass-traversal]]（子类遍历取 os）。
- 边界：依赖 Python 2 的 `execfile` 内建与 os.py 源码存在；Python 3 已移除 `execfile`（只能 open+exec）；若 open/exec 也被限制或源码被删则不成立。

## 检测与防御

- 检测：监控对 `/usr/lib/python*/os.py` 等标准库源码的读取/执行；源码出现 `execfile(`、`exec(open(` 组合或标准库路径字面量；进程异常执行标准库 .py 文件。
- 防御：在受限执行环境中禁用 `execfile`/`exec`/`open`（或限制可读路径为题目目录），用 AST 白名单而非只做关键字过滤；根本方案是进程级隔离 + 文件系统只读白名单/容器，而不是删标准库源码（会破坏依赖它的模块）。
