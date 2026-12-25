---
id: binary-pwn-sandbox-escape-python-sys-modules-path-string-import-recovery
title: Python 2 沙箱把 sys.modules['os']=None 阻断导入后：把该条目改写成源文件路径字符串 /usr/lib/python2.7/os.py，import os 重新成功恢复 os 函数
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: python-sys-modules-path-string-import-recovery
tags:
- python
- pyjail
- sandbox-escape
- sys-modules
- import-bypass
- python2
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1505
  verified_at: '2026-12-22T04:55:48+08:00'
  notes: 已对照原文核对：sys.modules['os']=None 阻断后 import/__import__/importlib 均 ImportError，改写为 /usr/lib/python2.7/os.py 路径字符串后 import os 成功，与原文交互一致；--force 的 dedup_review 已记载且理由成立。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-python-sys-modules-path-string-import-recovery/
draft: false
kb_aliases:
- sys.modules['os'] 设为 os.py 路径
- sys.modules 写路径字符串恢复 import
- sys.modules None 阻断绕过
- python2 sys.modules 字符串路径
- 恢复被删 sys.modules os
---

## 一句话结论

沙箱防御者把 `sys.modules['os']` 设为 `None` 来阻断导入（此后 `import os`、`__import__('os')`、`importlib.import_module('os')` 全部报 `ImportError: No module named os`），在 Python 2.7 下可把该条目改写为 os 源文件的路径字符串（`sys.modules['os']='/usr/lib/python2.7/os.py'`），再 `import os` 即重新成功，os 模块与 `os.system` 等函数恢复可用。

## 原理

- **sys.modules 是 import 的缓存/入口表**：import 时先查 `sys.modules`，条目的值影响这次导入是否成功；把它置为 `None` 会让所有走 import 机制的入口（`import` 语句、`__import__`、`importlib.import_module`）都失败——原文实测三者统一报 `ImportError: No module named os`。
- **Python 2 下路径字符串条目可恢复导入**：原文实验里，不删除该条目而是把它赋成 os.py 的源文件路径字符串 `'/usr/lib/python2.7/os.py'`，随后 `import os` 成功（原文作者解释：sys.modules 中不是可用模块时会转入加载流程，把路径字符串放进 sys.modules 后 import 重新加载成功；原文未展开 CPython 内部实现细节，仅给出前后交互输出）。
- **为什么有效**：防御只在 `sys.modules` 里放了占位值，并没有删除 `import` 机制、也没禁用对 `sys.modules` 的写权限；攻击者只要能执行任意语句，就能把入口表改回带路径的值，让 import 重新拿到模块。
- **Unix 系统 os.py 路径固定**：原文指出类 Unix 系统上的 Python 2.7 os 模块源码路径几乎都是 `/usr/lib/python2.7/os.py`（实际环境按 `sys.path`/发行版核对）。

## 触发条件

- Python 2.x 沙箱通过 `sys.modules['os'] = None`（或类似非模块占位）阻断 import。
- 攻击者能在沙箱内执行任意语句且可写 `sys.modules`（`sys` 模块可用）。
- os 模块源文件仍在磁盘可读的常规路径（如 `/usr/lib/python2.7/os.py`）。

## 利用步骤

1. 确认阻断方式：`import os`、`__import__('os')`、`importlib.import_module('os')` 均报 `ImportError: No module named os`（说明条目被置 None）。
2. 把条目改写为源文件路径字符串：`sys.modules['os'] = '/usr/lib/python2.7/os.py'`。
3. 再次 `import os`，模块恢复；随后调用 `os.system('...')` 等函数执行命令。

## PoC

```python
# 原文实测（Python 2.7 交互会话）
>>> import sys
>>> sys.modules['os'] = None
>>> import os
Traceback (most recent call last):
  File "<stdin>", line 1, in <module>
ImportError: No module named os
>>> __import__('os')
Traceback (most recent call last):
  File "<stdin>", line 1, in <module>
ImportError: No module named os
>>> import importlib
>>> importlib.import_module('os')
Traceback (most recent call last):
  File "importlib/__init__.py", line 37, in import_module
    __import__(name)
ImportError: No module named os

# 绕过：把条目改写为 os.py 的路径字符串后重新 import
>>> import sys
>>> sys.modules['os'] = '/usr/lib/python2.7/os.py'
>>> import os
>>>
```

## 变体与关联

- 同 sink 关联：[[binary-pwn-sandbox-escape-python-deleted-builtins-module-recovery]] 的另一条路线是「`sys.modules['os']` 被污染成非模块值 → `del sys.modules['os']` 后 `import os` 重新加载洗掉污染」（Py2/Py3 通用）；本卡是「条目被置 None 阻断 → 改写成源文件路径字符串让 Python 2 import 重新成功」，触发（None 阻断 vs 字符串污染）、过程（改写为路径字符串 vs 删除后重导）与版本（Python 2 路径字符串语义）不同，按 append_scenario 对比后入库。
- 若无法写 `sys.modules` 或 import 通路已被彻底删除（sys/os/reload 全删）：可改走直接执行模块源码 [[binary-pwn-sandbox-escape-python-import-blocked-execfile-os-py-source]]，或 reload builtins [[binary-pwn-sandbox-escape-python-deleted-builtins-module-recovery]]、子类遍历 [[binary-pwn-sandbox-escape-python-jail-subclass-traversal]]。
- 边界：原文仅在 Python 2.7 实测；Python 3 的 import 系统不按源文件路径字符串处理 sys.modules 条目，不适用；路径需按实际发行版调整。

## 检测与防御

- 检测：审计日志/审计钩子记录对 `sys.modules` 的写入（尤其把值设为字符串或删除条目）；监控 `import os` 之后的命令执行（os.system/popen）。
- 防御：不要依赖修改 `sys.modules` 做隔离（攻击者可写回）；应使用进程级隔离（容器/seccomp）+ 受限 builtins/AST 白名单；若必须阻断，需同时禁用对 `sys.modules` 的写访问（只读副本/自定义 `__import__` 白名单）。
