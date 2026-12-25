---
id: code-analysis-dynamic-tracing-python-path-module-hijack-fcn-hook-args-log
title: Python 动态审计插桩：把标准库模块副本放进 PYTHONPATH 高优先级目录，在副本里 imp.find_module/load_module 取回原模块并用 _InstallFcnHook 包装危险函数，把 os.system/subprocess.check_call/pickle/jinja2 的入参写日志
type: scenario
domain: code-analysis
path: code-analysis/dynamic/tracing
technique: python-path-module-hijack-fcn-hook-args-log
tags:
- code-analysis
- dynamic-analysis
- tracing
- python
- hook
- monkey-patch
- logging
- audit
- ssti
- pickle
- command-execution
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T18:40:38+08:00'
  notes: 已对照原文核对：PYTHONPATH 优先加载同名 string.py 劫持 upper（img 03）、_InstallFcnHook 包装 + imp.find_module(__name__, sys.path[::-1])/imp.load_module 取回原模块（demo 代码）、hook 日志效果（img 05 os.system 打印 hook:('ls',)；img 06 四路 /tmp 日志）、cp os.py xxx.py 扩展（img 07）、四个坑（WSGI 启动/PYTHONPATH、del 已加载模块、Flask debug、内置 open 不可 hook）均与原文一致；未复现
url: /docs/code-analysis/dynamic/tracing/code-analysis-dynamic-tracing-python-path-module-hijack-fcn-hook-args-log/
draft: false
kb_aliases:
- PYTHONPATH 模块劫持
- _InstallFcnHook
- imp.load_module 取回原模块
- Python 函数 hook 日志
- 危险函数参数日志
- 动态代码审计 hook
- 劫持 os.system/subprocess/pickle/jinja2
- 函数级插桩记录入参
---

## 一句话结论

对 Python Web 做动态代码审计时，把目标模块（os.py、subprocess.py 或 Jinja2/pickle 等三方库）的副本放到 PYTHONPATH 最高优先级目录，在副本里用 `imp.find_module(__name__, sys.path[::-1])` + `imp.load_module(...)` 把原模块取回来，再用 `_InstallFcnHook` 包装敏感函数（先 `print "hook:"+str(args)` 写日志，再调用原函数）——不改业务代码，就能把 os.system、subprocess.check_call、pickle.loads、Jinja2 模板渲染等危险函数的入参记入日志，据「参数是否可被外部输入控制」来找 SSTI、pickle 反序列化、命令执行等漏洞。

## 原理

- **Python 模块查找顺序**：`import` 按 `sys.path` 顺序找模块，`PYTHONPATH` 目录排在标准库之前。所以把同名 `string.py` 放进 `PYTHONPATH=$PWD` 目录后，`import string` 加载的是自定义模块（原文 img 03：`def upper(s): return "…"`，`string.upper("hello word")` 返回自定义值），而不是标准库的 string。
- **在副本里取回原模块**：副本不能丢原功能，作者用 `fd,pathname,desc=imp.find_module(__name__, sys.path[::-1])`（把 sys.path 倒序找同名文件，即绕开副本自己所在的目录）→ `mod=imp.load_module(__name__, fd, pathname, desc)` 把真正的原模块加载进来；随后 `system=_InstallFcnHook(system)` 用包装对象替换原函数。
- **`_InstallFcnHook` 包装类**：`__call__(self, *args, **kwargs)` 里先调 `self._pre_hook(*args, **kwargs)`（原文打印 `"hook:"+str(args)` 到日志，返回 (args, kwargs)），再调 `self._fcn(*_hook_args, **_hook_kwargs)` 原样返回 → 语义不变、只在调用前记录入参。
- **效果（img 05）**：`os.system('ls')` 先打印 `hook:('ls',)` 再执行 ls；`os.system('id')` 打印 `hook:('id',)`。同理可包 subprocess.check_call、pickle、Jinja2 渲染（img 06 的 /tmp/system.log、/tmp/jinja2.log、/tmp/subprocess.log、/tmp/pickle.log 分别记录到 `Your input: {{ 'abc'.upper() }}`、`['whoami', '||', 'ls']`、pickle `cos\nsystem\n(S'/bin/ls'\ntR.` 等入参）。
- **为什么能找到漏洞**：动态审计的目的是判断危险函数的参数能否被用户输入控制。把这些入参落日志后，对照请求输入即可确认 SSTI、pickle 反序列化、命令执行等；不需要改业务源码，也不用预先知道漏洞点。
- **扩展到任意模块**：`cd hook/`；`cp os.py xxx.py` 把 os 模块复制一份，xxx 是想 hook 的模块；编辑 xxx.py，注释掉原来的函数、写 `check_call=_InstallFcnHook(check_call, debug=True)`（img 07 演示 hook subprocess.check_call）。
- **坑**：
  1. 启动方式：有些 Python Web 从 WSGI 启动，需改启动代码改为从 shell 直接启动 python（这样 PYTHONPATH 与劫持模块才生效）；
  2. 已加载模块：一些模块是动态 import 的，需在动态导入后用 `del sys.modules[...]` 删掉已装载模块，再重新导入被劫持版本；
  3. 调试选项：Flask 等启动时 debug 要设为 false，否则会起两个进程（重载器）；
  4. 其他：Web 性能下降、代码不兼容、部分模块无法被 hook；Python 内置函数 `open` 不能用这种方式 hook（它是 C 内建，不走模块属性查找）。

## 触发条件

- 目标为 Python 2.x Web 应用（原文演示环境 Python 2.7），有源码/可改启动方式，能设置 `PYTHONPATH`；
- 要审计的危险函数是 Python 层可替换的模块函数（os.system、subprocess.check_call、pickle.loads、Jinja2 Template.render 等）；C 内建（如 open）不行；
- 审计者需要看到「危险函数的真实入参是否可被输入控制」。

## 利用步骤

1. 建 `hook/` 目录，按要审计的模块复制同名模块文件（原文示例 `cp os.py xxx.py`），或直接写一个只含 hook 逻辑的同名模块。
2. 在模块内定义 `_InstallFcnHook`（构造收原函数；`__call__` 里 `_pre_hook` 写日志后调用原函数），并用 `imp.find_module(__name__, sys.path[::-1])` + `imp.load_module(...)` 取回原模块，最后 `system=_InstallFcnHook(system)`（或 `check_call=_InstallFcnHook(check_call, debug=True)`）。
3. `export PYTHONPATH=$PWD` 让副本优先；把 Python Web 从 shell 启动（不要经 WSGI），Flask debug 设 false。
4. 正常操作业务/发请求，`tail -f` 看 /tmp/system.log、/tmp/jinja2.log、/tmp/subprocess.log、/tmp/pickle.log 里的 `hook:(...)` 行。
5. 分析日志：入参是否来自请求参数/模板/反序列化数据 —— 可控即对应 SSTI / pickle 反序列化 / 命令执行漏洞。
6. 对动态 import 的模块，先 `del sys.modules['xxx']` 再让业务重新 import 被劫持版本；若日志目录/前缀不对，改 _pre_hook 的写文件逻辑。

## PoC

原文给出的劫持 demo（Python 2）：

```python
# hook 目录下的模块副本（如 os.py / subprocess.py / jinja2 等）
import imp
import sys
class _InstallFcnHook(object):
    def __init__(self, fcn):
        self._fcn = fcn
    def _pre_hook(self, *args, **kwargs):
        print "hook:" + str(args)          # 原文写日志（如 /tmp/system.log）
        return (args, kwargs)
    def __call__(self, *args, **kwargs):
        (_hook_args, _hook_kwargs) = self._pre_hook(*args, **kwargs)
        retval = self._fcn(*_hook_args, **_hook_kwargs)
        return retval

fd, pathname, desc = imp.find_module(__name__, sys.path[::-1])
mod = imp.load_module(__name__, fd, pathname, desc)
system = _InstallFcnHook(system)
```

```text
# 原文运行效果（img 05）
>>> import os
>>> os.system('ls')
hook:('ls',)
...
>>> os.system('id')
hook:('id',)
```

```python
# hook subprocess 的 check_call（img 07）
check_call = _InstallFcnHook(check_call, debug=True)
```

## 变体与关联

- 同文其他动态审计观测手段：[[code-analysis-dynamic-tracing-auditd-path-rule-file-op-audit]]（auditd 看文件操作）、[[code-analysis-dynamic-tracing-db-general-log-grep-error-sqli-discovery]]（DB general log 看 SQL）、[[code-analysis-vuln-discovery-http-blind-dns-probe-ssrf-xxe-cmdi]]（DNS 日志盲测）、[[code-analysis-vuln-discovery-burp-intruder-fuzz-multi-log-aggregation-audit]]（fuzz + 多日志聚合）。
- 库内同类动态跟踪卡：[[code-analysis-dynamic-tracing-unicorn-int80-hook-shellcode-syscall-trace]]、[[code-analysis-dynamic-tracing-etw-hook-haldispatch-pmc-syscall-monitor]]、[[code-analysis-dynamic-tracing-iast-taint-hash-collision-false-positive-triage]]。
- 变体：不用模块副本，改用 `sys.settrace`/`sys.setprofile` 全局跟踪、`sys.addaudithook` 审计钩子、import hook（meta path finder）或在 sitecustomize.py 里安装；C 扩展/内建函数则要用 LD_PRELOAD 或调试器下断。
- 边界：原文 demo 在 Python 2.7；Python 3 下 imp 已废弃（importlib 替代），副本取回原模块的写法要按 importlib 调整。

## 检测与防御

- 检测：Web 进程环境变量出现异常 `PYTHONPATH`；`sys.path` 首位出现含标准库同名文件（os.py/string.py/subprocess.py 等）的目录；这些文件内容与标准库不一致（哈希比对）；日志出现 `hook:` 前缀或 /tmp 下出现 system.log、subprocess.log、pickle.log、jinja2.log 等。
- 防御：生产 Python 用 `-E`/`-I` 忽略 PYTHONPATH 与用户站点；锁定依赖与标准库完整性（哈希/文件监控）；限制 /tmp 与日志目录写权限；对 Web 进程加载的模块做完整性校验。
- 备注：这类 hook 也会被攻击者反用（劫持模块以篡改/窃取），检测逻辑同源。
