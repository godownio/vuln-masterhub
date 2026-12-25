---
id: binary-pwn-sandbox-escape-python-dir-dict-sys-modules-main-module-enumeration
title: Python 沙箱用 sys.modules[__name__] 取当前模块引用，再 dir()/__dict__ 枚举残留函数、变量、已导入模块与 _类名__属性 改写后的伪私有成员
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: python-dir-dict-sys-modules-main-module-enumeration
tags:
- python
- pyjail
- sandbox-escape
- introspection
- dir
- dict
- sys-modules
- name-mangling
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1505
  verified_at: '2026-12-22T04:56:08+08:00'
  notes: 已对照原文核对：sys.modules[__name__] 取主模块、dir()/__dict__ 枚举输出与 __a/__c 经 name mangling 成 _A__a/_A__c 均与原文一致；dedup related 0。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-python-dir-dict-sys-modules-main-module-enumeration/
draft: false
kb_aliases:
- sys.modules[__name__] 取主模块
- dir 枚举模块全局函数与导入模块
- __dict__ 枚举对象属性
- name mangling _类名__属性
- 沙箱内省枚举残留对象
---

## 一句话结论

在沙箱里要找当前环境残留了哪些可用的函数、变量、已导入的模块/类或隐藏对象，可用 `dir()`/`__dict__` 枚举：`__name__` 只给出字符串 `'__main__'`，要拿当前模块对象得用 `sys.modules[__name__]`，再 `dir(main_module)` 就能列出全部已定义函数、变量、类和已导入模块；对类 `dir(A)` 还会列出双下划线私有名被 name mangling 改写后的 `_A__a`、`_A__c`，外部可直接按改写名访问。

## 原理

- **`dir(obj)` 与 `__dict__` 的枚举能力**：`dir()` 返回模块/类/对象命名空间里的名字列表（函数、变量、属性）；`__dict__` 返回其属性字典（mappingproxy）。在沙箱逃逸中用来发现「隐藏在其中」的可调用对象/残留引用。
- **为什么用 `sys.modules[__name__]` 取本模块引用**：`__name__` 只是个字符串（主模块下为 `'__main__'`），不是模块对象引用；`sys.modules` 是模块缓存字典，`sys.modules[__name__]` 才拿到当前模块对象；`dir(sys.modules[__name__])` 得到如 `['A', '__builtins__', 'codecs', 'fuck', 'inspect', 'main_module', 'os', 'reprlib', 'sys', 'this', ...]`（原文示例），能发现已导入的 os/sys 等模块引用和残留函数。
- **对任意类/对象同样适用**：class A 定义 `__a = 1`、`__c` 后，`dir(A)` 里是 `_A__a`、`_A__c`、`__doc__`、`__module__`、`b`、`d`。
- **Python 的“私有”只是名称改写（name mangling）**：类内以双下划线开头（且不以双下划线结尾）的属性/方法会被编译器改写成 `_类名__原名`（如 `_A__a`、`_A__c`）；这是形式约定而非访问控制，dir() 直接给出改写名，`A._A__a` 即可读出 1。
- **为什么成立**：Python 对象/模块的命名空间本质上是可反射的字典；只要还能执行表达式并能访问 `sys.modules`/`dir`/`__dict__`，就能把当前环境里可用的对象全部列出来寻找逃逸入口（os 模块、未删的函数、密钥变量等）。

## 触发条件

- 沙箱允许执行 Python 语句/表达式，且 `dir`、`__dict__`/属性访问、`sys`（或 `sys.modules` 引用）可用。
- 场景：想确认过滤/删除后环境里还残留哪些函数与已导入模块；或类中以双下划线命名的成员在沙箱外被引用。

## 利用步骤

1. 取当前模块对象：`main_module = sys.modules[__name__]`（或 `sys.modules['__main__']`）。
2. `dir(main_module)` 列出所有名字（含已导入模块、定义的函数/类/变量），用 `getattr(main_module, name)` 或 `main_module.__dict__[name]` 取具体对象。
3. 对目标类/对象 `dir(X)` / `X.__dict__` 枚举其属性方法。
4. 遇到 `_类名__属性` 形式的改写名，直接 `X._类名__属性` 访问被「私有」化的成员。
5. 用找到的 os/sys 等模块或危险函数继续构造逃逸链。

## PoC

```python
# 原文示例：取当前模块引用并枚举全部内容
>>> main_module = sys.modules[__name__]
>>> dir(main_module)
['A', '__builtins__', '__doc__', '__loader__', '__name__', '__package__', '__spec__', 'codecs', 'fuck', 'inspect', 'main_module', 'os', 'reprlib', 'sys', 'this']
```

```python
# dir / __dict__ 枚举对象属性
>>> A.__dict__
mappingproxy({'b': 'asdas', '__dict__': <attribute '__dict__' of 'A' objects>, 'a': 1, '__doc__': None, '__weakref__': <attribute '__weakref__' of 'A' objects>, 'c': <function A.c at 0x7f18ea25e510>, '__module__': '__main__'})
>>> dir(A)
['__class__', ..., 'a', 'b', 'c']
```

```python
# 伪私有属性被 name mangling 成 _类名__属性
>>> class A():
...     __a = 1
...     b = 2
...     def __c(self):
...         print "asd"
...     def d(self):
...         print 'dsa'
...
>>> dir(A)
['_A__a', '_A__c', '__doc__', '__module__', 'b', 'd']
>>> A._A__a
1
```

## 变体与关联

- 同主题「泄露当前模块命名空间找后门密钥」卡：[[binary-pwn-sandbox-escape-pyjail-globals-leak-module-secret]]（长度≤9 时 `globals()` 直接回显全局字典）、[[binary-pwn-sandbox-escape-pyjail-help-main-module-data-leak]]（长度≤6 时 `help()` 看 `__main__` 帮助页 DATA 段）。
- `dir()` 输出被用作字符源：[[binary-pwn-sandbox-escape-python-codetype-none-dir-iterator-flag]]（`dir(None)` 的属性名迭代拼字符）。
- 其他内省/常量读取：[[binary-pwn-sandbox-escape-python-func-code-co-consts-dis-disassembly]]（func_code/co_consts）；字符串符号过滤原语：[[binary-pwn-sandbox-escape-pyjail-string-token-filter-bypass]]。
- 边界：`dir()` 只给名字不给值，还需 `getattr`/`__dict__` 取值；若沙箱屏蔽 `sys`/`dir`/`__dict__`/双下划线属性访问，则不成立。原文 0x06 示例以 `__name__ == '__main__'` 的直接执行模块为前提。

## 检测与防御

- 检测：沙箱输入出现 `sys.modules[__name__]`、`__main__`、`dir(`、`__dict__`、`_类名__` 改写名访问等模式；对模块命名空间的异常枚举。
- 防御：受限环境屏蔽 `sys.modules`/`dir`/`__dict__`/`getattr` 及双下划线属性（AST 白名单或受限对象代理）；不要在 `__main__` 全局命名空间里保留敏感变量/已导入的 os 等模块（用局部作用域/函数内导入）；根本方案是进程/容器级隔离。
