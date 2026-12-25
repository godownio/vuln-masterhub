---
id: binary-pwn-sandbox-escape-python-func-code-co-consts-dis-disassembly
title: Python 沙箱用函数 func_code（Py3 __code__）读内存中函数的代码对象：co_consts 列出赋值常量/密钥、co_code 配 dis.dis 反汇编字节码
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: python-func-code-co-consts-dis-disassembly
tags:
- python
- pyjail
- sandbox-escape
- introspection
- func-code
- co-consts
- bytecode
- dis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1505
  verified_at: '2026-12-22T04:55:58+08:00'
  notes: 已对照原文核对：func_code、co_argcount、co_consts 输出与 co_code 交 dis.dis 反汇编均与原文一致；已修正笔误 LOAD_FAST 为原文的 STORE_FAST；--force 的 dedup_review 已记载。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-python-func-code-co-consts-dis-disassembly/
draft: false
kb_aliases:
- func_code 读取 co_consts
- __code__ co_consts 泄露常量
- dis.dis 反汇编 co_code
- 内存函数字节码审阅
- code object co_consts co_code
---

## 一句话结论

项目内已加载到内存的函数不再以源码形式存在、只有字节码：在沙箱里可对函数对象取 `func_code`（Python 3 为 `__code__`）拿到 code object，`co_consts` 直接列出函数内赋值的常量（字符串/数字，可能含密钥或 flag），`co_code` 是原始字节码，可交给 `dis.dis` 转成可读的 LOAD_CONST/STORE_FAST 汇编来还原函数逻辑——这是无法读源码时审阅内存函数、捞常量的基础内省原语。

## 原理

- **函数对象持有代码对象**：Python 2 里函数的代码对象属性是 `func_code`（Python 3 为 `__code__`），其类型是 `code` object。
- **`co_consts` 暴露常量池**：code object 的 `co_consts` 元组包含函数体里出现的所有常量子项——直接赋值的数字、字符串（原文示例：`a=1`、`b="asdasd"`、`c=["asd",1,None,{'1':2}]` 的常量都出现在 `co_consts` 中：`(None, 1, 'asdasd', 'asd', 2, '1')`），也可能包含嵌套代码对象与硬编码的密钥。
- **`co_code` 是字节码**：`co_code` 保存原始字节码；`dis.dis(f.func_code.co_code)` 按 Python 2 的 opcode 表把它反汇编为可读格式（原文示例输出 `0 LOAD_CONST 1 (1)`、`3 STORE_FAST 1 (1)`……`31 BUILD_LIST 4` 等；原文用 `co_code` 而非 code object 调 `dis.dis`）。py3 应直接 `dis.dis(f.__code__)`，`dis` 模块会自行读取 `co_code` 与 `co_consts`。
- **其它 `co_*` 元数据**：`dir(code)` 可列出 `co_argcount`、`co_varnames`、`co_names`、`co_flags`、`co_lnotab` 等；`co_argcount` 是参数个数（原文 `f3ck.func_code.co_argcount` → 1）。
- **为什么成立**：字节码与常量池是解释器执行函数的必需数据，只要函数对象可达且允许属性访问，内存中的函数逻辑/常量对其可见；这与「源码不落地」的假设无关。

## 触发条件

- 受限环境允许 Python 表达式/语句及对象属性访问（能拿到目标函数对象）。
- 目标函数已加载到内存但拿不到源码（典型：项目内函数只有字节码、源码被删）。
- `func_code`（Py2）/`__code__`（Py3）与 `co_consts`/`co_code` 未被特意屏蔽；可用 `dis` 模块（或自行按 opcode 表解析）。
- 原文示例在 Python 2.x IPython 中演示（`func_code` 为 Py2 属性名）。

## 利用步骤

1. 取得目标函数对象（可用 `dir()`/`globals()` 枚举当前模块，见关联卡）。
2. 取代码对象：Python 2 用 `f.func_code`，Python 3 用 `f.__code__`。
3. 看 `co_consts` 找硬编码常量/密钥；`dir(code)` 看 `co_varnames`/`co_names`/`co_argcount` 等元数据。
4. `dis.dis(code)`（或 `dis.dis(code.co_code)`）反汇编，按 LOAD_CONST/STORE_FAST/BUILD_* 等指令还原逻辑。
5. 若要改写行为：可手工构造 code object 替换 `__code__`（见关联卡）。

## PoC

```python
# 原文示例（Python 2.7 / IPython）
>>> def f3ck(asd):
...     a = 1
...     b = "asdasd"
...     c = ["asd", 1, None, {'1': 2}]
...
>>> f3ck.func_code
<code object f3ck at 0x7fc34444b930, file "<ipython-input-21-19425d1f6eea>", line 1>
>>> f3ck.func_code.co_argcount
1
>>> f3ck.func_code.co_consts
(None, 1, 'asdasd', 'asd', 2, '1')
>>> import dis
>>> dis.dis(f3ck.func_code.co_code)
          0 LOAD_CONST          1 (1)
          3 STORE_FAST          1 (1)
          6 LOAD_CONST          2 (2)
          9 STORE_FAST          2 (2)
         12 LOAD_CONST          3 (3)
         15 LOAD_CONST          1 (1)
         18 LOAD_CONST          0 (0)
         21 BUILD_MAP           1
         24 LOAD_CONST          4 (4)
         27 LOAD_CONST          5 (5)
         30 STORE_MAP
         31 BUILD_LIST          4
         34 STORE_FAST          3 (3)
         37 LOAD_CONST          0 (0)
         40 RETURN_VALUE
```

## 变体与关联

- 同源常量/字节码泄露卡：[[binary-pwn-sandbox-escape-python-generator-code-consts-leak]]（生成器 `gi_code` 常量池与 `gi_yieldfrom` 嵌套帧）、[[binary-pwn-sandbox-escape-python-coroutine-cr-frame]]（协程帧常量）、[[binary-pwn-sandbox-escape-python-codetype-manual-construct-opcode]]（手工构造 PyCodeObject/填 co_* 元数据并替换 `__code__` 执行任意字节码）。
- 用 `dis` 做检查的沙箱本身也可被绕：[[binary-pwn-sandbox-escape-python-dis-checker-break-bypass]]。
- 取当前模块/枚举函数：[[binary-pwn-sandbox-escape-python-dir-dict-sys-modules-main-module-enumeration]]。
- 边界：需要能拿到函数对象与属性访问；`func_code` 属性名仅 Python 2；不同版本字节码格式/opcode 不同；仅内省读取常量不直接给命令执行，需配合后续利用（如发现密钥后打开后门 eval）。

## 检测与防御

- 检测：沙箱内出现 `func_code`/`__code__`/`co_consts`/`co_code`/`dis.dis` 等属性或模块访问；异常读取代码对象属性。
- 防御：在受限环境中屏蔽函数/代码对象的 `__code__`/`co_*` 属性（如受限类型无法访问）与 `dis` 模块导入；不要把密钥/秘密作为字面量硬编码进代码（放外部配置/环境变量并隔离读取）；根本方案是进程/容器隔离 + 不在沙箱进程中保留敏感常量。
