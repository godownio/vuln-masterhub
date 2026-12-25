---
id: ctf-reverse-python-codetype-code2-uncompyle6-direct-decompile-z3
title: 动态 CodeType 校验函数的反编译：没有 pyc 可造，直接构造 xdis Code2 调 uncompyle6.main.decompile（绕开非 ASCII 标识符），再用 z3 解校验约束
type: scenario
domain: ctf
path: ctf/reverse
technique: python-code2-uncompyle6-direct-decompile-z3
tags:
- reverse
- python
- bytecode
- codetype
- uncompyle6
- xdis
- z3
- decompile
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1431
  verified_at: '2026-12-20T16:15:48+08:00'
  notes: '已对照原文核对：verify_flag.__code__ = CodeType(...) 动态替换、xdis.Code2 字段与 uncompyle6.main.decompile(2.7, ..., code_objects={co: co}, magic_int=62211) 调用、反编译后的异或/求和/反转/比较常量约束与 z3 求解均与原文一致（flag 前缀常量已脱敏为 flag{）；未实测。'
url: /docs/ctf/reverse/ctf-reverse-python-codetype-code2-uncompyle6-direct-decompile-z3/
draft: false
kb_aliases:
- 动态 __code__ 反编译
- CodeType 构造码对象反编译
- xdis Code2 直接 decompile
- uncompyle6.main.decompile 手工调
- 非 ASCII 标识符 pyc 反编译失败
- Python 字节码约束 z3
---

## 一句话结论

题目不改磁盘上的 .py，而是在脚本里执行 `verify_flag.__code__ = verify_flag.__code__.__class__(argcount, nlocals, stacksize, flags, 字节码, consts, names, varnames, ...)` 把校验逻辑换成硬编码的代码对象；没有 .pyc 文件可用、手工拼 pyc 又会因非 ASCII 标识符而失败，此时用 `xdis.code.Code2` 直接装出码对象并调用 `uncompyle6.main.decompile(version, co, ...)` 即可得到源码，再把源码里的异或/求和/反转/比较常量约束交给 z3 解出 flag。

## 原理

- **types.CodeType 可以手工构造**：Python 的 code 对象是普通对象，`func.__code__.__class__(argcount, nlocals, stacksize, flags, codestring, constants, names, varnames, filename, name, firstlineno, lnotab, freevars, cellvars)` 能直接造出任意字节码的代码对象；题目在 import 时把它赋给 `verify_flag.__code__`，于是磁盘上没有 `.pyc` 可读，反编译器/反汇编器面对的是一个“活”对象。
- **uncompyle6 有两条入口**：常规入口吃 `.pyc` 文件（要 magic、时间戳、marshal 出来的 code object 和 lnotab 等头部），需要先 `marshal.loads` 再走版本识别。若手工拼 pyc：Python 2.7 的 marshal 格式、lnotab 用 1 字节长度编码、非 ASCII 标识符（如 `à¡µà¡µHA`）在写文件/编码环节很容易失败。
- **直接入口**：`uncompyle6.main.decompile(version, co, out, ...)` 本身就是以 code 对象为输入的；用 `xdis.code.Code2(argcount, 0, nlocals, stacksize, flags, code, consts, names, varnames, filename, name, firstlineno, lnotab, (), ())` 包装题目给出的各字段，传 `code_objects={co: co}`、`version=2.7`、`magic_int=62211`，就绕过了 pyc 解析。
- **反编译后的校验是一组可符号化的约束**：如 `inval = map(ord, flag)`、`s = sum(inval)`、`s % len == 9`、`chr(s//len) == 'h'`、`flag_enc = [x ^ s//len]`、`ROFL = reversed(flag_enc)`，随后多组 `for i in range(5): for j in range(4)` 的异或/累加，最后与若干常量比较（`''.join(map(chr, KYRYK)) != '...'`、`tuple(QQRTW) != (...)` 等）。
- **z3 建模**：每个 flag 字符设 BitVec 8/16 位，按反编译得到的顺序重放这些异或/累加，把每个比较常量写成等式 —— 校验不含分叉依赖（返回 False 的分支可以忽略），`solve()` 一次出解；也可手算逆推（累计量与异或量互相独立）。

## 触发条件

- 题目用 `__code__ = CodeType(...)`（或 `func.__code__.__class__(...)`）动态替换函数体，磁盘上没有对应 .pyc；
- 已知字节码对应的 Python 版本（本例 2.7），本地有匹配版本的 uncompyle6/xdis；
- 校验逻辑是线性/逐位可约束的（异或、求和、模、常量比较），适合 z3。

## 利用步骤

1. 从题目脚本里抄出构造 CodeType 的全部参数：argcount、nlocals、stacksize、flags、code（bytes）、consts、names、varnames、filename、name、firstlineno、lnotab。
2. 若走 pyc 路线失败（写 header 报错、非 ASCII 标识符损坏），改用直接入口：
   - `co = xdis.code.Code2(argcount, 0, nlocals, stacksize, flags, code, consts, names, varnames, filename, name, firstlineno, lnotab, (), ())`
   - `uncompyle6.main.decompile(2.7, co, sys.stdout, None, False, timestamp, False, code_objects={co: co}, source_size=None, is_pypy=False, magic_int=62211, mapstream=None, do_fragments=None)`
3. 阅读反编译结果，整理约束（字符集范围、总长、前缀/后缀、异或/累加/反转关系）。
4. 用 z3 建 BitVec 变量与等式，`solve()` 出 flag；回代原脚本验证。
5. 若 z3 解出多解，补上可打印字符范围（`0x20 < x < 0x7f`）与前缀约束唯一化。

## PoC

```python
import sys
from xdis.code import Code2
import uncompyle6

co = Code2(
    argcount=1, nlocals=20, stacksize=9, flags=67,
    code=b'...',           # 题目脚本里的字节码字节串
    consts=(None, 0, 'flag{', '}', 1, ...),
    names=('True', 'len', 'ord', 'chr', 'list', 'reversed', 'join', ...),
    varnames=('inval', 'c', 'l', 's', ...),
    filename='flag.py', name='verify_flag', firstlineno=1337,
    lnotab=b'...', freevars=(), cellvars=(),
)
uncompyle6.main.decompile(
    2.7, co, sys.stdout, None, False, 0, False,
    code_objects={co: co}, source_size=None, is_pypy=False,
    magic_int=62211, mapstream=None, do_fragments=None,
)
```

```python
# z3 骨架：反编译出 verify_flag 后按顺序重放约束
from z3 import *
xs = [BitVec(f'x{i}', 16) for i in range(24)]
s = Solver()
for x in xs:
    s.add(x > 0x20, x < 0x7f)
s.add(sum(xs) == 2505)                       # 由 s % l == 9 与 chr(s//l) 反推
enc = [x ^ 104 for x in xs]                  # sdl = s // l = 104
# ... 逐条重放 Kerckhoff 式的 xor/累加/反转，把比较常量写成等式 ...
# print(s.check(), s.model())
```

说明：仅用于授权测试/竞赛环境；占位符处按题目实际数据替换。

## 变体与关联

- 关联 [[ctf-reverse-pyc-pycdc-fail-uncompyle6-module-constant-extract]]：那边是对真实 .pyc 用 pycdc→uncompyle6 回退；本卡是连 .pyc 都没有、直接以 Code2 调 decompile。
- 关联 [[code-analysis-reverse-unpacking-pycdas-constants-key-disassembly]]：pycdas 直接反汇编、读 Constants/Names 表；本卡是拿到伪源码后用 z3。
- 关联 [[web-python-codetype-function-code-hijack]]：同是 types.CodeType 构造 `__code__`，那边是攻击侧替换函数、这边是逆向侧还原。
- 变体：Python 3 下 `CodeType.replace(...)` / `code.replace(co_code=...)` 生成的函数同理，uncompyle6 3.x 用 `uncompyle6.main.decompile(3.x, co, ...)`；或先用 `dis.dis(co)` 看 opcode 再手推。
- 边界：字节码版本与工具不匹配、或校验含大量非线性运算/查表时，z3 可能超时，需回到纯逆向或 angr。

## 检测与防御

- 出题侧：动态 `__code__` 赋值只是麻烦，不是防护；如需隐藏逻辑，应避免把可符号化的简单约束留在字节码里（加哈希/S 盒/非线性混合），让 z3 不可行。
- 分析侧：脚本里 `__code__` 赋值/`CodeType(` 立刻警觉：先提取参数，再试 `dis.dis` 与 Code2+uncompyle6 两条路。
- 通用防护：代码完整性校验（签名/哈希）防止运行期替换 `__code__`。
