---
id: ctf-reverse-batch-funcn-linear-equations-idapython-z3
title: 海量小型校验函数批量提等式：IDAPython 遍历 funcN 反编译 + 正则生成 z3 约束求解 flag（angr explore 替代方案）
type: scenario
domain: ctf
path: ctf/reverse
technique: idapython-batch-hexrays-linear-z3
tags:
- ctf
- reverse
- z3
- idapython
- hexrays
- constraint-solving
- angr
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1036
  verified_at: '2026-12-10T09:02:13+08:00'
  notes: 已对照原文核对：IDAPython 遍历 func\d+ + ida_hexrays.decompile + 正则提取 *(char*)(a1+off) 等式、z3 BitVec(8) 60 变量求解、angr explore(0x40439F/0x4011B1) 替代脚本与原文一致；base() 前缀 flag 与 a[42]==a[0] 约束已写入卡内；dedup 候选均为单函数 z3/angr 基础卡，本卡为跨数百函数批量提取自动化，独立成卡成立；未验证：未运行脚本
url: /docs/ctf/reverse/ctf-reverse-batch-funcn-linear-equations-idapython-z3/
draft: false
kb_aliases:
- AngerIssues
- 批量提取校验等式
- funcN 批量反编译
- IDAPython 正则生成 z3 约束
- angr 替代
---

## 一句话结论

当校验被拆成数百个微小函数（`func0..func239`，每个只做 `input[i] == input[j] ± const` 的字节关系比较）时，不必逐个函数手抄，也不必一上来就上 angr：用 IDAPython 遍历名字匹配 `funcN` 的函数、`ida_hexrays.decompile` 批量反编译，用正则把每个函数里的等式转成 `s.add(a[i] == a[j] ± const)`（8 位 BitVec），再补上已知前缀/长度约束，z3 一次求解即可还原 60 字节 flag；angr 符号执行是通用但更重的替代方案。

## 原理

- **题目结构**：`main` 读取输入后调用 `checks()`，后者依次调用 `base()` 与 `func0~func239`；每个函数只校验输入中两个字节的关系（如 `input[12] == input[24] + 39`），任一不满足即进 `errorFunc()`。240 条 8 位线性关系对 60 个未知字节构成可解约束系统。
- **为什么批量提取**：240 个函数的反编译文本形态高度一致（`*(char *)(a1 + off1)` 与 `*(char *)(a1 + off2) ± const` 比较），适合用 IDAPython 遍历 + 正则匹配自动化；手工抄 240 条既慢又易错。
- **为什么 z3 而不是 angr**：`angr` 需要对整个二分检查链做符号执行（`explore(find=成功地址, avoid=错误地址)`，stdin 注入 60 个符号字节），路径数多、速度慢；而静态提取出的是一组 8 位线性方程，`BitVec(8)` 建模一次 `solver.check()` 即可，且加减回绕语义与 C 的 `char` 运算一致。
- **约束补全**：单靠函数等式可能多解或欠定，用题目已知信息收紧——`base()` 直接检查 `a[0..3]` 为固定前缀（如 `flag`）、固定长度、`a[42]==a[0]` 等；z3 `sat` 后按变量列表顺序 `chr(model.eval(a[i]).as_long())` 输出。
- **正则的边界**：该方法依赖 Hex-Rays 输出文本的规律性；若等式形态多变（property 访问、含乘除/位运算、被内联或混淆），需要改为按函数语义解析或回退到 angr/动态调试。

## 触发条件

- 二进制可被 IDA Hex-Rays 正常反编译；校验函数数量多但每个很小、结构同质。
- 函数名/顺序有规律（如 `funcN`）或可据 `checks()` 调用序列枚举。
- 输入长度固定、存在已知前缀/格式（用于消除多解）。
- 本机有 IDAPython 环境与 `z3-solver`；可选 angr 作为替代。

## 利用步骤

1. 静态定位 `main → checks → base/func0..funcN`，确认输入长度与固定前缀检查。
2. 运行 IDAPython 脚本：遍历 `idautils.Functions()`，`idc.get_func_name` 匹配 `func\d+`，`ida_hexrays.decompile(ea)` 取伪代码文本，用正则提取 `*(char *)(a1 + off1) … *(char *)(a1 + off2) op const`，打印/收集成 `s.add(a[off1] == a[off2] op const)`。
3. 把收集到的约束写入 z3：`a = [BitVec(f"a{i}", 8) for i in range(60)]`，逐条 `s.add`；补上前缀（如 `a[0..3]` 字符）、长度与 `base()` 里的额外关系。
4. `s.check()==sat` 后遍历变量列表输出字符；重跑二进制验证。
5. 若不想写提取脚本：用 angr 对 stdin 注入 60 个符号字节，`explore(find=成功地址, avoid=errorFunc 地址)`，取 `posix.dumps(0)`。

## PoC

```python
# IDAPython：批量反编译 funcN 并打印 z3 约束（在 IDA 内运行）
import re, idautils, idc, ida_hexrays
pattern = re.compile(
    r"\*\(char\s*\*\)\(a1\s*\+\s*(\d+)\)[\s\S]*?"
    r"\*\(char\s*\*\)\(a1\s*\+\s*(\d+)\)\s*([-+])\s*(\d+)"
)
for ea in idautils.Functions():
    if not re.match(r"func\d+", idc.get_func_name(ea)):
        continue
    try:
        cfunc = ida_hexrays.decompile(ea)
    except ida_hexrays.DecompilationFailure:
        continue
    m = pattern.search(str(cfunc))
    if m:
        print(f"s.add(a[{m.group(1)}] == a[{m.group(2)}] {m.group(3)} {m.group(4)})")
```

```python
from z3 import *
s = Solver()
a = [BitVec(f"a{i}", 8) for i in range(60)]
s.add(a[12] == a[24] + 39)      # 其余约束由上述脚本批量产生
s.add(a[1] == a[32] + 50)
s.add(a[0] == 102, a[1] == 108, a[2] == 97, a[3] == 103)  # 已知前缀 flag
s.add(a[0] == a[42])
if s.check() == sat:
    m = s.model()
    print(''.join(chr(m.eval(a[i]).as_long()) for i in range(60)))
```

```python
# angr 替代：stdin 符号化 + explore
import angr, claripy
p = angr.Project('./original')
chars = [claripy.BVS(f'flag_{i}', 8) for i in range(60)]
flag = claripy.Concat(*chars + [claripy.BVV(b'\n', 8)])
st = p.factory.entry_state(stdin=flag)
sm = p.factory.simulation_manager(st)
sm.explore(find=0x40439F, avoid=0x4011B1)
if sm.found:
    print(sm.found[0].posix.dumps(0).decode())
```

## 变体与关联

- 关联：[[ctf-reverse-z3-constraint-equation-solve]] 是单函数/整段伪代码里"抄等式 + z3"的基础卡，本卡把提取环节升级为跨数百个函数的 IDAPython 批量自动化；[[ctf-reverse-matrix-permutation-xor-conditional-breakpoint-z3]] 是另一个"IDAPython 辅助取系数 + z3"的动态版本（条件断点取矩阵系数）。
- 关联：angr 系列 [[ctf-reverse-angr-symbolic-registers-manual-stack-input]]、[[ctf-reverse-angr-constraints-avoid-path-explosion]]、[[ctf-reverse-angr-simfile-symbolic-file-input]]：当静态提取困难时改走符号执行。
- 变体：函数命名无规律时按 `checks()` 调用序列/交叉引用枚举；等式含乘法/位运算时换 `BitVec` 位宽与运算语义；多解时追加已知前缀、可打印字符范围约束，或枚举模型。
- 边界：Hex-Rays 反编译失败/文本形态不统一时正则失效；约束不足会多解；`char` 溢出需用 8 位 BitVec 而非 Int。

## 检测与防御

- 解题视角：先用 z3 静态解，失败再上 angr/动态调试；解出后重跑样本确认全部等式成立。
- 出题/防御视角：把线性字节关系拆成大量小函数只是增加人工成本，自动化提取 + SMT 可以批量击穿；提高门槛应引入非线性变换（S 盒、模乘、哈希）、运行时派生常量、函数内联/混淆与反调试。
- 检测信号（真实样本）：二进制造出数百个同构小函数、每个只比较输入两个字节的固定差值，通常是自动生成的校验/授权逻辑，可作为逆向自动化的优先目标。
