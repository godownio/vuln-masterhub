---
id: ctf-reverse-64bit-mul-mod-recurrence-xor-z3-bitvec
title: a = 1337·a mod 133713371337 的 64 位乘法取模 keystream 异或输入：z3 BitVec 逐字节约束求初值
type: scenario
domain: ctf
path: ctf/reverse
technique: 64bit-mul-mod-recurrence-xor-z3-bitvec
tags:
- ctf
- reverse
- z3
- bitvec
- recurrence
- modulo
- keystream
- xor
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1336
  verified_at: '2026-12-17T00:00:45+08:00'
  notes: 已对照原文全文核对：encode 中 temp[i]=a1^s[i]、a1=mod(1337*a1,133713371337)、s=tsebehtsignisrever、18 字节 const/key 与 z3 BitVec 约束脚本均与原文一致；无比赛名/题目名/来源 URL；无版本信息；dedup 复核仅 related 候选非同链。
url: /docs/ctf/reverse/ctf-reverse-64bit-mul-mod-recurrence-xor-z3-bitvec/
draft: false
kb_aliases:
- 64 位乘法取模递推
- 1337 mod 133713371337
- 大整数取模 XOR keystream
- z3 BitVec 64 位求初值
- 乘法同余 keystream
---

## 一句话结论

程序把十六进制输入作为 64 位整数 a，逐字节计算 `temp[i] = a_low ^ s[i]`（s 为固定字符串 `tsebehtsignisrever`），每步后 `a = (1337 * a) mod 133713371337`，最后把 temp 与固定常量比较；用 z3 的 64 位 BitVec 表示初始 a，逐字节加 `(a & 0xff) == const[i] ^ s[i]` 约束并在每步把 a 更新为 `(a * 1337) % 133713371337`，求解初值并转十六进制输入即可。32 位程序里手写的 64 位取模无需读懂。

## 原理

- **encode 结构**：`a1 = 输入(64 位)`；循环 `temp[i] = a1 ^ s[i]; a1 = mod(1337 * a1, 133713371337)`（s 为只读字符串，样本 `tsebehtsignisrever`，即 `reversingisthebest` 的逆序存储）。
- **每步只暴露低 8 位**：比较常量 = temp，因此 `a_i & 0xff = const[i] ^ s[i]`；而 a_{i+1} 由 a_i 完整决定。
- **为什么用 z3**：a 是 64 位、模数 133713371337 超出 32 位，32 位样本里用两个 dword 手写大整数乘法/取模（伪代码充满进位处理）；与其逆推该实现，不如把整个递推建模为 64 位 BitVec 运算，让 SMT 求解器在每步低 8 位约束下求初始 64 位值。
- **可解性**：约束长度等于 key 字符串长度（18 字节）；每个约束只固定低 8 位，18×8=144 位约束远多于 64 位未知数，样本中 z3 返回唯一 sat 解。
- 求解后按程序输入格式（十六进制）发送。

## 触发条件

- 输入按十六进制解析为 64 位整数（`strtoull`/手写解析），校验基于由该值递推生成的字节流。
- 递推为“乘常数后取大模数”（线性同余）且每步仅取低字节与输入/固定串异或。
- 能静态提取 key 字符串与最终比较常量（或从比较点动态 dump）。

## 利用步骤

1. 反汇编确认输入解析为 64 位整数、递推式 `a = (1337 * a) mod 133713371337`、每步取低字节与固定字符串异或后写 temp。
2. 提取固定字符串 s（如从只读数据段读出 `tsebehtsignisrever`）与比较常量数组 const。
3. 用 z3 建 64 位 BitVec a：对每步 `const[i] ^ s[i] == a & 0xff`，然后 `a = (a * 1337) % 133713371337`（BitVec 上用 URem）。
4. `solver.check()` 为 sat 时取初始 a 的值，按样本要求格式（`hex(value)`）作为输入。
5. 本地/远程验证：程序比较通过即得 flag。
6. 若 z3 对连续乘法取模求解较慢，可增加对 a 的高位范围/已知前缀约束，或分段求解（每步低字节固定后，下一状态也部分已知）。

## PoC

```python
from z3 import BitVec, Solver, URem, sat

const = [0xCA, 0x3D, 0x3B, 0x5B, 0x4C, 0x9D, 0xD2, 0xCB, 0xDD, 0x17, 0x8D, 0xDC, 0xB9, 0x49, 0x3B, 0xEA, 0x12, 0x25]
key = [0x74, 0x73, 0x65, 0x62, 0x65, 0x68, 0x74, 0x73, 0x69, 0x67, 0x6E, 0x69, 0x73, 0x72, 0x65, 0x76, 0x65, 0x72]  # "tsebehtsignisrever"

a = BitVec('a', 64)
s = Solver()
for i in range(len(key)):
    s.add((a & 0xff) == (const[i] ^ key[i]))
    a = URem(a * 1337, 133713371337)      # 等价于原文的 (a*1337) % 133713371337

assert s.check() == sat
m = s.model()
print(hex(m[m[0]].as_long()))             # 把初值按程序要求以十六进制发送
```

## 变体与关联

- 变体：递推改成 `a = (a * k + c) mod M`（带加法）时同样可建模；若模不互素导致多解，用输出格式/额外字节约束筛解。
- 变体：每步异或的是 s[i] 之外的运行时常量（如 i、位置相关值），按实际表达式替换约束。
- 关联：[[ctf-reverse-nibble-carry-chain-lcg-xor-inverse]]（LCG keystream 与 XOR 的逆推）。
- 关联：[[ctf-reverse-z3-constraint-equation-solve]]（z3 求解约束方程的通用做法）。
- 关联：[[ctf-reverse-z3-bitvec-popcount-splitmix64]]（BitVec 位运算建模的同类思路）。
- 边界：若递推为非线性（如取指定位、查表），z3 建模可能超时，需改动态方法或分段爆破。

## 检测与防御

- 对分析方：识别“大模数乘法递推 + 低字节异或 + 常量比较”的结构，直接把整个递推交给 SMT 求解；32 位手写 64 位算术不必逐指令硬啃。
- 对防护方（反分析）：可增加多解（仅暴露少量位）、用非线性混合或运行时随机初值，提高符号求解难度；但在可运行样本上仍可通过动态取流绕过。
- 检测特征：伪代码中出现 64 位乘法配合条件减模/双 dword 进位；每轮只 `& 0xff` 后异或只读字符串。
