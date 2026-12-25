---
id: ctf-crypto-z3-mod-linear-congruence-xgcd-pow-combination
title: z3 解 262 位 BitVec 的模 m 线性同余组（a,b,c∈(2^256,2^257)）+ 扩展欧几里得 Bezout 系数：负指数取模逆后 p^s1·q^s2 mod M 还原 flag
type: scenario
domain: ctf
path: ctf/crypto
technique: z3-mod-linear-congruence-xgcd-pow-combination
tags:
- ctf
- crypto
- z3
- linear-congruence
- extended-gcd
- modular-inverse
- modpow
cve: []
severity: low
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:28:14+08:00'
  notes: 已对照原文核对：BitVecs(a b c,262) + UGT/ULT 区间 (2^256,2^257) + 三条模 m 线性同余、while sat 循环取 gcd(A,B)==1、xgcd 负系数取模逆、pow(p,s1,M)*pow(q,s2,M) mod M 转字节的脚本与原文一致（m 258-bit 已复算）；原文仅附脚本与外部题解链接，confidence 记 low；无受影响版本（CTF 题），cve=[]。
url: /docs/ctf/crypto/ctf-crypto-z3-mod-linear-congruence-xgcd-pow-combination/
draft: false
kb_aliases:
- z3 模线性同余方程 指数还原
- BitVec 262 模 m 同余
- 扩展欧几里得 模幂组合
- xgcd 负指数 模逆
- z3 UGT ULT 区间约束
---

## 一句话结论

题目给大常数 `M, p, q, z, m, x, y` 与三条模 m 线性同余：`x=(a+3b) mod m`、`y=(b−5c) mod m`、`z=(a+8c) mod m`，且未知 `a,b,c ∈ (2^256, 2^257)`。用 z3（`BitVec(…, 262)` + `UGT/ULT` 区间 + `%` 取模）解出满足三式的 (a,b,c)，取 `gcd(A,B)=1` 的那组；再对 A、B 做扩展欧几里得拿到 Bezout 系数 s1,s2（s1·A+s2·B=1），系数为负时取相反数并把底数换成模逆（p←p⁻¹ mod M、q←q⁻¹ mod M），最后 `p^s1·q^s2 mod M` 转字节即 flag。

## 原理

- 原文解题脚本（Python，z3 + primefac + libnum）：

```python
from z3 import *
from primefac import *
import libnum

M=349579...44269        # 258-bit
p=240670...51238        # 258-bit
q=633858...95315        # 256-bit
z=213932...94587
m=282832...96299        # 258-bit, 2^257 < m < 2^258
x=254732...95858
y=261877...34080

a, b, c = BitVecs('a b c', 262)
s = Solver()
s.add(UGT(a, pow(2, 256, m)))
s.add(ULT(a, pow(2, 257, m)))     # b、c 同样两句
s.add(x == (a + b * 3) % m)
s.add(y == (b - c * 5) % m)
s.add(z == (a + c * 8) % m)
while s.check() == sat:
    A, B = s.model()[a].as_long(), s.model()[b].as_long()
    if gcd(A, B) == 1:
        break
s1, s2, tmp = libnum.xgcd(A, B)
if s1 < 0:
    s1 = -s1
    p = modinv(p, M)
    if p < 0: p += M
elif s2 < 0:
    s2 = -s2
    q = modinv(q, M)
    if q < 0: q += M
m = (pow(p, s1, M) * pow(q, s2, M)) % M
print libnum.n2s(m)
```

- **建模**：m 是 258-bit（2^257 < m < 2^258），所以 `pow(2,256,m)=2^256`、`pow(2,257,m)=2^257`——`UGT(a, 2^256)` 且 `ULT(a, 2^257)` 即把 a 夹在 (2^256, 2^257) 之间（b、c 同）。三条式子是 `a+3b≡x`、`b−5c≡y`、`a+8c≡z (mod m)` 的线性同余；z3 的位向量宽度取 262（比 258 位模数多出头部，避免溢出/符号问题）。
- **多解与筛选**：模方程在 256~257 位区间内可能有多个 (a,b,c) 解，脚本 `while s.check()==sat` 反复取模型，直到 `gcd(A,B)==1`（为下一步 Bezout 系数存在）。
- **扩展欧几里得**：`xgcd(A,B)` 给出 Bezout 系数 s1,s2 使 `s1·A + s2·B = 1`。若系数为负，则 `p^{s1} ≡ (p^{-1})^{|s1|} (mod M)`：脚本把 s1 取反并 `p = modinv(p, M)`（`elif s2<0` 同理对 q）。
- **合成**：`m = p^{s1}·q^{s2} mod M` → `libnum.n2s` 转字节即 flag。原文只给这段脚本与外部题解链接，未在文中展开为什么这组幂能等于 flag（依脚本复述）。

## 触发条件

- 题目给出模 m 的线性同余关系与足够大的边界约束，可建模为位向量/整数方程；
- 方程有多解，需筛选满足后续条件（gcd=1）的解；
- 需要把两条已知量的 Bezout 组合用模幂拼回明文（负指数用模逆）。

## 利用步骤

1. 收集常数：M, p, q, z, m, x, y。
2. z3 建模：`BitVecs('a b c', 262)`；`UGT/ULT` 夹区间 (2^256, 2^257)；三式 `x == (a + b*3) % m`、`y == (b - c*5) % m`、`z == (a + c*8) % m`。
3. 循环 `s.check()==sat` 取模型，取 `A = a, B = b`，直到 `gcd(A,B)==1`。
4. `s1,s2,tmp = xgcd(A,B)`；`s1<0` 时 `s1=-s1; p=modinv(p,M)`；`s2<0` 时同理对 q。
5. `pow(p,s1,M)*pow(q,s2,M) % M` → `libnum.n2s` → flag。

## PoC

```python
from z3 import *
from math import gcd
from sympy import mod_inverse
import libnum

M, p, q = int('...'), int('...'), int('...')
z, m, x, y = int('...'), int('...'), int('...'), int('...')

a, b, c = BitVecs('a b c', 262)
s = Solver()
for v in (a, b, c):
    s.add(UGT(v, pow(2, 256, m)))
    s.add(ULT(v, pow(2, 257, m)))
s.add(x == (a + b * 3) % m)
s.add(y == (b - c * 5) % m)
s.add(z == (a + c * 8) % m)

while s.check() == sat:
    A, B = s.model()[a].as_long(), s.model()[b].as_long()
    if gcd(A, B) == 1:
        break

g, s1, s2 = libnum.xgcd(A, B)   # 视 libnum 返回顺序而定，目标：s1*A + s2*B = 1
if s1 < 0:
    s1 = -s1; p = mod_inverse(p, M)
if s2 < 0:
    s2 = -s2; q = mod_inverse(q, M)
flag = (pow(p, s1, M) * pow(q, s2, M)) % M
print(libnum.n2s(flag))
```

## 变体与关联

- [[ctf-crypto-z3-short-input-128bit-state-constraint]]：z3 解位向量约束的另一类题。
- [[ctf-crypto-lll-linear-congruence-two-small-unknowns-2d]]：模线性同余 + 小未知数的格方法（z3 解不动时改 LLL）。
- 变体：约束换整数/Real、取模换成 `% 2^k`；多解可用格或附加约束筛选。
- 边界：原文未解释最终模幂组合的数学依据（仅脚本），照抄脚本可重现；若 z3 解集很大需换代数消元或格。

## 检测与防御

- CTF 题手法，不涉线上漏洞。出题侧应避免给出「足够约束+可枚举多解」的方程；或把未知量抬到无法用 SMT 求解的规模。
