---
id: ctf-crypto-rsa-factorial-square-divisor-count-private-exponent
title: RSA 私钥 d = τ((N!)²)+leak：由 (x+y)N! = xy 化成因子对，Legendre 公式求因子个数
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-factorial-square-divisor-count-d-recovery
tags:
- rsa
- number-theory
- legendre
- divisor-count
- factorial
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1119
  verified_at: '2026-12-13T05:07:17+08:00'
  notes: 本卡与原文 math_rsa 一致：(x+y)N!=xy 化为 (x-N!)(y-N!)=(N!)^2、tau((N!)^2)=prod(2a_i+1)、Legendre 求阶乘指数并按 key 取模累乘，d=d1+leak 解密；用原文数据独立复算 d1（613 bit）并成功解出明文（key 与明文中的平台标记已用占位符/未写入卡内）；无比赛名与泄漏字段
url: /docs/crypto/rsa/ctf-crypto-rsa-factorial-square-divisor-count-private-exponent/
draft: false
kb_aliases:
- math_rsa
- (x+y)n! = xy
- (n!)² 因子个数
- Legendre 因子计数
- d = d1 + leak
- 算术基本定理因子个数
---

## 一句话结论

题目若以 `(x+y)·N! = xy` 的关系构造私钥相关量，并泄露 `d = τ((N!)²) + leak`（d1 即 (N!)² 的因子个数、按题目 key 取模），可先把等式变形为 `(x−N!)(y−N!) = (N!)²` 确认计数对象，再按算术基本定理 `τ(M²) = ∏(2α_i+1)`、用 Legendre 公式求 N! 中每个素数的指数 α_i，累乘取模得到 d1，加上 leak 即私钥 d，常规 RSA 解密。

## 原理

- **等式变形**：由 `(x+y)·N! = xy` 展开移项可得 `xy − x·N! − y·N! + (N!)² = (N!)²`，即 `(x − N!)(y − N!) = (N!)²`——x、y 与 N! 的差恰好构成 (N!)² 的一对因子。题目中与这对因子相关的计数就是 (N!)² 的因子个数。
- **因子个数公式**：算术基本定理下 `M = ∏ p_i^{α_i}`，则 `M² = ∏ p_i^{2α_i}`，其正因子个数 `τ(M²) = ∏(2α_i + 1)`。本题 M = N!（示例 N = 1111111），所以只需要 N! 的素因子分解中各指数 α_i。
- **Legendre 公式**：`α_i = v_{p_i}(N!) = Σ_{k≥1} floor(N / p_i^k)`，O(log N) 求出每个素数的指数；筛出 N 以内全部素数后累乘 `(2α_i+1)`。
- **取模与私钥**：题目生成时把每个因子对 key 取模后再累乘（`d1 = ∏ (2α_i+1) mod key`，key 为某个固定字节串转成的整数），因此代码里需照抄这一 mod 语义；泄露值给出的是 `d − d1`（leak），`d = d1 + leak` 即私钥指数，`m = c^d mod n` 还原明文。
- **为什么成立**：所有量（N、key、leak、n、c、e）都公开，τ 是可计算函数，构造方式等价于把私钥的部分比特以数论函数形式公开；只要 d 与 φ(n) 或 λ(n) 匹配（题目保证），直接幂运算即可解密。

## 触发条件

- 题目源码/题面出现 `(x+y)*factorial(N) = x*y` 一类构造，并给出 `d = d1 + leak`（或私钥由某可计算计数 + 泄露量组成）。
- N 足够小（示例 N≈1.1×10^6，筛表与 Legendre 计算在秒级）；key 的定义（如固定字符串重复若干次转整数）可从源码复现。
- n、e、c 与 leak 均已知，e 与 d 匹配、可直接用 d 解密。
- 能把每个因子按题目 key 取模的语义完全照抄。

## 利用步骤

1. 从题面等式推出计数对象为 (N!)² 的因子个数（或题目直接说明 d1 定义）。
2. 筛出 N 以内所有素数；对每个素数用 Legendre 公式算 `α = Σ floor(N / p^k)`。
3. 按题目语义累乘：`d1 = ∏ ((2α_i + 1) mod key) mod key`（若题目不取模则直接累乘）。
4. `d = d1 + leak`，`m = pow(c, d, n)`，`long_to_bytes` 检查格式。

## PoC

```python
from Crypto.Util.number import bytes_to_long, long_to_bytes

def vp_factorial(n, p):          # Legendre: n! 中 p 的指数
    c, pk = 0, p
    while n >= pk:
        c += n // pk
        pk *= p
    return c

def d1_of_factorial_square(n, key):
    sieve = bytearray(b'\x01') * (n + 1)
    sieve[0:2] = b'\x00\x00'
    for i in range(2, int(n ** 0.5) + 1):
        if sieve[i]:
            sieve[i*i::i] = b'\x00' * (((n - i*i) // i) + 1)
    counter = 1
    for p in range(2, n + 1):
        if sieve[p]:
            counter = (counter * ((2 * vp_factorial(n, p) + 1) % key)) % key
    return counter

N = 1111111
key = bytes_to_long(b'<fixed-prefix>' * 11)   # 题目中的固定字节串
n, e, c, leak = ...                            # 题目给出
d = d1_of_factorial_square(N, key) + leak
print(long_to_bytes(pow(c, d, n)))
```

说明：按原文实例本地运行验证过（d1 约 613 bit，d=d1+leak 成功解出明文）。

## 变体与关联

- 变体：计数对象可能是 `τ(N!)`（不平方）、`σ((N!)²)`、素因子幂次加权等；先按等式与源码确认是哪个数论函数。
- 变体：key 可以是 flag 前缀、固定字符串重复或任意公开常量，取模语义以源码为准。
- 变体：私钥可能由 `d1 * leak`、`d1 ^ leak` 等组合，按题面调整。
- 关联：[[ctf-crypto-rsa-wilson-factorial-mod-prime-nextprime]]（阶乘/威尔逊定理相关的素数构造）。
- 关联：[[crypto-rsa-permutation-count-nextprime]]（可计算的组合计数再取 nextprime 作为素数）。
- 边界：N 太大（无法筛表/指数计算）时需换分段积性算法；d 与 φ 不匹配（e 非互素等）时需按 RSA 变体处理。

## 检测与防御

- 防御：私钥不得由公开可计算的数论函数（因子个数、阶乘指数等）+ 少量泄露量构造；私钥必须来自 CSPRNG。
- 检测：生成脚本中出现 factorial、divisor count、Legendre 等计算并与 d 组合，即视为私钥可恢复。
