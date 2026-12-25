---
id: crypto-rsa-linear-combination-leak-product-zero-lll
title: RSA 线性组合泄露 c1=a·p+q、c2=p+b·q：展开 (c1−q)(c2−p)≡0 mod n，低比特枚举 + LLL 恢复因子
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-linear-combination-hint-product-zero-lll-lowbits
tags:
- crypto
- rsa
- hint-leak
- lll
- lattice
- factorization
- low-bits
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:38:01+08:00'
  notes: 已对照原文与图片核对；独立验证文中恢复的 p 整除 n 且 e=0x10001 解密得可读 flag；低比特拆分与格基推导正确
url: /docs/crypto/rsa/crypto-rsa-linear-combination-leak-product-zero-lll/
draft: false
kb_aliases:
- a*p+q 与 p+b*q 泄露
- 线性组合 hint RSA
- 乘积为零模 n
- 低比特枚举 LLL 分解
- (c1-q)(c2-p)≡0
---

## 一句话结论

当 RSA 模数 `n=p*q` 的两个泄露值形如 `c1 = a*p + q`、`c2 = p + b*q`（`a、b` 为大数且无需已知）时，有 `c1 ≡ q (mod p)`、`c2 ≡ p (mod q)`，故 `(c1−q)(c2−p) ≡ 0 (mod n)`；展开后是关于 `p、q` 的线性同余式，把 `p、q` 拆成低 `j` 位与小爆破 `i、j` 后，用 4 维格做 LLL 即可恢复 `p` 的高位，进而分解 `n` 并解密。

## 原理

- **乘积为零的构造**：`c1 = a*p + q` 模 `p` 等于 `q`，`c2 = p + b*q` 模 `q` 等于 `p`，于是 `(c1 − q)` 被 `p` 整除、`(c2 − p)` 被 `q` 整除，两者乘积被 `p*q = n` 整除。
- **展开成线性同余**：`(c1−q)(c2−p) = c1*c2 − c1*p − c2*q + p*q ≡ c1*c2 − c1*p − c2*q (mod n)`，即 `c1*p + c2*q ≡ c1*c2 (mod n)`。未知量只剩 `p、q`。
- **低比特拆分**：令 `p = 2^j * p_h + i`、`q = 2^j * q_h + j0`，其中 `i、j0 ∈ [0, 2^j)` 很小（例中 `j=2`，共 16 种组合）。代入得
  `2^j*(c1*p_h + c2*q_h) ≡ c1*c2 − c1*i − c2*j0 (mod n)`。
- **为什么 LLL 能解**：`p_h、q_h` 各约 1024−j 位，上式是一个模 `n` 的二维小未知线性方程。构造格基
  `[1,0,0,2^j*c2]`、`[0,1,0,2^j*c1]`、`[0,0,2^(1024−j), c2*i+c1*j0−c1*c2]`、`[0,0,0,n]`，
  组合向量 `(p_h, q_h, 2^(1024−j), 0)`（最后一维通过取 `k*n` 抵消）是格中异常短的向量；LLL 还原出 `p_h` 后 `p = 2^j*|p_h| + i`，用 `n % p == 0` 验证。
- **a、b 不需要知道**：攻击只用 `c1、c2、n` 与低比特枚举；`a、b` 只决定泄露值的大小。

## 触发条件

- 已知 `n` 与两个泄露值 `c1 = a*p + q`、`c2 = p + b*q`（或同构的线性组合形式），`a、b` 任意大。
- `p、q` 为 `n` 的素因子，`p*q = n`，且 `c1、c2` 确实按上述方式构造。
- 低 `j` 位可爆破（`j` 小，如 2~8），`p_h` 的位宽约 `bitlen(p)−j`，使目标向量相对格基足够短。
- 无其他因子或额外结构也可先按本方法分解出 `p`。

## 利用步骤

1. 确认泄露形态：`c1 mod p = q`、`c2 mod q = p`，构造 `(c1−q)(c2−p) ≡ 0 (mod n)` 并展开为 `c1*p + c2*q ≡ c1*c2 (mod n)`。
2. 选择低比特数 `j`（题中 `j=2`），枚举 `i, j0 ∈ [0, 2^j)`。
3. 对每组 `(i, j0)` 构造上述 4 维格，做 LLL，取最短向量的第一分量 `p_h`。
4. 计算 `p = 2^j*abs(p_h) + i`，检查 `n % p == 0`；命中后 `q = n // p`。
5. 常规 RSA 解密：`d = inverse(e, (p−1)(q−1))`，`m = pow(c, d, n)`。

## PoC

```python
# Sage
n, c1, c2 = ...   # c1 = a*p + q, c2 = p + b*q
j = 2
for i in range(2**j):
    for j0 in range(2**j):
        L = Matrix(ZZ, [
            [1, 0, 0, 2**j * c2],
            [0, 1, 0, 2**j * c1],
            [0, 0, 2**(1024 - j), c2 * i + c1 * j0 - c1 * c2],
            [0, 0, 0, n],
        ])
        v = L.LLL()[0]
        p = 2**j * abs(v[0]) + i
        if p > 1 and n % p == 0:
            q = n // p
            print(p, q)
            break
```

说明：`1024` 为本题素因子位宽，实际题按 `bitlen(p)` 替换；`v[0]` 为 `p_h`，符号不影响。

## 变体与关联

- **泄露形式变体**：`c1 = a*p − q`、`c2 = −p + b*q` 等同余关系仍可构造类似乘积为零的多项式；先写成模 `p`、模 `q` 的余数再乘。
- **小系数线性 hint**：若 hint 是 `p、q` 的小系数组合而非常数项携带大系数，可直接枚举系数抵消后 gcd，见 [[crypto-rsa-two-linear-hints-small-coefficient-gcd]]。
- **部分位泄露 + Coppersmith**：若泄露的是 `p` 的高位/低位而非线性组合，见 [[crypto-rsa-pem-pq-highbits-bivariate-coppersmith]]、[[crypto-rsa-partial-plaintext-high-bits-coppersmith]]。
- **关联**：[[ctf-crypto-rsa-ot-linear-relation-v-coppersmith-factor]]（同属线性关系泄露，但用 Coppersmith 取因子）。
- **边界**：低比特枚举范围必须覆盖真实 `i、j0`；若 `p、q` 位宽差距大或 `j` 选得过大，格维/向量长度变化需重新推导 `2^(bitlen(p)−j)` 的缩放。

## 检测与防御

- 不要把任何 `a*p+q`、`p+b*q` 形式的中间值输出给外部；线性组合泄露足以在多项式时间内分解模数。
- RSA 实现应使用标准库，避免自定义"提示值/校验值"暴露模因子的线性关系。
- 检测：接口返回值与模数存在线性同余关系、`(c1*c2 − c1*p − c2*q) mod n = 0` 可用小规模格验证，均为高风险信号。
