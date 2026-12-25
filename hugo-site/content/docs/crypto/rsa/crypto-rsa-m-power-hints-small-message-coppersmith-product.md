---
id: crypto-rsa-m-power-hints-small-message-coppersmith-product
title: m^p 与 m^q 双提示且明文很小：构造 (m−c1)(m−c2)≡0 mod n，Coppersmith 小根直接恢复 m
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-m-power-p-q-hints-small-message-coppersmith-product
tags:
- crypto
- rsa
- coppersmith
- small-roots
- hint-leak
- fermat
- plaintext-recovery
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1125
  verified_at: '2026-12-13T06:38:07+08:00'
  notes: 已对照原文核对；独立验证 (m-c1)(m-c2) mod n 为零且解出 flag 后半段；二次多项式小根推导正确
url: /docs/crypto/rsa/crypto-rsa-m-power-hints-small-message-coppersmith-product/
draft: false
kb_aliases:
- m^p 与 m^q 双提示
- (m-c1)(m-c2)≡0
- 双提示 Coppersmith 小根
- 无需 e 直接恢复明文
- 两个线性因子乘积模 n
---

## 一句话结论

当题目给出 `n=p*q`、`c1=m^p mod n`、`c2=m^q mod n`，且明文 `m` 相对 `n` 很小（如 200 位以内）时，由费马小定理有 `c1 ≡ m (mod p)`、`c2 ≡ m (mod q)`，于是 `(m−c1)(m−c2) ≡ 0 (mod n)`；把它写成模 `n` 的二次多项式 `f(x)=(x−c1)(x−c2)`，用 Coppersmith 求小根即可直接恢复 `m`——不需要 `e`，也不需要其它密文。

## 原理

- **两个提示分别是模 p、模 q 的明文**：`c1 = m^p mod n`，在模 `p` 下由费马小定理 `m^p ≡ m (mod p)`（`p ∤ m`），所以 `c1 ≡ m (mod p)`；同理 `c2 ≡ m (mod q)`。
- **乘积为零**：`m−c1` 是 `p` 的倍数，`m−c2` 是 `q` 的倍数，两者乘积同时被 `p`、`q` 整除，即 `(m−c1)(m−c2) ≡ 0 (mod n)`。
- **多项式小根**：展开为 `f(x) = x^2 − (c1+c2)·x + c1·c2`，`m` 是 `f(x) ≡ 0 (mod n)` 的一个根。`m` 很小时，Coppersmith 对模 `n` 的小根界（二次式约 `N^(1/2)`）远大于 `m`，`small_roots` 可直接求出。
- **为什么无需分解 n**：常规做法是先用费马升幂把 `p` 除出来（`gcd(c1^n − c2, n)`），但那需要额外拥有正常 RSA 密文与 `e` 才能解出明文；本场景 `m` 本身很小，Coppersmith 小根一步到位。
- **为什么根唯一可用**：`f` 在模 `p` 下两根为 `m` 与 `c1`（而 `c1 ≡ m mod p` 重根），模 `q` 同理；真实 `m` 是同时落在两个因子上的小根，其它候选在 CRT 下通常尺寸不满足小根界。

## 触发条件

- `n=p*q`，给出 `c1=m^p mod n` 与 `c2=m^q mod n`。
- 明文 `m` 相对 `n` 足够小（如 `m < N^(1/2)`，实际远小更好），典型是 flag 的一个分段。
- `p ∤ m`、`q ∤ m`（否则 `gcd(c1,n)` 或 `gcd(c2,n)` 直接给出因子）。
- 可运行 Sage `small_roots` 或等价 Coppersmith 实现。

## 利用步骤

1. 取 `c1、c2、n`，构造 `f(x) = (x−c1)(x−c2) mod n` 并化为首一多项式。
2. 用 `small_roots(X=2^k)` 求根，`k` 取明文 `m` 的位数上界（本例约 200）。
3. 对返回的根 `r` 验证 `(r−c1)*(r−c2) % n == 0`，`long_to_bytes(r)` 检查格式。
4. 若得到的是分段明文，按题面拼接；若根不唯一，用可打印/flag 前缀筛选。

## PoC

```python
# Sage
n = ...
c1 = ...   # m^p mod n
c2 = ...   # m^q mod n

PR.<x> = PolynomialRing(Zmod(n))
f = (x - c1) * (x - c2)
f = f.monic()
roots = f.small_roots(X=2**200)   # X 为明文位数上界
for r in roots:
    m = int(r)
    if (m - c1) * (m - c2) % n == 0:
        print(long_to_bytes(m))
```

## 变体与关联

- **明文不小 / 还需要常规解密**：用费马升幂恢复因子：`p = gcd(pow(c1, n, n) − c2, n)`，再 `d = inverse(e, φ)` 解密密文，见 [[crypto-rsa-m-power-p-and-q-hints-fermat-gcd-factor]]。
- **指数带偏移**：提示为 `m^(a·p+b)`、`m^(a·q+b)` 时先在两边做相应幂消去偏移，再构造乘积为零的多项式。
- **多素数**：`n` 有多个素因子且每个提示对应一个因子时，把 `∏(m−c_i)` 作为多项式求小根。
- **一般小根模板**：[[crypto-rsa-partial-plaintext-high-bits-coppersmith]]、[[crypto-rsa-small-message-polynomial-root]]。
- **边界**：`m` 超过 `N^(1/2)` 时二次多项式小根不保证可求；`p | m` 时退化为直接 gcd 分解；提示指数必须是 `p、q` 本身，换成其它指数需重新推导同余。

## 检测与防御

- 不要输出与私钥因子相关的模幂结果（`m^p`、`m^q`、`p^e` 等），任何这类"提示"都可能被转化为模因子的同余信息。
- RSA 实现应使用标准填充与完整私钥，避免泄露 CRT 指数或因子相关的中间值。
- 检测：接口返回多个模幂值且指数与模数因子一致；用 `gcd(c1^n − c2, n)` 或判定 `(m−c1)(m−c2) ≡ 0` 即可验证泄露。
