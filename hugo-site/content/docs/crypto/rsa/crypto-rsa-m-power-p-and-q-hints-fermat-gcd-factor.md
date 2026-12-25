---
id: crypto-rsa-m-power-p-and-q-hints-fermat-gcd-factor
title: RSA 双指数提示 m^p mod n 与 m^q mod n：费马小定理推出 c1^n ≡ c2 (mod p)，gcd 分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-mod-p-and-mod-q-exponent-hints-fermat-gcd
tags:
- rsa
- fermat
- gcd-factorization
- exponent-hint
- partial-key
- ctf-crypto
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1041
  verified_at: '2026-12-10T13:05:53+08:00'
  notes: 原文无图片，已对照原文 part2 推导核对：hint1^n = m^(p^2 q) 模 p 归约到 m^q 等于 hint2，gcd(hint1^n-hint2,n) 得 p，推导与原文第一种方法一致；原文仅推导未给 exp 输出，confidence medium 合理
url: /docs/crypto/rsa/crypto-rsa-m-power-p-and-q-hints-fermat-gcd-factor/
draft: false
kb_aliases:
- hint1=pow(m,p,n) hint2=pow(m,q,n)
- c1^n ≡ c2 mod p
- m^p m^q 提示分解
- 双指数提示 RSA
- gcd(c1^n-c2,n)
---

## 一句话结论

当 RSA 题目分别给出 `hint1 = m^p mod n` 与 `hint2 = m^q mod n`（模数 `n=pq`）时，两式的 `q` 次方/`p` 次方都等于 `m^{pq}`，故 `hint1^q ≡ hint2^p (mod n)`；再把 `hint1` 升到 `n` 次方：由费马小定理可推出 `hint1^n ≡ hint2 (mod p)`，于是 `p = gcd(hint1^n - hint2, n)`，分解后正常求 `d` 解密。

## 原理

- **第一阶段：两提示同余**。`hint1 = m^p mod n`、`hint2 = m^q mod n`。两边分别取 `q` 次与 `p` 次方，都得到 `m^{pq}`，所以 `hint1^q ≡ hint2^p ≡ m^{pq} (mod n)`。
- **第二阶段：升到 n 次方**。`hint1^n = (m^p)^{pq} = m^{p^2 q}`。模 `p` 时把指数拆成 `m^{pq}·m^{pq(p-1)}`，其中 `m^{pq(p-1)} = (m^{p-1})^{pq} ≡ 1 (mod p)`（费马小定理，前提 `p ∤ m`），故 `hint1^n ≡ m^{pq} (mod p)`。
- **与 hint2 对上**：`hint2 ≡ m^q (mod p)`，而 `m^{pq} = m^q·m^{q(p-1)} = m^q·(m^{p-1})^q ≡ m^q (mod p)`。两段合起来即 `hint1^n ≡ m^{pq} ≡ m^q ≡ hint2 (mod p)`，所以 `p | (hint1^n - hint2)`。
- **GCD 提取**：`p | (hint1^n - hint2)`，且 `p | n`，所以 `gcd(hint1^n - hint2, n)` 通常是 `p`（若结果含 `q` 需换顺序：`gcd(hint2^n - hint1, n)` 可得到 `q`）。
- **边界与例外**：若 `p | m`（明文是 p 的倍数），费马步骤退化，但此时 `hint1 = 0 mod p`、`gcd(hint1, n)` 直接给出 p；`gcd` 结果为 `n` 说明 `hint1^n ≡ hint2` 同时对 p、q 成立，需要换用 `hint1^q - hint2^p` 或其他组合；`gcd` 为 1 通常是条件不满足（指数不是 p/q 而是其他值）。
- **为什么实用**：题目常以"幂运算结果提示"形式出现，看起来与 p/q 无关，但两个指数恰好是对应素因子时，费马小定理把模 p 的指数周期（p−1）利用起来，等价于泄露了 p 的倍数。

## 触发条件

- `n=pq`，题目给出 `m^p mod n` 与 `m^q mod n`（或多个同类幂提示）。
- `m` 与 `p`、`q` 互素（绝大多数 flag 场景成立）；不互素时可直接 gcd 分解。
- 能计算大数幂（`pow(hint1, n, n)` 或 `pow(hint1, n, n)` 后再减，注意 Python 中 `pow(x, n, n)` 对 `gcd(x,n)=1` 即 `x^n mod n`）。
- 拿到 p/q 后按常规 RSA 解密。

## 利用步骤

1. 解析 `hint1 = m^p mod n`、`hint2 = m^q mod n` 与 `n`。
2. 计算 `x = pow(hint1, n, n) - hint2`（或 `pow(hint1, n, n) - hint2 % n`）。
3. `p = gcd(x, n)`；若 `p` 为 1 或 n，改试 `gcd(pow(hint2, n, n) - hint1, n)`、`gcd(hint1^q - hint2^p, n)`。
4. `q = n // p`，`d = inverse(e, (p-1)*(q-1))`，`m = pow(c, d, n)`，转字节。
5. 若明文按段拼接（如 42 字节分 3 段），对各段分别解密后拼接并校验格式。
6. 回验 `pow(m, p, n) == hint1`、`pow(m, q, n) == hint2`。

## PoC

```python
from math import gcd
from Crypto.Util.number import long_to_bytes, inverse

n = ...
hint1 = ...   # m^p mod n
hint2 = ...   # m^q mod n
e = 0x10001
c = ...

p = gcd(pow(hint1, n, n) - hint2, n)
if p in (1, n):
    p = gcd(pow(hint2, n, n) - hint1, n)   # 对称尝试

q = n // p
d = inverse(e, (p - 1) * (q - 1))
m = pow(c, d, n)
print(long_to_bytes(m))
assert pow(m, p, n) == hint1 and pow(m, q, n) == hint2
```

说明：公式按原文第一种方法整理；原文未给出 part2 的最终 exp 输出（只推导），本卡未在本地复跑原题。

## 变体与关联

- 变体：提示改为 `m^{a·p+b}`、`m^{a·q+b}` 等线性指数时，先在同余式两边做相应幂运算消去偏移再 gcd。
- 变体：只有单侧 `m^p mod n` 时无法直接配对，但若同时有 `m` 的其他幂/低指数关系，可组合求解。
- 关联：[[crypto-rsa-hint-difference-gcd-factorization]]（多组提示共享模 p 残差时差值 gcd）、[[crypto-rsa-dp-leak-composite-modulus-power-coppersmith]]（复合模数下 `m^p/m^q` 泄露 dp 的另一条利用）、[[crypto-rsa-partial-plaintext-high-bits-coppersmith]]。
- 边界：`pow(hint1, n, n)` 在 `gcd(hint1,n)!=1` 时仍可计算（结果为 0 mod 该因子），此时 gcd 直接命中，属于退化但可利用的情况。

## 检测与防御

- 本卡为 RSA 题目/实现缺陷技法；工程上不要把与私钥因子相关的幂运算结果作为"提示"输出，任何 `m^p/m^q`、`p^e` 一类值都可能经 GCD 分解模数。
- 密码协议审计：检查随机数/校验值/调试输出是否泄露了模 p 或模 q 的同余信息；RSA 实现应使用标准填充并避免输出中间幂值。
