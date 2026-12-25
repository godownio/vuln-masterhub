---
id: crypto-rsa-small-message-e3-k-brute-cube-root
title: RSA 小明文攻击：e=3 时枚举 k 使 c+k·n 为完全立方，整数开立方恢复明文
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-small-message-e3-k-brute-cube-root
tags:
- crypto
- rsa
- low-exponent
- small-message
- integer-root
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1454
  verified_at: '2026-12-21T04:52:03+08:00'
  notes: 已对照原文核对：小明文攻击 e=3 枚举 k（原文循环上限 2e8）对 c+k*n 用 gmpy2.iroot 求完全立方根恢复 m；PoC 与原文 small_msg 函数等价。
url: /docs/crypto/rsa/crypto-rsa-small-message-e3-k-brute-cube-root/
draft: false
kb_aliases:
- 小明文攻击
- small message attack
- 低指数小明文
- e=3 开立方
- c + k*n iroot
---

## 一句话结论

公钥指数 e 很小（典型为 3）且明文很短时，`m^e` 与 n 同量级甚至更小，密文 `c = m^e mod n = m^e - k·n` 的 k 很小；从小到大枚举 k，对 `c + k·n` 求整数 e 次根（`gmpy2.iroot`），命中完全 e 次方的那个根就是明文 m。

## 原理

- `c ≡ m^e (mod n)` 等价于存在 k≥0 使 `m^e = c + k·n`。
- 当 `m^e < n` 时 k=0（直接开方）；当 `m^e` 只比 n 大一点时 k 很小，逐 k 尝试即可。
- 用浮点 pow 开 e 次方不可靠，必须用 `gmpy2.iroot(x, e)` 判断是否为完全 e 次方（返回 (root, is_exact)）。

## 触发条件

- e 小（常见 e=3）。
- 明文 m 足够小，使 `m^e` 与 n 相比最多大 k 倍（k 在可枚举范围内）。
- 已知 n、e、c。

## 利用步骤

1. k 从 0 递增，计算 `gmpy2.iroot(c + n*k, e)`；
2. 若 `is_exact` 为真，取根即 m；
3. 转字节验证（flag 格式字眼）。

## PoC

```python
import gmpy2, libnum
def small_msg(e, n, c):
    for k in range(200000000):          # 原文循环上限 2e8
        root, exact = gmpy2.iroot(c + n * k, e)
        if exact:
            return root
m = small_msg(3, n, c)
print(libnum.n2s(m))
```

## 变体与关联

- **变体（e=3 且未模约减）**：`m^3 < n` 时直接对 c 求立方根（[[crypto-rsa-e3-small-plaintext-integer-cube-root]]）。
- **变体（e 未知）**：只给 c、n 时先枚举候选 e 与较小 k（[[crypto-rsa-small-message-unknown-exponent-plus-n-root-brute]]）。
- **关联**：[[ctf-crypto-rsa-hastad-broadcast-e3-crt]]（同一小指数开根的广播版）、[[crypto-rsa-e-not-coprime-phi-reduced-inverse-root]]（开 g 次根同型思路）、[[crypto-rsa-small-message-polynomial-root]]。

## 检测与防御

- **防御**：使用带随机填充的 RSA（OAEP），加密指数用 65537 等较大值，禁止无填充教科书 RSA。
- **检测**：公钥 e 过小、密文远小于模数等特征。
