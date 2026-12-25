---
id: ctf-crypto-rsa-fermat-little-theorem-polynomial-exponent-gcd
title: 指数为 p 的多项式泄露 2^{f(p)} mod n：费马小定理降幂为 f(1) 后 GCD 分解 n（含二元 f(p,q) 变体）
type: scenario
domain: crypto
path: crypto/rsa
technique: fermat-little-theorem-polynomial-exponent-gcd-factor
tags:
- ctf
- crypto
- rsa
- fermat-little-theorem
- gcd
- polynomial
- factorization
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1060
  verified_at: '2026-12-11T03:03:55+08:00'
  notes: 已对照原文通读；一元EZ_Fermat数值实测gcd(2^f(1)-w,n)得非平凡因子，二元变体代入y=n//x后x=1求得p与原文exp输出完全一致；公式无误
url: /docs/crypto/rsa/ctf-crypto-rsa-fermat-little-theorem-polynomial-exponent-gcd/
draft: false
kb_aliases:
- EZ_Fermat
- 费马降幂
- 2^f(p) 泄露
- 多项式指数 GCD
- f(1) 分解 n
---

## 一句话结论

题目给出 `w = 2^{f(p)} mod n`（f 为整数多项式，n=pq）时，对模 p 用费马小定理：因为 `p ≡ 1 (mod p-1)`，所以 `f(p) ≡ f(1) (mod p-1)`，从而 `2^{f(p)} ≡ 2^{f(1)} (mod p)`，于是 `gcd(2^{f(1)} - w, n) = p`；二元形式 `w = 2^{f(p,q)} mod n` 同样把 `(p,q)` 换成 `(1,n)`（q ≡ n mod p-1）即可降幂分解。

## 原理

- 费马小定理：对素数 p 与 `p∤a`，`a^{p-1} ≡ 1 (mod p)`，因此底数 2 的指数只需在模 p-1 意义下考虑。
- 一元：`p ≡ 1 (mod p-1)`，整系数多项式满足 `f(p) ≡ f(1) (mod p-1)`（每一项 `c·p^k ≡ c·1^k`）。所以 `2^{f(p)} ≡ 2^{f(1)} (mod p)`，即 p 整除 `2^{f(1)} - w`；对 n 取 gcd 即得 p（除非差值也含 q，概率极低）。
- 二元：`n = p·q` 时 `p ≡ 1`、`q ≡ pq = n (mod p-1)`，于是 `f(p,q) ≡ f(1,n) (mod p-1)`，同理 `gcd(2^{f(1,n)} - w, n) = p`。
- 关键：泄露的 w 是模 n 的，但它在模 p 下等于一个可计算值；gcd 把“模 n 解不出”的问题降成了“模 p 已知差值”。

## 触发条件

- n=pq 未分解，但泄露形如 `w = 2^{f(p)} mod n` 或 `w = 2^{f(p,q)} mod n` 的值。
- 多项式 f 已知（可直接由题目表达式解析，或 sympy/Sage 代入）。
- 底数任意与 p 互素即可（不限于 2）。

## 利用步骤

1. 解析多项式 f；一元时直接代入 x=1 得到整数 f(1)；二元时先代入 `y=n//x`（整除，因为 x=p 时 n/x=q 为整数），再代入 x=1 得 f(1,n)。
2. 计算 `v = pow(base, f(1) 或 f(1,n), n)`。
3. `p = gcd(v - w, n)`，`q = n // p`；若 gcd 为 n 说明差值也含 q 因子，换底数或检查代入。
4. 常规 RSA 解出明文。

## PoC

```python
from sympy import symbols, sympify
from Crypto.Util.number import GCD, inverse, long_to_bytes

x, y = symbols('x y')
f_expr = sympify(f_str)                    # 题给多项式
# 一元: f1 = int(f_expr.subs(x, 1))
f1 = int(f_expr.subs(y, n // x).subs(x, 1))  # 二元变体
v = pow(2, f1, n)
p = GCD(n, v - w)
q = n // p
d = inverse(e, (p - 1) * (q - 1))
print(long_to_bytes(pow(c, d, n)))
```

## 变体与关联

- 变体：底数换成任意 a（`a^{f(p)}`）只要 `gcd(a,p)=1`；多项式含常数项、负系数都不影响代入。
- 变体：泄露值也可能是 `g^{f(p)} mod n` 的多次样本，可分别 gcd 验证。
- 关联：[[ctf-crypto-rsa-known-phi-multiprime-factor-and-decrypt]]（另一类“已知可计算量”分解 n 的思路）、[[ctf-crypto-rsa-ciphertext-gcd-factor-leak]]（gcd(N,c) 直接分解）。
- 差异：本卡利用指数在 p-1 下的同余降幂，而不是 φ 或密文与 n 的直接公因子。

## 检测与防御

- 不要输出任何以 p（或 p 的多项式）为指数、模 n 的幂值；如需承诺/校验，改用随机盲化或哈希。
- 现实系统避免使用可被代数关系攻击的泄露型参数；RSA 密钥生成后应做分解风险自检。
- CTF 出题侧：该构造几乎必然导致 n 被分解，属于教学型陷阱。
