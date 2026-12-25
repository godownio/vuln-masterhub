---
id: crypto-rsa-k-p-r-d-fermat-little-theorem-gcd-factor
title: RSA 泄露 k=(p-r)d（p、d 未知，r 已知）：(m^(e·k+r-1) mod n) - 1 是 p 的倍数，gcd(·, n) 分解 n 得 p，再求 φ、d 解密
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-k-p-minus-r-d-leak-fermat-little-theorem-gcd-factor
tags:
- rsa
- fermat-little-theorem
- gcd-factorization
- private-key-leak
- exponent-hint
- ctf-crypto
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1432
  verified_at: '2026-12-20T16:33:14+08:00'
  notes: 已对照原文长截图核对：k=(p-r)d 推导 (m^e)^k·m^(r-1)≡m^(p-1)、A=(m^(e·k+r-1) mod n)-1、gcd(A,n)=p 与原文一致，PoC 与原文解密脚本一致（占位符化）；未本地复现
url: /docs/crypto/rsa/crypto-rsa-k-p-r-d-fermat-little-theorem-gcd-factor/
draft: false
kb_aliases:
- k=(p-r)*d 泄露
- (p-r)d 提示分解 n
- e*k+r-1 gcd 分解
- pow(2, e*k+r-1, n)-1
- 私钥倍数提示 RSA
---

## 一句话结论

RSA 给出 `n=pq`、公钥 `e`、密文 `enc` 以及 `k=(p-r)·d`（p、d 未知，r 已知）：取与 p 互素的小整数 m（用 2），由 `m^{e·d} ≡ m (mod n)` 与 `k=(p-r)d` 推出 `(m^e)^k·m^{r-1} ≡ m^{p-1} (mod n)`，于是 `A = (m^{e·k+r-1} mod n) - 1` 是 p 的倍数（费马小定理），`gcd(A, n)` 直接分解 n 得 p，再求 `q=n/p`、`φ=(p-1)(q-1)`、`d=e^{-1} mod φ`、`m=enc^d mod n` 解密。

## 原理

- **已知量与生成逻辑**：给 `n=p·q`、`e`、`k`、`enc`；其中 `k=(p-r)·d`，d 为私钥、p 为素因子（均未知），r 为已知常数（原文中为约 100 比特的固定素数，即 number.getPrime(100)）。生成方：`phi=(p-1)(q-1); d=e^{-1} mod phi; k=(p-r)*d; enc=flag^e mod n`。p、q 为 2048 位素数，e=65537。
- **费马小定理**：对与 p 互素的 m，`m^{p-1} ≡ 1 (mod p)`，即 `m^{p-1} - 1` 是 p 的倍数；又 `p | n`，所以 `gcd(m^{p-1} - 1, n) = p`。问题化为「用已知量算出 `m^{p-1} mod n`」。
- **RSA 关系**：`m^e ≡ c (mod n)` 即 `m^e = c + b·n`（b 为整数），且 `c^d ≡ m (mod n)`。于是 `(m^e - b·n)^d ≡ m (mod n)`，二项式展开后含 n 的项全为 0，得 `m^{e·d} ≡ m (mod n)`。
- **用 k 换掉未知的 d 与 p**：`e·k = e·d·(p-r)`，所以
  `m^{e·k} ≡ (m^{e·d})^{p-r} ≡ m^{p-r} (mod n)`；
  两边再乘 `m^{r-1}`：
  `(m^e)^k · m^{r-1} ≡ m^{p-1} (mod n)`，即 `m^{e·k+r-1} mod n ≡ m^{p-1} (mod n)`。
- **gcd 分解**：`A = (m^{e·k+r-1} mod n) - 1`，`p = gcd(A, n)`，`q = n//p`；随后 `φ=(p-1)(q-1)`，`d=e^{-1} mod φ`，`m=enc^d mod n`。
- **为什么 m 取 2**：需要 `gcd(m,p)=1`（费马前提），2 是最小的可用整数，而 p 是大奇素数，2 必与 p 互素；原文即用 `pow(2, e*k+r-1, n)`。底数 m 与密文 c 无关——c 不可控，但推导对任意满足费马条件的 m 成立，直接取 m=2 计算。
- **计算注意**：e·k 有数千位，但 Python `pow(2, e*k+r-1, n)` 一次模幂即可；`m^{e·d} ≡ m (mod n)` 需要 `gcd(m,N)=1`（m=2、N 为奇素数积时成立）。

## 触发条件

- 已知 `n=pq`、公钥 `e`、密文 `enc`，并泄露 `k=(p-r)·d`（r 已知，p、d 未知）。
- e 与 φ 互素（正常 RSA），p 为大奇素数（使 n 为奇数、2 与 p 互素）。
- 能用大整数计算 `pow(m, e*k+r-1, n)`。

## 利用步骤

1. 整理已知量：n、e、k、enc、r（r 为生成脚本里的已知常数）。
2. 取 m=2，算 `aa = pow(2, e*k + r - 1, n) - 1`。
3. `p = gcd(aa, n)`；若 gcd 为 1 或 n，换一个与 p 互素的小 m（如 3、5）重算。
4. `q = n // p`；`phi = (p-1)*(q-1)`；`d = inverse(e, phi)`。
5. `m_plain = pow(enc, d, n)`，转字节即明文（原文 `libnum.n2s(m)` 输出明文）。

## PoC

```python
import libnum, gmpy2  # 或 from Crypto.Util.number import GCD, inverse, long_to_bytes

enc = <ciphertext>
n   = <n>
k   = <k = (p-r)*d>
e   = 65537
r   = <已知常数 r>

aa = pow(2, e*k + r - 1, n) - 1
p  = libnum.gcd(aa, n)
q  = n // p
phi_n = (p - 1) * (q - 1)
d  = gmpy2.invert(e, phi_n)
m  = pow(enc, d, n)
print(libnum.n2s(m))
```

```python
# 生成方（泄漏来源）逻辑，用于识别此类题
e = 65537
p, q = getPrime(2048), getPrime(2048)
r = <约 100 比特（number.getPrime(100)）的已知常数素数>
phi = (p - 1) * (q - 1)
d = inverse(e, phi)
k = (p - r) * d
enc = pow(flag, e, p * q)
print(n, e, k, enc)
```

## 变体与关联

- 同族「费马小定理 + GCD 分解 n」的 RSA 卡：[[crypto-rsa-m-power-p-and-q-hints-fermat-gcd-factor]]（m^p、m^q 双提示）、[[ctf-crypto-rsa-fermat-little-theorem-polynomial-exponent-gcd]]（指数为 p 的多项式）、[[crypto-rsa-affine-in-p-hint-power-gcd-factor]]（hint 为 p 的仿射式的幂）。
- 变体：泄漏换成 `k=(q-r)·d` 时对称，gcd 直接得 q；r=0（即 k=p·d）时 `m^{e·k} ≡ m^p (mod n)`，用 `gcd(pow(m, e*k, n) - m, n)` 或 `pow(m, e*k-1, n) - 1` 仍得 p。
- 变体（一般式）：泄漏 `k=(a·p+b)·d`（a、b 已知）时，`(m^e)^k ≡ m^{a·p+b} (mod n)`，算 `gcd(pow(m, e*k-b, n) - pow(m, a, n), n)` 即得 p（本卡是 a=1、b=-r 的情形）。
- 关联：[[crypto-rsa-dp-leak-composite-modulus-power-coppersmith]] 等「私钥相关量泄漏 → 分解 n」思路；本卡特色是泄漏量是 (p-r)·d 的乘积而非 d 本身，靠乘 `m^{r-1}` 把 `m^{p-r}` 抬回 `m^{p-1}`。
- 边界：m 必须与 p（及 q）互素；`gcd(aa, n)` 若等于 n，说明 `m^{p-1}-1` 同时也被 q 整除，换 m 重试即可；k 必须完整无截断；r 必须已知（未知或猜错则无法配平指数）。

## 检测与防御

- 密码学实现/协议中不要把「私钥 d 与素因子 p 的乘积、差值等线性组合」作为提示、校验或中间值输出；任何 `(a·p+b)·d` 形式的泄漏都可能被费马小定理 + gcd 还原因子。
- 教学/出题构造数据时，若必须给提示，先评估它是否等价于泄露 p 的倍数。
- 现实 RSA 应使用带随机化的填充（OAEP/PSS）并保护私钥相关参数，避免中间值/侧信道泄露。
