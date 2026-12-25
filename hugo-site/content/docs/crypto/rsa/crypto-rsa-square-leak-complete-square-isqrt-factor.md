---
id: crypto-rsa-square-leak-complete-square-isqrt-factor
title: RSA 泄露 leak = p²+q²+2p+2q+2：配方成 (p+q+1)² = leak+2n−1，isqrt 得 p+q 再解二次方程分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-square-leak-complete-square-isqrt-factor
tags:
- rsa
- leak
- complete-square
- isqrt
- factorization
- ctf-crypto
cve: []
severity: medium
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/crypto/rsa/crypto-rsa-square-leak-complete-square-isqrt-factor/
draft: false
kb_aliases:
- leak = p^2+q^2+2p+2q+2
- 平方泄露 RSA
- leak 配方求 p+q
- isqrt(leak + 2n - 1)
- p+q 二次方程分解
- square leak rsa
---

## 一句话结论

RSA 题目给出 `n = p·q` 与 `leak = p² + q² + 2p + 2q + 2`：把 `p²+q²` 换成 `(p+q)² − 2n` 后 leak 变成关于 `s = p+q` 的二次式，配方得 `(p+q+1)² = leak + 2n − 1`，开整数平方根得 `s = isqrt(leak + 2n − 1) − 1`；再由二次方程 `x² − s·x + n = 0` 的判别式 `Δ = s² − 4n = (p−q)²` 开方求出 p、q，之后按标准 RSA 解密。

## 原理

- 记 `s = p + q`，`n = p·q`，则 `p² + q² = s² − 2n`。
- 代入：`leak = (s² − 2n) + 2s + 2 = s² + 2s + 1 − 2n + 1 = (s + 1)² − 2n + 1`。
- 移项即 `(s + 1)² = leak + 2n − 1`，右边必为完全平方数（p、q 为整数），所以 `root = isqrt(leak + 2n − 1)` 精确可开，`s = root − 1`。
- 已知和 `s` 与积 `n`，p、q 是 `x² − s·x + n = 0` 的两根；判别式 `Δ = s² − 4n = (p − q)²` 也是完全平方数，`dlt = isqrt(Δ)`，`p = (s + dlt)//2`、`q = (s − dlt)//2`。
- 为什么成立：leak 关于 p、q 对称，且对 `s = p+q` 只是二次多项式；`2p + 2q + 2` 这组线性/常数项只是把配方中心从 0 平移到 1。一般地 `leak = p² + q² + a(p+q) + b` 都可配方：`s = (isqrt(a² + 8n + 4·leak − 4b) − a) / 2`，本卡是 a = 2、b = 2 的特例。
- 与"已知 p²+q²"的 Cornacchia 路线不同：这里不需要两平方和表示/格，纯配方 + isqrt 即可。

## 触发条件

- 题目或交互服务给出 `n`、`e`、`c` 以及关于 p、q 的二次对称泄露 `leak = p² + q² + 2p + 2q + 2`（或可化为同型的变体）。
- p、q 为普通素数，n 大小不限（纯代数，1024 bit 素数也成立）。
- 交互式服务：连接后返回 n/e/c/leak，最后要求提交 m（字节串或整数）换取 flag。

## 利用步骤

1. 收集 n、e、c、leak（交互题用 `recvuntil(b"Submit m: ")` 收全量输出，再用正则 `^(n|e|c|leak) = (\d+)$` 解析）。
2. `root = isqrt(leak + 2n − 1)`，`assert root*root == leak + 2n − 1`（不满足说明 leak 形式/数值有误）。
3. `s = root − 1`；`Δ = s² − 4n`；`dlt = isqrt(Δ)`，`assert dlt*dlt == Δ`。
4. `p = (s + dlt)//2`，`q = (s − dlt)//2`，`assert p*q == n`。
5. `phi = (p−1)(q−1)`，`d = inverse(e, phi)`，`m = pow(c, d, n)`，`long_to_bytes(m)` 得明文。
6. 交互题把 `long_to_bytes(m)` 用 `sendline` 发回，再 `recvall` 取回显；也可先离线算出 m 再手工连上去提交。

## PoC

```python
import math
from Crypto.Util.number import inverse, long_to_bytes

n, e, c, leak = ...  # 题目给定（交互题用 re.findall(r"^(n|e|c|leak) = (\d+)$", data, re.M) 解析）

root = math.isqrt(leak + 2 * n - 1)
assert root * root == leak + 2 * n - 1
s = root - 1
delta = s * s - 4 * n
dlt = math.isqrt(delta)
assert dlt * dlt == delta
p = (s + dlt) // 2
q = (s - dlt) // 2
assert p * q == n

d = inverse(e, (p - 1) * (q - 1))
m = pow(c, d, n)
print(long_to_bytes(m))
```

## 变体与关联

- 变体：`leak = p² + q² + a(p+q) + b` 用通式 `s = (isqrt(a² + 8n + 4·leak − 4b) − a) // 2`；只给 `(p+1)(q+1) = n + s + 1` 等已知 `s` 的形式等价。
- 变体：leak 只给高位/带噪声时不能直接开方，需 Coppersmith 或枚举低位。
- 关联：[[crypto-rsa-known-p2-plus-q2-cornacchia-factor]]（已知 p²+q² 的 Cornacchia 做法）、[[crypto-rsa-noise-hint-p-plus-q-factorization]]（已知 p+q 分解）、[[crypto-rsa-d-low-bits-k-enumeration-perfect-square]]（同用 s²−4n 完全平方判别）。
- 边界：`leak + 2n − 1` 与 `Δ` 必须都是完全平方数；若 assert 失败先检查 leak 的系数是否抄对（如 2p+2q+2 被写成 p+q+2 就不成立）。

## 检测与防御

- 这是 CTF/教学类泄露，不是实现漏洞：防御上不要把 p²+q² 这类关于素因子的低次对称多项式作为 hint 发布；hint 只应暴露与因子分解无关的信息，RSA 用标准填充（OAEP）。
- 代码审计：题目/服务生成脚本里出现形如 `p*p + q*q + 2*p + 2*q + 2` 的 "hint" 表达式即等于把分解式交给攻击者。
- 设计 hint 时需假定攻击者可做符号推导：任何关于 p、q 的低次对称多项式都可能把分解问题降为代数求解。
