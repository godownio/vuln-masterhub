---
id: crypto-rsa-matrix-gl-group-order-partial-prime-coppersmith
title: 矩阵 RSA（Z_n 上 3×3）：已知 p 高位用 Coppersmith 恢复 p，按 GL(3,p)·GL(3,q) 群阶求 φ 解密
type: scenario
domain: crypto
path: crypto/rsa
technique: matrix-rsa-gl-group-order-partial-prime-coppersmith
tags:
- crypto
- rsa
- matrix
- coppersmith
- partial-prime
- gl-group
- sage
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1094
  verified_at: '2026-12-12T21:53:24+08:00'
  notes: 已对照原文（0图，正文）核对：p高位+2^100未知位small_roots(beta=0.5)、h=3群阶gp/gq公式、d=invert(e,g)、mm[0][0]分块均与原文一致；原文未给解密完整参数，未复现
url: /docs/crypto/rsa/crypto-rsa-matrix-gl-group-order-partial-prime-coppersmith/
draft: false
kb_aliases:
- 矩阵 RSA
- MatrixRSA
- GL(3,p) 群阶
- 矩阵 RSA 的 phi
- p 高位泄露恢复素数
- small_roots 恢复 p
---

## 一句话结论

矩阵版 RSA 在 `Z_n`（`n=pq`）上计算 `C = M^e`，当题目泄露了素数 `p` 的高位（低 100 bit 未知）时，先用 Coppersmith 小根法从 `n` 恢复 `p`，再按矩阵维数 `h` 的通用线性群阶 `φ = |GL(h,p)|·|GL(h,q)| = ∏(p^h−p^i)·∏(q^h−q^i)` 求 `d = e^{-1} mod φ`，对密文矩阵求幂即可还原明文。

## 原理

- **矩阵 RSA**：明文被拆段放入 `h×h` 矩阵 `M`（元素取自 `Z_n`），加密为矩阵快速幂 `C = M^e`。若 `M` 可逆（`M ∈ GL(h, Z_n)`），它在群中的阶整除群阶，因此取 `ed ≡ 1 (mod |GL(h, Z_n)|)` 时 `C^d = M^{ed} = M·(M^{|GL|})^k = M`。
- **矩阵群阶**：`|GL(h, p)| = (p^h−1)(p^h−p)…(p^h−p^{h−1})`。`GL(h, Z_n) ≅ GL(h,p) × GL(h,q)`，故 `φ = |GL(h,p)|·|GL(h,q)|`。本题 `h=3`，即 `gp=(p³−1)(p³−p)(p³−p²)`、`gq` 同理、`g=gp·gq`。
- **部分素数恢复**：题目给出 `p` 的高位部分 `p_high` 与未知位数 `k=100`，即 `p = p_high·2^k + x`、`|x| < 2^k`。因为 `p | n` 且 `p | f(x0)`（`f(x)=p_high·2^k + x`），在 `Z_n[x]` 上构造一元多项式后调用 `f.small_roots(2^k, beta=0.5)`，只要未知位宽低于 Coppersmith 界（`x < n^{β²/deg}`，`beta=0.5`、次数 1 时约 `n^0.25`，100 bit 远小于此），即可解出 `x0` 并得到完整 `p`；`q = n // p`。
- **为什么用群阶而非 φ(n)**：矩阵不在 `Z_n` 的乘法群中，标量 RSA 的 `φ(n)` 不适用；`GL(h, Z_n)` 的群阶才是“指数”，任何可逆矩阵的幂在这个指数下回到单位阵，故用它求逆元可以正确解密。

## 触发条件

- 加密为 `Z_n` 上的矩阵幂，`n=pq` 已知，矩阵维数 `h` 已知，`e` 与群阶互素。
- 泄露了 `p` 的高位（或低位）片段，未知位数足够小，满足 Coppersmith 小根界；且 `n` 未被直接分解。
- 明文矩阵 `M` 可逆（题目通常随机生成，概率极高）；若不可逆，`M^{|GL|}=M` 不保证成立，需按 `M` 的实际阶处理。

## 利用步骤

1. 收集 `n`、`e`、密文矩阵 `C`、矩阵维数 `h`、`p` 的高位片段与未知位数 `k`。
2. Sage 中用 Coppersmith 小根恢复 `p`：
   - `PR.<x> = Zmod(n)[]`，`f = p_high * 2^k + x`，`res = f.small_roots(2^k, beta=0.5)`；
   - `p = p_high * 2^k + res[0]`，`q = n // p`，断言 `p*q == n`。
3. 计算群阶：`gp = (p^3-1)*(p^3-p)*(p^3-p^2)`，`gq` 同理，`g = gp*gq`，`d = inverse(e, g)`。
4. `M = matrix(Zmod(n), C) ** d`，按行优先遍历 `M[i][j]`，逐项 `long_to_bytes` 拼接得到明文（flag 被分块放入 9 个矩阵元素）。
5. 若解密结果乱码：检查 `h` 与群阶公式是否匹配、`M` 是否可逆、`e` 与 `g` 是否互素。

## PoC

```python
# Sage：已知 p 高位（p_high）与未知低 100 bit
n = 0  # 题给
p_high = 0  # 题给：p >> 100
PR.<x> = Zmod(n)[]
f = p_high * 2**100 + x
res = f.small_roots(2**100, beta=0.5)
p = p_high * 2**100 + int(res[0])
q = n // p
assert p * q == n

from Crypto.Util.number import long_to_bytes
import gmpy2

e = 65537
C = []  # 题给 3x3 密文矩阵
gp = (p**3 - 1) * (p**3 - p) * (p**3 - p**2)
gq = (q**3 - 1) * (q**3 - q) * (q**3 - q**2)
d = int(gmpy2.invert(e, gp * gq))

M = matrix(Zmod(n), C) ** d
plain = b"".join(long_to_bytes(int(M[i, j])) for i in range(3) for j in range(3))
print(plain)
```

## 变体与关联

- 变体：维数一般化，`|GL(h,p)| = ∏_{i=0}^{h−1}(p^h − p^i)`；其他子群（如 SL）用对应的群阶即可。
- 变体：泄露形式换成 `p` 低位、`dp` 高位、`p+q` 等，Coppersmith 多项式与界相应变化。
- 关联：[[crypto-rsa-prime-field-matrix-exponent]]（素域上矩阵 RSA 用 `φ=p−1`）、[[crypto-rsa-matrix-rsa-hidden-phi-n4-boneh-durfee]]（φ 隐藏时改用 Boneh-Durfee）、[[crypto-rsa-crt-multi-modulus-high-bits-coppersmith-low-bits]]、[[crypto-rsa-partial-plaintext-high-bits-coppersmith]]（高/低位泄露类 Coppersmith）。
- 边界：未知位数超过 Coppersmith 界时小根法失败；`M` 不可逆或 `e` 与群阶不互素时需换用 `ord(M)` 或分解 `e` 处理。

## 检测与防御

- 检测（CTF 视角）：出现矩阵幂加密 + `Z_n` 模数 + 素数部分位公开的组合，优先尝试 Coppersmith 恢复素数并检查 `n` 是否随之分解。
- 防御（实现视角）：密钥生成阶段任何素数的高/低位片段都不应公开（报错、提示、进度信息均可能泄露）；不要自造矩阵 RSA；若必须使用，应明确群并校验 `M^{ed}=M`。
