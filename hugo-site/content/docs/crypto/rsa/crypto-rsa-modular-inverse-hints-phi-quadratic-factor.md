---
id: crypto-rsa-modular-inverse-hints-phi-quadratic-factor
title: RSA 已知 p⁻¹ mod q、q⁻¹ mod p 与 φ：由 p1·p+q1·q=pq+1 联立 φ=(p-1)(q-1) 解二次方程分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-modular-inverse-hints-phi-factorization
tags:
- crypto
- rsa
- hint-leak
- modular-inverse
- factorization
- quadratic
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1153
  verified_at: '2026-12-13T12:06:35+08:00'
  notes: 已对照原文与全部6张公式图核对：由 p1·p+q1·q=pq+1 与 φ 联立解 p、q 的推导与代码一致，联立方程、模逆定义及逆变换正确；原文未给出 c，实际用 d=inverse(p,phi) 从 P=m^p mod n 反解 m，卡片步骤5 已覆盖该路径；未填 affected_versions 符合预期；dedup 与既有已知和/积二次分解卡触发条件不同，--force 成立。
url: /docs/crypto/rsa/crypto-rsa-modular-inverse-hints-phi-quadratic-factor/
draft: false
kb_aliases:
- p inverse mod q q inverse mod p
- p1 p + q1 q = pq+1
- 模逆提示 RSA
- 已知 phi 与模逆分解
- modular inverse hints RSA
---

## 一句话结论

当题目给出 `p1 = p⁻¹ mod q`、`q1 = q⁻¹ mod p` 以及 `φ = (p-1)(q-1)` 时，由模逆定义和 CRT 可证 `p1·p + q1·q = p·q + 1`；再把它与 `p·q = φ + p + q - 1` 联立，就得到关于 p、q 的线性加二次方程组，解出 p、q 即可分解 n（甚至不需要先知道 n），进而按常规 RSA 解密。

## 原理

- **模逆定义**：`p1 = p⁻¹ mod q` 满足 `p1·p ≡ 1 (mod q)`（且 `1 ≤ p1 < q`）；`q1 = q⁻¹ mod p` 满足 `q1·q ≡ 1 (mod p)`（`1 ≤ q1 < p`）。
- **和恒等式**：对 `S = p1·p + q1·q`，模 p 有 `p1·p ≡ 0`、`q1·q ≡ 1`，故 `S ≡ 1 (mod p)`；模 q 同理 `S ≡ 1 (mod q)`。又 `p1·p < p·q`、`q1·q < p·q`，所以 `0 < S < 2pq`；在 `(0, 2pq)` 内模 pq 余 1 的整数只有 `pq + 1`，即 `p1·p + q1·q = pq + 1`。
- **与 φ 联立**：`φ = (p-1)(q-1) = pq - p - q + 1`，即 `pq = φ + p + q - 1`。代回上式得 `p1·p + q1·q = φ + p + q`，整理为 `(p1-1)·p + (q1-1)·q = φ`——这是 p、q 的一条线性方程；再与 `pq = φ + p + q - 1`（二次）联立即可求解。
- **另一种视角**：把 `p1·p + q1·q = pq + 1` 移项可得 `(p - q1)(q - p1) = p1·q1 - 1`；若没有 φ，问题就退化为分解常数 `p1·q1 - 1`（通常很难），而 φ 提供了额外一条低次方程，使求解不需要分解大常数。
- **根因**：p、q 的模逆都小于对方，使 `p1·p + q1·q` 落在 `(0, 2pq)`，从而把两个模方程“钉”成精确等式；任何泄露因子相关模逆的 RSA 实现都可能被同样还原。

## 触发条件

- 已知 `p1 = p⁻¹ mod q`、`q1 = q⁻¹ mod p`（两个都在 `[1, q)` / `[1, p)` 范围内，是标准最小正剩余）。
- 已知 `φ(N)`（或等价的 p+q、p-q 等信息）；已知 e、c 用于最终解密。
- p、q 为素数且 `p1·p + q1·q` 满足上述界（正常定义下恒成立）。
- 能解二元二次方程组（sympy `solve` 或手推代入）。

## 利用步骤

1. 取 `p1、q1、phi`，建立方程 `p1*p + q1*q = p*q + 1` 与 `p*q = phi + p + q - 1`。
2. 用 sympy `solve((eq1, eq2), (p, q))` 求解，或由线性方程 `q = (phi - (p1-1)*p)/(q1-1)` 代入二次方程解一元二次，取正整数解。
3. 校验 `p*q == phi + p + q - 1`、`p1*p % q == 1`、`q1*q % p == 1`，确认 p、q 正确。
4. 计算 `n = p*q`、`d = inverse(e, phi)`，`m = pow(c, d, n)`，`long_to_bytes` 取明文。
5. 若题目还给 `K = P*Q` 等二次结构（如 `P = m^p mod n`、`Q = m^q mod n`），分解 n 后可用 `d = inverse(p, phi)` 从 `P` 反解 m（`P^d = m^{p·d} = m`）。

## PoC

```python
from sympy import symbols, Eq, solve
from Crypto.Util.number import long_to_bytes, inverse

p1 = ...      # p^{-1} mod q
q1 = ...      # q^{-1} mod p
phi = ...     # (p-1)*(q-1)
e = 65537
c = ...

p, q = symbols("p q")
eq1 = Eq(p1*p + q1*q - (phi + p + q - 1) - 1, 0)   # p1*p + q1*q = p*q + 1
eq2 = Eq(p*q, phi + p + q - 1)                      # p*q = phi + p + q - 1
sol = solve((eq1, eq2), (p, q))
p = int(sol[0][0]); q = int(sol[0][1])
assert p1*p % q == 1 and q1*q % p == 1 and p*q == phi + p + q - 1

n = p*q
d = inverse(e, phi)
m = pow(c, d, n)
print(long_to_bytes(m))
```

## 变体与关联

- 若只给 p+q 或 φ 而没有模逆，直接解 `x² - (p+q)x + n = 0`，见 [[crypto-rsa-known-prime-sum-quadratic-factorization]]；本条多出的步骤是把两个模逆转成 `p1·p+q1·q=pq+1` 的和恒等式。
- 若题目给出的是 `a·p + b·q` 形式的多个线性 hint（系数未知或已知），转入格/LLL 路线，见 [[ctf-crypto-rsa-unknown-coefficient-linear-hints-lattice-gcd]]、[[crypto-rsa-linear-combination-leak-product-zero-lll]]。
- 若模逆泄露只给一个（只知道 p1 不知道 q1），单靠 `p1·p ≡ 1 (mod q)` 无法直接分解，需要额外的 n 或其它同余信息。

## 检测与防御

- 不要公开任何与私钥因子相关的模逆、CRT 中间量或 φ 的等价信息；它们与 n 联立即可分解。
- RSA 密钥生成/接口应只暴露 (n, e) 与密文；对返回“调试/提示字段”的接口做审计，确认没有 p/q 的模逆或 φ。
- 检测：若返回值满足 `r1·p + r2·q = pq + 1` 形态（可用解密出的 p、q 复核），即说明发生了因子相关泄露。
