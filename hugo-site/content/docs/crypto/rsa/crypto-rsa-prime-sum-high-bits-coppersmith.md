---
id: crypto-rsa-prime-sum-high-bits-coppersmith
title: RSA 已知 p+q 高位：近似 p 后一元 Coppersmith 小根恢复素数并分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-prime-sum-high-bits-coppersmith
tags:
- rsa
- coppersmith
- small-roots
- partial-key
- factorization
- ctf-crypto
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1143
  verified_at: '2026-12-13T09:59:30+08:00'
  notes: 已对照原文 gift 题核对；gift 除以 2024 减 2 后清 86 位的近似 p 加 Coppersmith 流程与 exp 一致；本机无 Sage 未复跑
url: /docs/crypto/rsa/crypto-rsa-prime-sum-high-bits-coppersmith/
draft: false
kb_aliases:
- p+q 高位泄露
- p+q 带噪提示
- 近似 p 高位 Coppersmith
- small_roots 分解 n
- 和式提示分解 RSA
---

## 一句话结论

当提示以 `2024·(p+q)+小噪声` 之类形式泄露了 `(p+q)` 的高位时，先剥离已知乘数与常数项、按噪声位长清零低位得到 `S_high`，用实数多项式 `x·(S_high−x)−n` 的根近似 `p` 得 `phigh`，再对 `f(y)=phigh+y (mod n)` 做一元 Coppersmith 小根求解（`X` 取噪声上界），即可恢复完整 `p` 并分解 `n`。

## 原理

- **和与积定根**：`p`、`q` 是 `x·(p+q−x)=n` 的两根；只要知道 `p+q` 的近似值就能定位 `p` 的位置。
- **噪声项位长很小**：本题 `p'=p+2r+1`、`q'=q−r²`（`r` 为 40 位随机数），`gift/2024 = (p+q) − (r−1)² + 2`，噪声 `(r−1)² < 2^80`，相对 512 位素数是极小的扰动；清零低 86 位即可得到 `S_high`，与真实 `p+q` 的误差 < 2^87。
- **近似 p**：以 `S_high` 代入方程，实根与真实 `p` 的偏移约 `p·err/|q−p|`，量级与噪声上界相当（约 2^87），即 `p = phigh + y`，`|y| < X`。
- **Coppersmith**：`f(y)=phigh+y ≡ 0 (mod p)`，且 `p | n`、`p ≈ n^0.5`。取 `beta=0.4`（≤0.5 的保守下界）、`δ=1`，可解范围约 `X < n^0.16`；对 1024 位 `n` 约 2^163，远大于 2^90 的未知量，因此小根可求。
- **为什么"高位"就够**：Coppersmith 只要求未知低位小于界，不需要精确的 `p+q`；位数估计正确时 `small_roots` 直接返回 `y`。

## 触发条件

- 给出 `n`、`e`、`c` 及一个泄露 `p+q`（或 `p+q` 的倍数）的提示，提示上叠加的噪声位长远小于素数的位长（如 40 位噪声对 512 位素数）。
- 能从提示表达式剥离已知乘数/常数项，并估计噪声上界，使 `S_high` 与真实 `p+q` 之差落在 `small_roots` 的 `X` 范围内。
- 具备 SageMath（`small_roots`）环境。

## 利用步骤

1. 由提示表达式算出 `S_est`，减去确定的常数项，得到 `p+q` 的近似值。
2. 按噪声位长清零低位（如噪声平方为 80 位则清 86 位）：`S_high=(S_est>>k)<<k`。
3. 在 `RealField(1000)` 上求 `x·(S_high−x)−n` 的实根，取接近 `p` 的根作为 `phigh`。
4. 构造 `f(y)=phigh+y` over `Zmod(n)`，`small_roots(X=2^90, beta=0.4)` 得 `y0`；`p=phigh+y0`，验证 `n%p==0`，`q=n//p`。
5. 求 `d=inverse(e,(p-1)(q-1))`，常规解密。

## PoC

```python
# SageMath
# gift = 2024 * ((p + 2*noise + 1) + (q - noise^2))
S_est = gift // 2024 - 2        # = (p+q) - (noise-1)^2
x1 = (S_est >> 86) << 86        # 保留 p+q 高位，误差 < 2^87

PR.<x> = PolynomialRing(RealField(1000))
phigh = int((x * (x1 - x) - n).roots()[0][0])   # ≈ p

PR.<y> = PolynomialRing(Zmod(n))
y0 = (phigh + y).small_roots(X=2**90, beta=0.4, epsilon=0.01)[0]
p = int(phigh + y0)
q = n // p
assert p * q == n
```

说明：结构照原文思路；本机无 Sage 环境，未复跑。清零位数与 `X` 需按噪声位长调整，不能机械照抄。

## 变体与关联

- 变体：提示直接给 `p` 的高位/前缀（如 PEM 中低位置零）时，同样用 `phigh+y` 小根，见 [[crypto-rsa-multiprime-partial-key-coppersmith]]、[[crypto-rsa-crt-multi-modulus-high-bits-coppersmith-low-bits]]。
- 变体：若得到的是精确 `p+q`，直接解二次方程即可，见 [[crypto-rsa-known-prime-sum-quadratic-factorization]]；带小噪声的和式提示见 [[crypto-rsa-noise-hint-p-plus-q-factorization]]。
- 关联：[[crypto-rsa-boneh-durfee-partial-pq-highbits]]（p/q 高位 + 小 `d` 的格方法）。
- 边界：噪声位长超过 Coppersmith 界（约 `n^0.16`）时失败；`S_high` 偏高或清零过多导致 `phigh` 偏差超出 `X` 也会失败，需要调整清零位数或改用二元 Coppersmith。

## 检测与防御

- 不要输出任何与 `p+q` 相关的值（含乘常数、加噪、噪声平方等形式）；审计 RSA 题目/实现中形如 `k*(p+q)` 的提示。
- RSA 素数应独立随机生成并保证差值足够大；私钥因子相关的和、差、积都不得进入日志或调试输出。
