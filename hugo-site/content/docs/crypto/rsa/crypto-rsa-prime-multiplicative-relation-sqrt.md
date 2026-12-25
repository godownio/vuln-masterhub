---
id: crypto-rsa-prime-multiplicative-relation-sqrt
title: RSA 素数近似倍数关系 q≈k·p（乘数已知）：对 n/k 开方直接分解 n
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-multiplicative-prime-relation-sqrt
tags:
- rsa
- factorization
- structured-prime
- sqrt
- weak-keygen
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1107
  verified_at: '2026-12-13T02:43:17+08:00'
  notes: 已对照原文与图04核对：q1=nextprime(2024*p1)，n1=p1*q1=2024*p1^2+p1*x，x 很小（原文一般小于1500），p1=iroot(n1//2024,2)[0] 与原文解法一致；PoC 的 isqrt(n//k) 与附近微调表述正确；未本机复跑
url: /docs/crypto/rsa/crypto-rsa-prime-multiplicative-relation-sqrt/
draft: false
kb_aliases:
- q=nextprime(k*p) 分解
- 素数倍数关系攻击
- n/k 开方分解 RSA
- 结构化素数生成
- 小乘数关系素数
---

## 一句话结论

若 RSA 密钥生成用固定小乘数从 `p` 构造 `q`（如 `q = nextprime(k·p)`，`n = p·q = k·p² + p·x`，`x` 为很小的 nextprime 间隔且乘数 `k` 已知），则 `p ≈ √(n/k)`：对 `n // k` 取整数平方根即可得到 `p` 的候选值，验证 `n mod p == 0`，必要时在平方根附近微调，即可在多项式时间内分解 `n` 并恢复私钥。

## 原理

- 生成关系：`q = k·p + x`，其中 `k` 为脚本中写死的乘数（文中为四位常数），`x = q − k·p` 是 `nextprime` 造成的微小偏移（远小于 `p`）。
- 乘积：`n = p·q = k·p² + p·x`。两边除以 `k` 再开方：
  `√(n/k) = √(p² + p·x/k) = p·√(1 + x/(k·p))`。
  由于 `x ≪ k·p`，`√(n/k)` 与 `p` 的相对误差约为 `x/(2kp)`，极小，整数平方根通常直接等于 `p`。
- 因此 `p = isqrt(n // k)`（向下取整的整数平方根）即为候选；若因取整偏差落到 `p±1` 附近，局部搜索几个值即可。
- 拿到 `p` 后 `q = n // p`，按标准 RSA 计算 `d = e⁻¹ mod φ(n)` 解密；无需任何格或分解算法。
- 推广：任何“`n` 关于 `p` 的低次已知多项式关系、且系数已知”的生成方式（如 `q = k·p + c`、`q = k·p + nextprime 偏移`）都可先用首项系数把规模缩到 `√(n/k)` 再精修。
- 边界：若 `x` 与 `p` 同量级（乘数关系被大随机偏移破坏），开方近似失效；若 `k` 未知，可对小整数 `k` 枚举（`k=1` 退化为近邻素数/Fermat）。

## 触发条件

- 已知或可猜出乘数 `k`（密钥生成脚本泄露、题目给出、或小范围枚举）。
- `q` 与 `k·p` 的偏移 `x` 远小于 `p`（`nextprime` 间隔通常只有几十到几千）。
- `p`、`q` 同为素数、`n = p·q`；`e` 公开。
- 只要能做大整数开方（`gmpy2.iroot`、`math.isqrt`）即可。

## 利用步骤

1. 取得 `n`、`e`、密文 `c` 与候选乘数 `k`。
2. 计算 `p0 = isqrt(n // k)`（或 `gmpy2.iroot(n // k, 2)[0]`）。
3. 校验 `n % p0 == 0`；不整除时在 `p0` 附近做小范围搜索（如 `p0−2000 … p0`，利用 `q − k·p` 很小这一约束逐个试除）。
4. 得到 `p` 后 `q = n // p`，`φ = (p−1)(q−1)`，`d = e⁻¹ mod φ`，`m = pow(c, d, n)`。
5. 对结果做 `p*q == n` 与明文格式校验。

## PoC

```python
from math import isqrt
from Crypto.Util.number import long_to_bytes, inverse

k = 2024                      # 生成脚本中的固定乘数（示例）
p = isqrt(n // k)             # p 的候选
while n % p != 0:             # 取整偏差时附近微调
    p -= 1
q = n // p
phi = (p - 1) * (q - 1)
d = inverse(e, phi)
m = long_to_bytes(pow(c, d, n))
print(m)
```

（若偏移较大，可改为对 `p_candidate + i`（`i` 取小范围整数）逐一试除，或对 `k` 也做小范围枚举。）

## 变体与关联

- `k=1` 且 `x` 很小时退化为近邻素数攻击（费马分解，`crypto-rsa-fermat-close-prime-factorization`）；本卡覆盖 `k>1` 的“倍数 + 小偏移”情形。
- 与 `crypto-rsa-known-prime-sum-quadratic-factorization`（已知 `p+q`）不同：本卡只知道乘积的比例关系，先开方再局部修正。
- 与 `crypto-rsa-consecutive-prime-chain-nextprime-product`（`q` 由 `p` 连续 `nextprime` 生成、两者接近）的区别：本卡 `q ≈ k·p`，两素数相差约 `k` 倍，普通费马失效，必须先除以 `k`。
- 若乘数 `k` 未知，可对 `k` 从小到大枚举并各做一次开方+试除；`k` 与 `p` 的组合检查成本仍很低。

## 检测与防御

- 密钥生成代码审计：搜索形如 `q = nextprime(k*p)`、`q = k*p + c` 的语句；素数必须独立随机生成，禁止由另一个素数经确定关系派生。
- 生成后自检：检查 `n` 是否接近 `k·p²` 的结构（可用候选 `k` 枚举做快速探测），并验证 `p`、`q` 的比值不是小整数或简单分数。
- 使用标准密钥生成库并校验 `|p − q|` 足够大（通常要求差值至少数百位），避免任何可预测的比例关系。
- 若使用服务器辅助或快速密钥生成方案，要求辅助方提供可验证的随机性证明，避免乘数/偏移可预测。
