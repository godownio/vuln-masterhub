---
id: crypto-rsa-phi-quadratic-en2-continued-fraction
title: φ=(p²+p+1)(q²+q+1) 变体 RSA：φ≈n² 时对 e/n² 做连分数恢复 k/d 与 φ 并解密
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-phi-quadratic-en2-continued-fraction
tags:
- crypto
- rsa
- variant
- continued-fraction
- wiener
- small-d
- factorization
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1148
  verified_at: '2026-12-13T11:14:45+08:00'
  notes: 已对照原文核对：对 e/n^2 连分数、跳过 k=0 与 k=1、(e*d-1) 整除 k 验证、phi=(e*d-1)//k、d=e^-1 mod phi 后 good_power 解密与原文一致；与 λ(n) 连分数卡差异（有效模数 n^2、无需分解 n）成立；未复跑脚本
url: /docs/crypto/rsa/crypto-rsa-phi-quadratic-en2-continued-fraction/
draft: false
kb_aliases:
- e/n^2 连分数
- 广义 Wiener 变体
- φ 约等于 n 平方
- 连分数恢复 φ
- 小 d 250bit RSA 变体
---

## 一句话结论

对群指数 `φ=(p²+p+1)(q²+q+1)≈n²` 的 RSA 变体，若私钥 `d` 足够小（本例 250 bit、n 1024 bit），密钥方程 `e·d−1=kφ` 使 `e/n² ≈ k/d`；对 `e/n²` 做连分数展开，枚举收敛 `k/d`，用 `(e·d−1) mod k == 0` 验证并得到 `φ=(e·d−1)/k`，再取 `d' = e⁻¹ mod φ`，即可在变体群运算中解密，无需分解 n。

## 原理

- **该变体的 φ 近似 n²**：`φ=(p²+p+1)(q²+q+1) = s² + (n+1)s + (n²−n+1)`（`s=p+q`），相对 n² 只差 `O(n^{3/2})`，即 `φ/n² = 1 + O(1/√n)`。
- **广义 Wiener 形式**：`e·d ≡ 1 (mod φ)` 给出 `e·d − 1 = k·φ`，`k < d`。两边除以 φ 得 `e/φ = k/d + 1/(d·φ)`；再用 `φ ≈ n²` 换成
  `e/n² ≈ k/d`，误差约为 `k/d·O(1/√n) + 1/(dφ)`。当 `d` 相对 n 足够小（本例 `d≈n^{1/4}` 量级）时，`k/d` 会出现在 `e/n²` 的连分数收敛序列中，这正是 Wiener 攻击的推广——把标准 Wiener 的「模数 ≈ n」替换为「有效模数 ≈ n²」。
- **验证与恢复 φ**：对每个收敛 `k/d`，检查 `(e·d − 1) mod k == 0`；成立时 `φ = (e·d − 1)/k` 就是群指数（或其小倍数）。由 `e·d ≡ 1 (mod φ)` 重新求 `d' = e⁻¹ mod φ`（与收敛中的 d 可能相差 φ 的倍数，取模后一致）。
- **为什么不需要分解 n**：变体群的解密只需要指数 d'（`φ` 是群指数），拿到 φ 后 `d' = e⁻¹ mod φ` 即可在题目的自定义群运算（`good_power(c, d', n)` 一类）中还原明文。要额外验证时也可用 `{p·q=n, (p²+p+1)(q²+q+1)=φ}` 联立解出 p、q。
- **与标准 Wiener/λ 连分数的区别**：标准 Wiener 用 `e/n`（φ(n)≈n），λ(n) 版本用 `e·g/n`；本变体必须用 `e/n²`，因为群指数是 n² 量级，直接对 `e/n` 做连分数不会出现目标收敛。

## 触发条件

- RSA 变体：`φ=(p²+p+1)(q²+q+1)`（可从题目源码的 φ 表达式与 `p=a²+3b²`、`p≡1 (mod 3)` 生成识别），`e = d⁻¹ mod φ`；
- `e` 的位长约为 n 的两倍（本例 e 约 2048 bit、n 1024 bit），`d` 明显小于 φ（本例 250 bit）；
- 能进行大整数连分数/收敛计算（Sage 或自写连分数）；
- 有密文或只需恢复私钥完成挑战。

## 利用步骤

1. 由题目代码确认 `φ=(p²+p+1)(q²+q+1)`，观察 `e` 约为 `n²` 量级。
2. 计算 `e/n²` 的连分数展开，枚举前若干个收敛 `k/d`。
3. 跳过 `k=0`、`k=1` 的收敛；对每个候选检查 `(e·d − 1) % k == 0`。
4. 命中时令 `φ=(e·d−1)//k`，`d' = e⁻¹ mod φ`。
5. 在题目的自定义群运算中解密：`m = good_power(c, d', n)`（或等价群幂），按字节还原明文。
6. 可选验证：联立 `p·q=n` 与 `(p²+p+1)(q²+q+1)=φ` 解出 p、q，并用 `p·q=n`、`p、q` 为素数复核。

## PoC

```python
# Sage；n、e 为该变体公钥，c 为变体群中的密文
cc = continued_fraction(e / n^2)
for i in range(1000):
    k = cc.numerator(i)
    d = cc.denominator(i)
    if k in (0, 1):
        continue
    if (e * d - 1) % k == 0:
        phi = (e * d - 1) // k
        d2  = inverse_mod(e, phi)
        print(phi, d2)
        # m = good_power(c, d2, n)   # 题目自定义群运算解密
        break
```

```python
# 可选：由 φ 与 n 反解 p、q 做验证
# solve([p*q == n, (p^2+p+1)*(q^2+q+1) == phi], [p, q])
```

## 变体与关联

- 同变体若 `d` 不在连分数可恢复的范围内，可改用多变量格攻击，见 [[crypto-rsa-phi-quadratic-poly-lattice-factorization]]。
- 标准小 d（e 与 n 同量级）连分数攻击见 [[crypto-rsa-wiener-small-private-exponent-large-e]]；λ(n) 版本 `e·g/n` 见 [[crypto-rsa-continued-fraction-lambda-factorization]]；本卡的关键差异是有效模数为 `n²`。
- 变体：若 φ 是 `n^k` 量级的多项式（其它变体群），把 `e/n^k` 作为连分数输入同理；若 `d` 稍大导致收敛不命中，可枚举小倍数或改走格方法。

## 检测与防御

- 设计层面：变体 RSA 不要使用远小于 φ 的私钥 d；`e` 的位数约为 n 的两倍（φ≈n²）本身就是可识别特征，配合小 d 会被连分数直接恢复 φ。
- 参数层面：d 应与 φ 同量级（例如不小于 φ 的 1/4 次方所对应的安全界），并对 `e/n²` 的收敛类攻击做评估。
- 审计视角：看到 `phi=(p**2+p+1)*(q**2+q+1)` 且 `e` 很大时，先用连分数（快、无格依赖）尝试，再考虑多变量格。
