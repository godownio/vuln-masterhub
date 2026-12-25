---
id: crypto-rsa-three-prime-polynomial-relations-elimination
title: 三素数 RSA 关系提示 P1=p²+q、P2=q²+r、P3=r²+p：消元求整数根恢复三因子
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-three-prime-hint-relations-polynomial-elimination
tags:
- rsa
- multiprime
- polynomial
- elimination
- factorization
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1098
  verified_at: '2026-12-13T00:38:22+08:00'
  notes: 已对照原文Polynomial题核对；用原文P1P2P3与r数值独立验证三条关系及八次消元式均成立，原文exp四次式残差等于p方减q方确为笔误，卡内推导正确
url: /docs/crypto/rsa/crypto-rsa-three-prime-polynomial-relations-elimination/
draft: false
kb_aliases:
- p²+q 提示消元
- 三素数多项式关系
- P1 P2 P3 恢复 r
- q²+r 与 r²+p
- 关系式因式分解分解 n
---

## 一句话结论

当三素数 RSA 给出的是素数之间的低次多项式关系（如 P1=p²+q、P2=q²+r、P3=r²+p）而不是 n 的因子时，可以把 p、q 都用 r 表示并代入第三个关系，得到只含 r 的一元多项式；r 是它的整数根，求出后回代即恢复 p、q、r 并得到私钥，无需分解大整数。

## 原理

- 题目给出 P1、P2、P3 三个 1024 位左右的提示值，各自是 512 位素数 p、q、r 的低次多项式；未知量只有三个，方程也有三个，理论上可解。
- 由 P3 = r² + p 得 p = P3 − r²；由 P1 = p² + q 得 q = P1 − p²；再代入 P2 = q² + r：
  `(P1 − (P3 − r²)²)² + r − P2 = 0`。
- 这是一个只含 r 的高次（8 次）整系数多项式；r 是真实素数，因此必然是该多项式的整数根。用符号多项式求根（Sage `roots()` 或因式分解）取出正整数根即可。
- 回代得到 p = P3 − r²、q = P1 − p²，验证 `p*q*r == n` 后按普通三素数 RSA 计算 φ=(p−1)(q−1)(r−1)、d=e⁻¹ mod φ 解密。
- 求解的关键是“整数根”这一强约束：高次多项式在实数域可能有多个近似根，但只有真实素数同时满足三条关系并整除 n；因此必须回代验证。

## 触发条件

- 三素数 RSA（n=p·q·r），素数各约 512 位，p、q、r 之间存在明确的低次多项式关系提示。
- 提示值足以消元得到单变量多项式，且该多项式存在可求的整数根。
- 已知 e 与密文 c；n 可由 p·q·r 还原或题目直接给出。

## 利用步骤

1. 按提示关系把两个变量用第三个变量表示，消元得到单变量整系数多项式。
2. 对多项式求整数根（优先用因式分解/`roots()`，避免纯数值求根漏根或精度问题）。
3. 对每个候选根回代求 p、q，检查 p、q 为素数且 `p*q*r == n`。
4. 计算 φ=(p−1)(q−1)(r−1)，d=e⁻¹ mod φ，m=c^d mod n，转字节得明文。

## PoC

```python
# SageMath；P1、P2、P3 为题目给出的三个关系提示
P1, P2, P3, e, c = ...
R.<r> = PolynomialRing(QQ)
f = (P1 - (P3 - r^2)^2)^2 + r - P2      # 由 q=P1-p²、p=P3-r² 代入 q²+r=P2
cands = [ZZ(rt) for rt, _ in f.roots(QQ) if rt.denominator() == 1 and rt > 0]
for r0 in cands:
    p = ZZ(P3 - r0^2)
    q = ZZ(P1 - p^2)
    n = p * q * r0
    if n > 0 and q > 1 and p > 1:
        phi = (p - 1) * (q - 1) * (r0 - 1)
        d = inverse_mod(e, phi)
        m = int(power_mod(c, d, n))
        print(m.to_bytes((n.nbits() + 7) // 8, 'big'))
        break
```

## 变体与关联

- 变体：关系式换成其他低次多项式（p+q、p·q+r 等），消元后同样归约为单变量整数根问题；变量更多时可用结式（resultant）消元。
- 变体：提示是 p、q 的线性组合且与 n 有公因子时，直接 gcd 分解（见 `crypto-rsa-two-linear-hints-small-coefficient-gcd`）。
- 关联：[[crypto-rsa-multiprime-cube-hint-linear-prime]]（立方提示 + 线性关系）、[[crypto-rsa-multiprime-partial-key-coppersmith]]（高位泄露场景的三素数分解）。
- 边界：关系式不足以消元、根不是整数、或提示被噪声污染时，需要改用格/Coppersmith；纯数值求根可能漏掉真实根，必须回代验证整除关系。

## 检测与防御

- 密码实现不应让素数之间存在可推导的低次关系；p、q、r 应独立随机生成。
- 关系提示、部分密钥、编码后的素数等都会大幅降低 RSA 安全性；对外不要暴露任何关于因子的等式或近似值。
- 审计时检查密钥生成代码是否用同一参数/多项式派生多个素数，以及是否在响应中泄露素数关系。
