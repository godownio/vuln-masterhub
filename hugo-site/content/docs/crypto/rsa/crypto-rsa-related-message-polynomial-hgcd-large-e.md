---
id: crypto-rsa-related-message-polynomial-hgcd-large-e
title: RSA 多项式相关明文 + 大指数：对 P1(x)^e−c1 与 P2(x)^e−c2 用半 GCD 求多项式公因式恢复明文
type: scenario
domain: crypto
path: crypto/rsa
technique: rsa-related-message-half-gcd-large-exponent
tags:
- rsa
- related-message
- franklin-reiter
- polynomial-gcd
- hgcd
- lattice
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1107
  verified_at: '2026-12-13T02:43:11+08:00'
  notes: 已对照原文与图06核对：m1=p1m2+p2m+p3 与 m2=q1m2+q2m+q3（二次多项式相关明文），c1=m1^e mod n、c2=m2^e mod n，e=2999，构造 P1(x)^e-c1 与 P2(x)^e-c2 用 HGCD 加速多项式 GCD，res.monic().coefficients()[0] 取负得 m；HGCD 递归、quo_rem 高低半与 2x2 变换回代实现与原文逐行一致；未本机复跑
url: /docs/crypto/rsa/crypto-rsa-related-message-polynomial-hgcd-large-e/
draft: false
kb_aliases:
- 非线性相关消息攻击
- 二次多项式相关明文
- Franklin-Reiter 推广
- HGCD 加速多项式 GCD
- 大指数相关消息
- 同一模数相关明文
---

## 一句话结论

同一 RSA 模数 `n` 与同一指数 `e` 下，若两个明文满足已知的多项式关系 `m1 = P1(m)`、`m2 = P2(m)`（系数全部已知，典型是两条二次多项式），则无需私钥：`P1(x)^e − c1` 与 `P2(x)^e − c2` 在 `Z_n[x]` 中都以 `x = m` 为根，二者的多项式最大公因式含有一次因子 `x − m`；当 `e` 很大（如 2999）导致多项式次数为 `e` 时，用半 GCD（half-gcd）替代朴素欧几里得，可在准线性多项式运算量内算出 GCD，取首一一次式的常数项取负即得 `m`。

## 原理

- 两个密文满足 `c1 ≡ m1^e (mod n)`、`c2 ≡ m2^e (mod n)`，且 `m1 = P1(m)`、`m2 = P2(m)`，`P1`、`P2` 为已知系数多项式（文中为二次：`p1·x² + p2·x + p3` 与 `q1·x² + q2·x + q3`）。
- 构造 `F1(x) = P1(x)^e − c1`、`F2(x) = P2(x)^e − c2`。把 `x = m` 代入：`F1(m) = m1^e − c1 ≡ 0 (mod n)`，`F2(m) = m2^e − c2 ≡ 0 (mod n)`，所以 `x − m` 同时整除 `F1`、`F2`（模 `n` 的多项式环中），`gcd(F1, F2)` 至少含一次因子 `x − m`。
- 若 `gcd` 结果恰为首一一次式 `x − m`，常数项即 `−m`，取负恢复明文；若余下高次因子，说明明文关系或模数假设有误，或需要对公因式继续分解。
- **为什么需要半 GCD**：`F1`、`F2` 的次数都是 `e`（如 2999），朴素欧几里得每步做多项式除法，总复杂度约 `O(e²)` 次多项式乘法，系数是 2048 位大整数，实际过慢。半 GCD 采用分治：取 `a`、`b` 的高半部分递归求 2×2 变换矩阵把 `(a,b)` 降到约一半次数，再在低半部分重复，复杂度降到 `O(M(e) log e)`（`M` 为多项式乘法代价），使 `e≈3000` 可解。
- **系数可逆性**：GCD 过程需要首项系数模 `n` 可逆。若某步首项系数与 `n` 不互素，`gcd(系数, n)` 往往直接给出 `n` 的因子——这本身是意外收获（可分解模数），也解释了该攻击的前提：`P1`、`P2` 的首项系数（如密钥生成用的素数）通常与 `n` 互素。
- 该攻击不依赖 `e` 小，只依赖“两个明文间存在已知低次多项式关系”；指数越大，半 GCD 的加速越关键。

## 触发条件

- 同一 `n`、同一 `e` 加密了两个明文，且攻击者知道 `m1`、`m2` 之间的精确多项式关系（次数远小于 `e`）及全部系数。
- `e` 任意大小；`e` 大时需半 GCD 等快速多项式 GCD 实现（Sage/FLINT 或自实现 HGCD）。
- 多项式首项系数在模 `n` 下可逆（否则直接得到 `n` 的因子）。
- 明文规模小于 `n`（常规 RSA 加密条件）。

## 利用步骤

1. 收集两组密文 `c1`、`c2`、模数 `n`、指数 `e`，以及明文关系多项式 `P1`、`P2` 的全部系数。
2. 在 `Z_n[x]` 上构造 `F1 = P1(x)^e − c1`、`F2 = P2(x)^e − c2`（直接幂展开，次数为 `deg(P)·e`）。
3. 用半 GCD 求 `G = gcd(F1, F2)`：递归取高低半部分、维护 2×2 变换矩阵、在缩小规模后回代，避免整系数朴素除法。
4. 对 `G` 归一化为首一多项式；若为一次式 `x − m`，取 `m = −G.constant_coefficient()`。
5. 验证：`pow(m, e, n) == c1`（且按 `P2` 计算的 `m2` 满足 `pow(m2, e, n) == c2`）。
6. 若 `G` 非一次式，检查系数关系是否正确，或尝试对 `G` 的因子逐一检验根。

## PoC

```python
# SageMath：多项式构造 + 半 GCD（HGCD 实现见下）
R.<x> = PolynomialRing(Zmod(n))
g1 = (p1*x*x + p2*x + p3)^e - c1
g2 = (q1*x*x + q2*x + q3)^e - c2

# 用半 GCD 版求最大公因式（朴素 g1.gcd(g2) 在 e≈3000 时过慢）
res = HGCD_GCD(g1, g2)
res = res.monic()
assert res.degree() == 1
m_int = -res.coefficients()[0]
print(long_to_bytes(int(m_int)))
```

半 GCD 的核心是“先处理高半部分”：

```python
def HGCD(a, b):
    # 返回 2x2 变换矩阵 (R00,R01,R10,R11)，使 c=R00*a+R01*b, d=R10*a+R11*b 的次数近似减半
    if 2*b.degree() <= a.degree() or a.degree() == 1:
        return 1, 0, 0, 1
    m = a.degree() // 2
    a_top, _ = a.quo_rem(x^m); b_top, _ = b.quo_rem(x^m)
    R = HGCD(a_top, b_top)
    c = R[0]*a + R[1]*b; d = R[2]*a + R[3]*b
    q, e2 = c.quo_rem(d)
    d_top, _ = d.quo_rem(x^(m//2)); e_top, _ = e2.quo_rem(x^(m//2))
    S = HGCD(d_top, e_top)
    return (S[1]*R[0] + (S[0]-q*S[1])*R[2],
            S[1]*R[1] + (S[0]-q*S[1])*R[3],
            S[3]*R[0] + (S[2]-q*S[3])*R[2],
            S[3]*R[1] + (S[2]-q*S[3])*R[3])

def HGCD_GCD(a, b):
    q, r = a.quo_rem(b)
    if r == 0:
        return b
    R = HGCD(a, b)
    c = R[0]*a + R[1]*b; d = R[2]*a + R[3]*b
    if d == 0:
        return c.monic()
    q, r = c.quo_rem(d)
    if r == 0:
        return d
    return HGCD_GCD(d, r)
```

## 变体与关联

- 线性关系 `m2 = a·m1 + b` 且 `e` 小：即经典 Franklin-Reiter 攻击（`crypto-rsa-franklin-reiter-affine-related-message`），可用朴素欧几里得；本卡是其“非线性多项式关系 + 大指数”的推广，半 GCD 是可行性的关键。
- 已知明文高位/低位、同一消息不同填充等场景可转化为多项式相关消息，与 Coppersmith 相关明文攻击（`crypto-rsa-partial-plaintext-high-bits-coppersmith`）同族。
- 若两个关系多项式的首项系数与 `n` 不互素，GCD 过程中的不可逆系数会直接暴露 `n` 的因子，可作为分解模数的旁路。
- 关系多项式系数来源于 `n` 的因子（如本例的 `p1…q3`）时，先恢复这些系数往往需要另一组结构分解（对近似倍数/平方和/共享前缀等素数生成关系的方程求解），两类手法常串联使用。

## 检测与防御

- 加密协议层面：同一公钥（同一模数）加密相关明文是危险用法；应使用带随机化的填充（OAEP），使同一明文每次加密结果不同、破坏可预测的多项式关系。
- 系统设计层面：避免把同一秘密 `m` 通过确定性多项式变换生成多个值再分别加密；密钥封装中使用 KEM/DEM 结构。
- 密钥层面：`n` 在不同用户/会话间复用时，相关明文攻击与共模攻击的风险成倍放大；每个密钥对只用于其预期用途。
- 检测层面：若观察到同一模数下多条密文且已知其明文间关系（如协议字段可预测），应视为可解密风险，轮换密钥并审查加密方案。
