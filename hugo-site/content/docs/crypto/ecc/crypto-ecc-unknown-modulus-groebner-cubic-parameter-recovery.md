---
id: crypto-ecc-unknown-modulus-groebner-cubic-parameter-recovery
title: 未知模数与三次曲线参数全未知：多倍点样本的 Gröbner 基恢复 q/a/b/c，x 缩放为 Weierstrass 后解 DLP
type: scenario
domain: crypto
path: crypto/ecc
technique: ecc-unknown-modulus-groebner-cubic-parameter-recovery
tags:
- crypto
- ecc
- groebner
- parameter-recovery
- unknown-modulus
- weierstrass
- discrete-log
- sage
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1148
  verified_at: '2026-12-13T11:14:39+08:00'
  notes: 已对照原文核对：q 为 80-bit 素数、G 加 5 个倍点样本、Gröbner 基输出 q 与 a+A/b+B/c+C 一次式、k^3=a 缩放为 Weierstrass、discrete_log 后按 E.order()//2 枚举口令均与原文一致；本轮已修正 PoC 立方根变量、子群表述与样本数量表述；未复跑 Sage 脚本
url: /docs/crypto/ecc/crypto-ecc-unknown-modulus-groebner-cubic-parameter-recovery/
draft: false
kb_aliases:
- 未知模数曲线参数恢复
- Gröbner 基恢复曲线参数
- 自定义群参数全未知
- x 轴缩放 Weierstrass 化
- 倍点样本恢复模数
- 多项式理想消元求模数
---

## 一句话结论

当自定义群只公开加法/倍点函数和若干「未知标量的倍点」样本，而模数 q 与曲线 `y² = a·x³ + b·x + c` 的 a、b、c 全部未知时，可把每个样本点代入曲线方程得到「模 q 为 0」的整数多项式，用足够多的样本（本例 6 个）构造理想并求 Gröbner 基：基里会直接出现常值元素 q 以及形如 `a+A`、`b+B`、`c+C` 的一次式，从而同时恢复模数与曲线参数；再做 x 轴缩放 `x' = k·x`（`k³ ≡ a (mod q)`）化为短 Weierstrass 曲线 `y² = x³ + (b/k)·x + c`，交给标准椭圆曲线库求离散对数即可还原隐藏标量。

## 原理

- **加法定律暴露曲线形式**：题目的 add 函数用斜率 `t=(y₂−y₁)/(x₂−x₁)`、`x₃=(b/c)·t²−x₁−x₂`、`y₃=t·(x₁−x₃)−y₁`，是平面三次曲线上的群律；整理后每个点满足 `y² = a·x³ + b·x + c`（a、b、c 与模数 q 均未知）。
- **样本点是「模 q 的零」**：对每个点 `(xᵢ, yᵢ)`（基点 G 及其若干倍点），整数 `fᵢ = a·xᵢ³ + b·xᵢ + c − yᵢ²` 都能被 q 整除，即 `fᵢ ≡ 0 (mod q)`；多个样本的这些多项式共享同一个未知因子 q 的结构。
- **Gröbner 基恢复 q 与系数**：把 a、b、c 当变量，在 `Z[a,b,c]` 中求 `f₁..f₆` 生成的理想的 Gröbner 基。由于所有 `fᵢ` 都是 q 的倍数，消元后基中会出现一个常值多项式 q（q 被从系数组合中解出），其余元素形如 `a+A`、`b+B`、`c+C`，于是 `a ≡ −A`、`b ≡ −B`、`c ≡ −C (mod q)`，模数与三个系数一并得到。
- **缩放为标准 Weierstrass**：令 `x' = k·x`，其中 `k³ ≡ a (mod q)`（在 `GF(q)` 上解 `x³−a` 的根，共 3 个任取其一）。代入得 `y² = a·(x'/k)³ + b·(x'/k) + c = x'³ + (b·k⁻¹)·x' + c`，即 `y² = x³ + A·x + B`（`A=b·k⁻¹ mod q`，`B=c`），点映射为 `(k·x, y)`。
- **DLP 与子群偏移**：用 Sage 的 `discrete_log(Q, G, operation='+')` 在恢复后的曲线上求标量倍。discrete_log 只给出 m 模 G 的阶的结果；若 G 只张成曲线群的一个真子群（原文估计其阶为 E.order() 的因子，指数为 2 时约为 E.order()//2），把 `m + i·v`（本例 `v = E.order()//2`）逐一代入 `long_to_bytes`，按可打印字节/口令格式筛选即可得到正确的 10 字节口令。

## 触发条件

- 目标实现自定义群加法/标量乘（输出点对），模数 q 与曲线系数不公开；
- 能拿到基点与若干非退化倍点样本（本例 6 个：G 与 5 个未知标量的倍点）；
- 曲线可整理为关于 x 三次、关于 y 二次的形式（`y² = a·x³ + b·x + c`）；
- q 与曲线子群足够小，使离散对数可计算（本例 q 为 80-bit 素数，Sage 可直接求出）。

## 利用步骤

1. 读自定义加法/倍点实现，由斜率与 x₃ 公式确定曲线方程形式（x₃ 含 `(b/c)·t²` 提示 `y² = a·x³ + b·x + c`）。
2. 收集样本点 `C₁..Cₙ = G, m₁G, …`，对每个点写 `fᵢ = a·xᵢ³ + b·xᵢ + c − yᵢ²`。
3. Sage 中 `Ideal(F).groebner_basis()`，从基中取常值元素为 q，其余一次式给出 a、b、c（基若输出 `a+A` 形式，取负即得 a mod q）。
4. 解 `k³ = a (mod q)` 取任一立方根，构造 `E: y² = x³ + (b·k⁻¹)x + c`，把所有点映射为 `(k·x, y)`。
5. `discrete_log(Q, G, operation='+')` 求目标标量 m；若 G 在真子群，枚举 `m + i·(E.order()//2)` 并 `long_to_bytes`，按可读口令筛选。

## PoC

```python
# Sage 骨架；C = [G] + Ps（基点与倍点样本）
R.<a, b, c> = PolynomialRing(ZZ)
F = [a*x^3 + b*x + c - y^2 for (x, y) in C]
gb = Ideal(F).groebner_basis()        # 本例输出形如 [a + A, b + B, c + C, q]
q  = ZZ([g for g in gb if g.is_constant()][0])   # 常值元素即模数
# 对每个一次基元素 g 在 a=b=c=0 处求值得到常数项，取负再模 q 即可得到对应系数
Fq.<u> = PolynomialRing(GF(q))
k  = (u^3 - a).roots()[0][0]          # k^3 = a 的任一立方根（a 为按上一步从基中取出的系数）
E  = EllipticCurve(GF(q), [b * inverse_mod(k, q) % q, c])
m  = discrete_log(E(C[-1][0]*k % q, C[-1][1]),
                  E(C[0][0]*k % q,  C[0][1]), operation='+')
for i in range(100):
    print(long_to_bytes(int(m + i * (E.order() // 2))))
```

注：Gröbner 基的元素顺序/符号随实现而变，系数提取需按实际输出调整；三个立方根都能完成 Weierstrass 化。

## 变体与关联

- 模数已知时不必用 Gröbner：直接对射影三次曲线做线性拟合求右核即可，见 [[crypto-ecc-unknown-curve-projective-cubic-fit-weierstrass-dlp]]。
- 曲线为 `y² = x³ + a·x + b`（只有 b 未知）时，两个点的曲线方程差值取 gcd 就能恢复模数，见 [[ctf-crypto-ecc-unknown-modulus-gcd-small-key-brute]]；本卡的多项式理想方法是「模数与全部系数都未知」的一般化。
- 已知 G 与 2G、仅 a 未知时可直接消元解二次方程，见 [[crypto-ecc-recover-curve-parameter-a-from-g-and-2g]]。
- 变体：加法律为一般 Weierstrass 形式（含 x²、xy、y 项）时需要更多样本与更多变量；曲线奇异（判别式为 0）时退化为加法群/乘法群，DLP 换用离散对数以外的方法；子群阶平滑时可用 Pohlig-Hellman 替代通用 DLP。

## 检测与防御

- 设计层面：把模数或曲线参数保密不构成安全性——攻击者可用公开的运算样本恢复全部参数；应使用标准曲线与公开参数，并保证存在大素数阶子群，避免在 80-bit 级小域上做离散对数。
- 输出层面：不要输出同一基点的大量低次倍点样本；如业务确需公开相关点，应做随机盲化或改用经过验证的加密方案。
- 审计/出题视角：看到「自定义 add/mul + 只给点、不给模数」的实现，优先尝试曲线方程拟合与理想消元，而不是直接爆破标量。
