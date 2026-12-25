---
id: ctf-crypto-arx-feistel-prf-mod17-invariant-distinguisher
title: ARX+Feistel PRF 的 mod 17 不变量：T⋘20+T ≡ (2²⁰+1)T ≡ 0 (mod 17)，单轮 L'-R 仅取 {-k} 三值，15 轮分布卷积可区分随机
type: scenario
domain: ctf
path: ctf/crypto
technique: arx-feistel-mod17-invariant-distinguisher
tags:
- crypto
- arx
- feistel
- prf
- distinguisher
- modular-invariant
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:10:48+08:00'
  notes: 已对照原文 Crypto/PRFCasino 核对：T⋘20=2^20·T mod (2^64-1)、R+T⋘20+T 中 2^20+1=2^64-1≡0 mod 17、L-R≡-k mod 17(k∈{0,1,2})、单轮取值 0/15/16 概率 1/6/1/6/2/3、15 轮卷积 f=1/6+1/6*x^15+2/3*x^16 mod (x^17-1)、2 与 11 的分布差异，均与原文一致。
url: /docs/ctf/crypto/ctf-crypto-arx-feistel-prf-mod17-invariant-distinguisher/
draft: false
kb_aliases:
- PRFCasino
- ARX PRF 区分
- 模 17 不变量
- 循环移位不变量
- Feistel 结构分析
---

## 一句话结论

基于 ARX 与 Feistel 构造的 PRF 需要与随机输出区分：核心观察是轮函数中的 `T + (T<<<20)` 结构在模 2⁶⁴-1 下等于 `(2²⁰+1)·T`，而 `2²⁰+1 = 2⁶⁴-1 ≡ 0 (mod 17)`，于是组合 `L' = R + T⋘20 + T` 满足 `L' - R ≡ -k·2⁶⁴ ≡ -k (mod 17)`（k∈{0,1,2}，来自模 2⁶⁴ 的进位）；单轮 `L'-R mod 17` 只取 {0,15,16}，概率 1/6、1/6、2/3；经过 15 轮叠加后该差值在 mod 17 上的分布为多项式 `f=1/6+1/6·x¹⁵+2/3·x¹⁶` 在 `x¹⁷-1` 下的 15 次卷积，取值 2 与 11 的概率差最大，据此把 PRF 输出与随机区分开。

## 原理

- **旋转的模运算形式**：`T⋘20 = 2²⁰·T mod (2⁶⁴-1)`；故 `R + T⋘20 + T mod 2⁶⁴ ≡ R + (2²⁰+1)·T - k·2⁶⁴ (mod 2⁶⁴-1)`，其中 k∈{0,1,2} 为两次加法的进位。
- **mod 17 塌缩**：`2²⁰+1 = 2⁶⁴-1 = 0 (mod 17)`（因 2⁴ ≡ -1 (mod 17)，2²⁰ = 2^(4·5) ≡ -1，故 2²⁰+1≡0；同时 17 | 2⁸-1 的倍数链给出 2⁶⁴≡1），于是 `L' ≡ R - k·2⁶⁴ ≡ R - k (mod 17)`——每轮输出与输入的差只取决于进位 k。
- **单轮分布**：k=0/1/2 的概率分别约 1/6、1/6、2/3（取决于操作数的随机位），因此 `L'-R mod 17 ∈ {0,15,16}`。
- **多轮卷积**：把每轮差值看作独立小分布，15 轮叠加即 `f^15 mod (x^17-1)` 的系数分布（原文用 Sage 计算并 round 到 6 位小数）；在该分布下，取值 2 与 11 的概率差距显著，随机输出则接近均匀——用输出块的 `L_end - R_0 mod 17` 统计 2 与 11 的频次即可区分。
- **工程化**：题目用 15 次叠加场景，区分器只需少量样本即可把 PRF 与随机分开（进而可做密钥恢复/预言机攻击的基石）。

## 触发条件

- 目标 PRF/密码使用 `T + rotl(T, 20)` 一类 ARX 组合（旋转量与被模数满足 2^r+1 ≡ 0 mod m）。
- 结构为 Feistel/类 Feistel，轮间状态可直接计算 `L-R mod 17`。
- 可获得足够样本或在线查询预言机。

## 利用步骤

1. 识别轮函数中的 `T + (T<<<20)`（或参数化的 `T + (T<<<r)`）。
2. 推导不变量：`L' - R ≡ -k (mod 17)`，标定 k 的概率分布。
3. 用 Sage 计算 15 轮卷积分布 `f(x)^15 mod (x^17-1)`，找出概率差最大的取值（本题 2 与 11）。
4. 采集 PRF 输出（或预言机查询），计算各块的 `L_end - R mod 17`，统计目标取值的频率并与随机分布做判定。

## PoC

```python
PR.<x> = PolynomialRing(QQ)
f = 1/6 + 1/6*x^15 + 2/3*x^16
coeff = list(f**15 % (x^17-1))
coeff = [round(c, 6) for c in coeff]
# 比较 coeff[2] 与 coeff[11] 相对均匀分布 1/17 的偏差 -> 区分统计量
```

## 变体与关联

- 变体：其他旋转量 r 与模数 m 满足 `m | 2^r + 1` 时同类不变量成立；模 2^n±1 的旋转恒等式是 ARX 区分器常用工具。
- 关联：ARX 密码的 rotational/模不变量区分传统（如 Speck 类分析的简化版）。
- 边界：原文为概要级（confidence medium）；k 的概率与卷积系数按题设轮数与参数成立。

## 检测与防御

- 设计：避免 `T + rotl(T, r)` 这类会塌缩到小模数的不变量结构；加入非线性层或额外乘法打断模关系。
- 审计：对 ARX/Feistel 结构跑模不变量、旋转不变量区分器作为标准检验。
