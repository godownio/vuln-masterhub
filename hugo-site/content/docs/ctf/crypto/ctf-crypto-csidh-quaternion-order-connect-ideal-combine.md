---
id: ctf-crypto-csidh-quaternion-order-connect-ideal-combine
title: 四元代数 CSIDH 群作用合成：由 a1⋆O0、a2⋆O0 用 connect ideal 与 Z[√-p] 嵌入交换化，类 Diffie-Hellman 还原 (a1a2)⋆O0
type: scenario
domain: ctf
path: ctf/crypto
technique: quaternion-csidh-connect-ideal-combine
tags:
- crypto
- isogeny
- csidh
- quaternion-algebra
- order
- ideal
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:10:38+08:00'
  notes: 已对照原文 Crypto/OhMyDH 核对：CSIDH 群作用在四元代数的实现、仅给 O0/O1=a1⋆O0/O2=a2⋆O0、connect ideal I=span{ab} 同时为 O1 右理想与 O2 左理想、Q_{-1,-∞} 非交换而 Q_{-1,-p} 视为 Z[√-p] 扩张并在 lattice 中求 i/k 系数为 0 的嵌入 I、类 DH 合成还原 (a1a2)⋆O0，均与原文一致；原文为概要级，卡内 PoC 已注明按论文实现。
url: /docs/ctf/crypto/ctf-crypto-csidh-quaternion-order-connect-ideal-combine/
draft: false
kb_aliases:
- OhMyDH
- CSIDH 群作用合成
- 四元代数 order 连接理想
- connect ideal
- 同源密码分析
---

## 一句话结论

题目以 CSIDH 群作用（class group action）的“交换性组合”为考点：只公开 O0 及 O1=a1⋆O0、O2=a2⋆O0 三个 order，要求算出 (a1a2)⋆O0。曲线同源的困难性在于从曲线求自同态环；但在四元代数表示下，已知两个 order 时计算 connect ideal 很容易：取 I=span{ab | a∈O1, b∈O2}，它同时是 O1 的右理想与 O2 的左理想；由于 Q_{-1,-∞} 下元素非交换，需利用 Q_{-1,-p} 可看作 Z[√-p] 的扩张这一事实，在交换的 Z[√-p] 中求 I 的嵌入 I'（实现上即求 I 对应 lattice 在 i、k 处系数为 0 的向量），随后像 Diffie-Hellman 一样用 I' 作用即还原出组合后的 order。

## 原理

- **CSIDH 与群作用**：理想类群以 ⋆ 作用于超奇异椭圆曲线的同态环/order 集合；正常情况下由 O1、O2 无法直接组合出 (a1a2)⋆O0（这正是密钥交换能成立的原因）。
- **connect ideal**：对已知 order O1、O2，`I = span{ab}`（乘积生成的理想）天然满足 `o⋆I ∈ I (o∈O1)` 与 `I⋆o ∈ I (o∈O2)`，即 O1 的右理想、O2 的左理想——它“连接”两个 order。
- **非交换问题与嵌入**：Q_{-1,-∞}（-1 与 -∞ 处分歧的四元代数）中元素非交换，I 不能直接当交换意义下的理想做运算；但 Q_{-1,-p} 可视为 Z[√-p] 的扩张，而 Z[√-p] 交换——把 I 嵌入到 Z[√-p] 上（实现：计算 I 对应的 lattice 空间里在 i、k 坐标系数为 0 的向量）得到 I'。
- **交换化后合成**：I' 在交换代数中按类 Diffie-Hellman 的方式作用/组合，即可得到 (a1a2)⋆O0，还原目标 order（进而得到题目 flag/私钥）。
- 理论依据：Rational isogenies from irrational endomorphisms（eprint 2019/1202）。

## 触发条件

- 目标把 CSIDH 类群作用在四元代数下实现，且泄露/给出 O0、O1、O2 三个 order（或等价不变量）。
- 参数使 Q_{-1,-p} 扩张与 lattice 嵌入可行（题设小参数/特定 p）。
- 有实现工具（SageMath 四元代数/lattice 运算）与参考论文算法。

## 利用步骤

1. 解析题目参数，构造四元代数 B_{p,∞}，把 O0、O1、O2 表示为 lattice/基。
2. 计算 connect ideal I=span{ab | a∈O1, b∈O2}（按基向量乘积展开后取整格）。
3. 在 I 对应 lattice 中求在 i、k 系数为 0 的向量，得到交换扩张 Z[√-p] 下的嵌入 I'。
4. 按 Diffie-Hellman 式组合（以 I' 对 O0 做理想作用/或以 O1、O2 对应类合成）计算目标 order。
5. 输出/验证 (a1a2)⋆O0 与题目校验值。

## PoC

```text
# 概要（原文未给完整 exp，按论文算法实现）
I = span{a*b | a in O1, b in O2}
# 嵌入到 Z[sqrt(-p)]：求 I-lattice 中系数 i=0, k=0 的向量
I' = embed(I)
O_target = combine(O0, I')   # 类 DH 组合，输出 (a1a2)*O0
```

## 变体与关联

- 变体：不同分歧集合的四元代数（Q_{-1,∞} 等）对应不同的交换子代数与嵌入方式；同源 DH 的“malicious key”类攻击与本手法同源。
- 关联：SIDH 的 Castryck-Decru 等攻击背后也是“已知同源/order 求秘密”的思想。
- 边界：原文为概要级（confidence medium），参数与完整实现需按题目环境与论文复现。

## 检测与防御

- 协议：群作用密钥交换不应公开足以推出组合结果的 order/同源信息；对 SIDH 型方案采用后量子迁移并避开已知结构攻击参数。
- 实践：校验收到的 order/曲线是否来自合法类群元素（与文档中“恶意公钥”防护同理）。
