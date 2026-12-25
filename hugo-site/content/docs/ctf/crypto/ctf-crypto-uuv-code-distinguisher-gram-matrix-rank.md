---
id: ctf-crypto-uuv-code-distinguisher-gram-matrix-rank
title: (U,U+V) 码在 SGP 伪装下的可区分性：C·Cᵀ=S·(G·Gᵀ)·Sᵀ 中 G·Gᵀ 左上块为 0 且 rank(VUᵀ)≤50，使 dim(G·Gᵀ)≤100 可观察
type: scenario
domain: ctf
path: ctf/crypto
technique: uuv-code-gram-matrix-rank-distinguisher
tags:
- crypto
- mceliece
- coding-theory
- uuv-codes
- distinguisher
- gram-matrix
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:10:44+08:00'
  notes: 已对照原文 Crypto/LinearCasino 核对：G=[U U;V]、char2 下 G·G^T 左上块 2UU^T=0、VU^T 为 50x60 秩≤50 故 dim(G·G^T)≤100、SGP 下 C·C^T=S·(G·G^T)·S^T（P·P^T=I）、论文 dim(G∩G⊥)=10 对照法，均与原文公式一致。
url: /docs/ctf/crypto/ctf-crypto-uuv-code-distinguisher-gram-matrix-rank/
draft: false
kb_aliases:
- LinearCasino
- UUV 码区分
- McEliece 框架区分器
- 格拉姆矩阵秩
- SURF scheme
---

## 一句话结论

McEliece 框架的题目要求区分伪装后的 (U,U+V) 码与随机码：生成矩阵 G=[U U; V]（左上 U、右上 U、右下 V）；在 char 2 下 G·Gᵀ 的左上块 2·U·Uᵀ=0，而 V·Uᵀ 为 50×60 矩阵秩最多 50，因此 dim(G·Gᵀ)≤100；被 S（满秩或非满秩的 SGP 行变换）与置换 P 掩盖后，C·Cᵀ=S·(G·Gᵀ)·Sᵀ 与 P·Pᵀ=I 的关系保留该秩特征，观察 C·Cᵀ 即完成区分（论文另有 dim(G∩G⊥)=10 大概率成立的方法）。

## 原理

- **(U,U+V) 结构**：`G = [[U, U], [V]]`（按题设分块，U 50×60 级、V 右下块）。G·Gᵀ = [[2UUᵀ, UVᵀ], [VUᵀ, VVᵀ]]，在特征 2 下 2UUᵀ = 0。
- **秩上界**：VUᵀ 是 50×60 的矩阵，秩 ≤50；加上 VVᵀ 的贡献与 UVᵀ 对应块，dim(G·Gᵀ) ≤ 100（文中以 50×60、≤100 说明）。
- **掩护不破坏特征**：题目用 SGP（S 行混淆、G 码、P 置换）伪装 C=S·G·P。C·Cᵀ = S·G·P·Pᵀ·Gᵀ·Sᵀ = S·(G·Gᵀ)·Sᵀ（P·Pᵀ=I）；S 满秩时是行空间同构、非满秩时是同态映射，均保留“C·Cᵀ 的秩≤100/左上块为零结构”的可观察差异；随机矩阵的 C·Cᵀ 一般满秩。
- **论文方法对照**：(U,U+V) 码可证 dim(G∩G⊥)=10 以大概率成立，作为另一种区分方式；两者都指向“结构码在 Gram/对偶交维数上的不随机性”。
- **用途**：区分器可进一步用于密钥恢复（区分成功即证明目标使用的是 UUV 结构，再按论文解 U、V）。

## 触发条件

- McEliece 型公钥用 (U,U+V) 底码并仅以 SGP 混淆。
- 攻击者拿到公钥矩阵 C，可自由做线性代数（Gram 矩阵、秩、对偶）。
- 参数如文中（50×60 块）使秩上界明显小于随机矩阵秩。

## 利用步骤

1. 取公钥 G_pub=C；按 GF(2) 计算 M=C·Cᵀ。
2. 计算 M 的秩/左上块结构；若 rank(M)≤100（明显低于随机期望）即判定为 (U,U+V)。
3. 对照可用 dim(G∩G⊥)=10 方法二次验证：计算 G∩G⊥ 的交维数。
4. 区分成立后按 SURF 论文的恢复步骤解出 U、V（或直接利用区分结果攻击题目协议）。

## PoC

```python
# GF(2) 上的区分
M = C * C.transpose()          # 或矩阵乘法后 mod 2
r = M.rank()
assert r <= 100                # (U,U+V)：左上块 0 且 rank(VU^T) <= 50
# 对照论文方法
d = (C.row_space() & C.row_space().orthogonal()).dimension()
assert d == 10                 # 大概率成立
```

## 变体与关联

- 变体：其他结构码（(U,U+V) 的更一般 UUV、(U|U+V) 等）在 Gram/对偶交维度上有各自的区分特征；SURF scheme 原文给出完整区分器。
- 同题另解（LinearCasino 的玩家 Writeup 路线）：不做 Gram 区分，而是用 pqsigRM `find_U_UV` 的 hull 列配对 + find_swaps 结构恢复，把“恢复过程是否卡死/超时”当 1 秒超时侧信道 oracle 猜决策位，见 [[ctf-crypto-linear-casino-uuv-structure-recovery-timeout-oracle]]；两者为同一挑战的两条独立手法。
- 关联：McEliece 侧信道/结构攻击类卡（结构码的可区分性是密钥恢复的前置）。
- 边界：原文为概要级（confidence medium），具体维数按题设参数（50×60）书写。

## 检测与防御

- 密码设计：避免直接使用 (U,U+V) 等可被 Gram/对偶区分器识别的底码，或加入更强随机化（非线性变换等）。
- 审计：对基于编码的提案运行结构区分器（Gram 秩、对偶交维数）作为常规检查。
