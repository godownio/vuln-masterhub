---
id: ctf-crypto-multidimensional-subset-sum-bkz-recovery
title: 多维子集和：同一 0/1 向量满足多组背包和时 BKZ 约出共享位向量
type: scenario
domain: ctf
path: ctf/crypto
technique: multidimensional-subset-sum-bkz
tags:
- ctf
- crypto
- lattice
- bkz
- lll
- subset-sum
- knapsack
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1078
  verified_at: '2026-12-11T23:00:49+08:00'
  notes: 已对照原文核对：(n+1)x(n+k)多列格构造、共享0/1向量与最后k维为0的推导正确；n=64/k=3/32bit权重/d约0.67与BKZ block_size=20均出自原文；BKZ路径未本地复现故保留medium
url: /docs/ctf/crypto/ctf-crypto-multidimensional-subset-sum-bkz-recovery/
draft: false
kb_aliases:
- 多维背包
- 多维子集和
- 多方程子集和
- BKZ 背包
- multidimensional subset sum
---

## 一句话结论

当同一个未知 0/1 向量 `x_1..x_n` 同时满足多组背包和 `s_t = Σ_j a_{t,j}·x_j (t=1..k)` 时，把 k 组权重和目标分别作为最后 k 列拼成 `(n+1)×(n+k)` 格，目标向量 `(2x_1-1, …, 2x_n-1, 0, …, 0)` 长度仍为 `√n`；但多列使格"更稠密"，LLL 常约不动，需要 BKZ（block size 可调）才能稳定恢复共享位向量（典型用途：从多组加权和恢复一个素数的二进制位串）。

## 原理

- 每个方程单独看都是子集和；多维的密度定义为 `d = n / (k·log2(max a))`，`k` 为方程数。`k` 增大使密度变低，但格的维度/列结构也变复杂，LLL 的近似因子不足以分离目标向量。
- 格构造：`(n+1)×(n+k)` 整数矩阵
  - 前 `n` 行：第 `j` 行对角位置为 `2`，最后 `k` 列依次填 `N·a_{1,j}, …, N·a_{k,j}`；
  - 最后一行：前 `n` 列为 `1`，最后 `k` 列依次填 `N·s_1, …, N·s_k`。
- 取系数向量 `(x_1, …, x_n, -1)`，左乘得到 `(2x_1-1, …, 2x_n-1, N·(Σx_j a_{1,j} - s_1), …, N·(Σx_j a_{k,j} - s_k)) = (±1, …, ±1, 0, …, 0)`，长度 `√n`，是格中极短的向量。
- 为什么需要 BKZ：多列把格的行列式/正交缺陷放大，LLL 的短向量近似比不够；BKZ 用 block size 内的枚举寻找更短基向量，block size 越大越强（也越慢）。维度小、k 小或密度足够低时 LLL 也可能直接成功，可先试 LLL 再升到 BKZ。
- 读数：约减基中最后 `k` 维全为 0 且前 `n` 维全为 ±1 的行即候选；`+1→1、-1→0`，整行取反为补集解，需要按外部约束（位串范围、素数性、已知前缀）二选一。

## 触发条件

- 同一组 0/1 选择位出现在多组加权和中（例如同一个素数的二进制位被 k 组不同权重分别求和）；
- 每组权重与目标和已知、`S` 精确无噪声；
- 密度 `d = n / (k·log2(max a))` 足够小（示例 n=64、k=3、权重 32 bit，d≈0.67）；
- 有 Sage 的 `BKZ`，block size 可调（示例 20）。

## 利用步骤

1. 确认多组方程共享同一 0/1 向量（通常由同一生成脚本产生）。
2. 构造 `matrix(ZZ, n+1, n+k)`：行 `j` 对角置 2、最后 k 列填各组权重 `A[t][j]`；最后一行前 n 列置 1、最后 k 列填 `S[t]`（缩放 N 可先取 1 或 5）。
3. `U.BKZ(block_size=20)`；未出解时增大 block size（10→30）或调缩放。
4. 找最后 k 维全 0、前 n 维全 ±1 的行，转位串；必要时取补集。
5. 用外部约束校验（如 `2^n` 范围内、素数性、已知前后缀），或增加第 k+1 组方程收紧解。

## PoC

```python
# sage
from sage.all import *
from Crypto.Util.number import getPrime
import random

n, k = 64, 3
bits = [random.randint(0, 1) for _ in range(n)]
A = [[getPrime(32) for _ in range(n)] for _ in range(k)]
S = [sum(bits[j] * A[t][j] for j in range(n)) for t in range(k)]

U = matrix(ZZ, n + 1, n + k)
for t in range(k):
    for j in range(n):
        U[j, j] = 2
        U[j, n + t] = A[t][j]
U[n, :n] = 1
for t in range(k):
    U[n, n + t] = S[t]

for row in U.BKZ(block_size=20):
    if all(v == 0 for v in row[n:]) and all(abs(v) == 1 for v in row[:n]):
        rec = [1 if v == 1 else 0 for v in row[:n]]
        ok = rec == bits or [1 - x for x in rec] == bits
        print(ok, rec)
```

## 变体与关联

- 变体：只有一组方程时是本卡的 1D 情形，LLL 即可，见 [[ctf-crypto-subset-sum-low-density-lll-svp-recovery]]。
- 变体：位向量有已知前后缀时先扣除已知位，压缩维数后再拼格。
- 变体：小规模实例（n 数十、k 小）LLL 也可能直接成功；BKZ 主要用于维度/列数增大后的稳定性。
- 关联：[[ctf-crypto-flag-digits-only-mod-p-lattice-bkz-recovery]]（BKZ 约小系数向量的另一形态）、[[ctf-crypto-lll-hidden-short-vector-kannan-embedding-lwe]]（Kannan 嵌入求短向量）。
- 边界：方程数不足、密度过大、`S` 有噪声或位向量非 0/1 时，BKZ 也不保证出解。

## 检测与防御

- 检测（CTF 视角）：看到"同一个未知位向量出现在多组加权和"（多组大整数列表 + 多个目标和），先算多维密度，再用"2I + 多列"格 + BKZ，而不是逐组爆搜。
- 防御：多组低密度子集和联立等价于大幅降低隐藏位数的不确定性，不能用于隐藏秘密；需要时使用带随机化的标准加密/MAC，并保证每组权重密度足够高。
