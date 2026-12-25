---
id: ctf-crypto-subset-sum-low-density-lll-svp-recovery
title: 低密度 0/1 子集和：[[2I, N·a],[1…1, N·S]] 格 LLL 约出 ±1 向量恢复选择位
type: scenario
domain: ctf
path: ctf/crypto
technique: subset-sum-low-density-lll-svp
tags:
- ctf
- crypto
- lattice
- lll
- svp
- subset-sum
- knapsack
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1078
  verified_at: '2026-12-11T23:00:46+08:00'
  notes: 已对照原文与图片核对：2I/全1行格构造、A=(x1..xn,-1)左乘得(2xi-1,0)、d<0.9408阈值、n=16/20bit权重示例均与原文一致；PoC参数与读数规则正确
url: /docs/ctf/crypto/ctf-crypto-subset-sum-low-density-lll-svp-recovery/
draft: false
kb_aliases:
- 低密度背包 LLL
- Lagarias-Odlyzko 子集和攻击
- subset sum LLL
- 子集和格约减
- 背包密码破解
---

## 一句话结论

给定整数权重序列 `a_1..a_n` 和目标 `S = Σ x_i·a_i`（`x_i∈{0,1}`），当背包密度 `d = n / log2(max a_i) < 0.9408` 时，以 `[[2I_n, N·a^T],[1…1, N·S]]` 为格基做 LLL，目标向量 `(2x_1-1, …, 2x_n-1, 0)` 各分量只有 ±1 和 0、长度仅 `√n`，会被直接约出，按分量符号即可还原全部选择位。

## 原理

- 子集和（0/1 背包）是 NP 难的，但低密度实例的解会以"格中短向量"的形式暴露：构造 `(n+1)×(n+1)` 整数矩阵 U：
  - 前 `n` 行：第 `i` 行对角位置为 `2`，最后一列为 `N·a_i`；
  - 最后一行：前 `n` 列为 `1`，最后一列为 `N·S`。
- 取整数系数向量 `A = (x_1, …, x_n, -1)`，则
  `A·U = (2x_1-1, …, 2x_n-1, N·(Σx_i·a_i - S)) = (±1, …, ±1, 0)`。
- 该向量长度为 `√n`，而格中普通向量约为 `N·max(a_i)` 量级；密度 `d` 越低，短向量与其它基向量的长度差越大，LLL 在多项式时间内即可找到它（Lagarias–Odlyzko 思想）。这就是 Merkle–Hellman 背包公钥在"只拿到公钥"时被破掉的原因。
- 构造细节的用意：
  - 对角 `2` 使选中/不选中的组合结果恒为奇数 `±1`，不会与其它整系数组合混淆；
  - 最后一行全 `1` 把"每个选中位的贡献 1"对齐，使目标向量最后一维恰好为 `0`；
  - 缩放 `N`（取 `√n` 或经验值如 5，实测 `N=1` 也常可行）让最后一列与对角块量级可比，改善 LLL 稳定性。
- 读数：约减基中"最后一维为 0 且前 `n` 维全为 ±1"的行即候选；`+1` 对应位 1、`-1` 对应位 0。整行取反得到的是补集解，按题目约束（已知 flag 前缀、可打印 ASCII、素数位串范围等）二选一。

## 触发条件

- 已知完整权重序列 `a_i` 与精确目标和 `S`（无噪声）；
- 密度 `d = n / log2(max a_i) < 0.9408`（经验阈值；`n` 越小、`a_i` 越大越容易）；
- 解是严格 0/1 向量，维数 `n` 在 LLL 可处理范围（数十到百余）；
- 有 Sage 的 `LLL`（sympy `Matrix.lll()` 亦可）。

## 利用步骤

1. 计算密度 `d` 判断是否适用；不满足时改用 BKZ（多维情形）、折半枚举或利用明文的已知结构。
2. 选缩放 `N`（如 `ceil(sqrt(n))` 或 5），按上述结构构造格。
3. 运行 `Matrix(ZZ, ...).LLL()`。
4. 遍历约减后的行，找最后一维为 0 且前 `n` 维绝对值全为 1 的行，按 `+1→1、-1→0` 转位串。
5. 若得到补集，按题目约束选择正确的一份，并代回求和校验。

## PoC

```python
# sage
from sage.all import *
from Crypto.Util.number import getPrime
import random

n = 16
bits = [random.randint(0, 1) for _ in range(n)]   # 待恢复的 0/1 选择位
a = [getPrime(20) for _ in range(n)]              # 权重/公钥序列，20 bit，密度 16/20=0.8
S = sum(bits[i] * a[i] for i in range(n))

N = 5
U = matrix(ZZ, n + 1, n + 1)
for i in range(n):
    U[i, i] = 2
    U[i, n] = N * a[i]
U[n, :n] = 1
U[n, n] = N * S

for row in U.LLL():
    if row[n] == 0 and all(abs(v) == 1 for v in row[:n]):
        rec = [1 if v == 1 else 0 for v in row[:n]]
        if rec == bits or [1 - x for x in rec] == bits:
            print(rec)   # 与原解一致或为其补集
```

## 变体与关联

- 变体：同一个 0/1 向量满足多组背包和时，把多个目标和列并入格并用 BKZ，见 [[ctf-crypto-multidimensional-subset-sum-bkz-recovery]]。
- 变体：明文结构已知（flag 前后缀）时先扣除已知位压缩维数，用 CVP/平移技巧提高稳定性，见 [[ctf-crypto-subset-sum-known-prefix-lll-cvp]]。
- 变体：密度不够低或维数过大、但 `n` 不大时，可用折半枚举，见 [[ctf-crypto-subset-sum-mitm-half-split]]。
- 关联：已知超递增私钥时可直接贪心解密，见 [[ctf-crypto-superincreasing-knapsack-merkle-hellman-decrypt]]；本卡是其"仅公钥"版本的破译路线。
- 边界：`S` 有噪声、解为小系数而非 0/1、或 `d` 接近/超过 0.9408 时 LLL 不再保证成功，需要 BKZ、更多方程或其它信息。

## 检测与防御

- 检测（CTF 视角）：题面给一列大整数与一个"由二进制位加权求和"得到的目标（常见于恢复某素数的位串），先算背包密度再试格约减，不要做 `2^n` 搜索。
- 防御：不要用低密度子集和/背包做加密或隐藏数据；Merkle–Hellman 类背包公钥已被格攻击攻破，应使用标准公钥算法；确需使用时提高密度并引入随机化，维数需远超可约减范围。
