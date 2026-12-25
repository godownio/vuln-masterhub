---
id: ctf-crypto-subset-sum-mitm-half-split
title: 0/1 子集和折半中间相遇：枚举 2^(n/2) 半和建字典，另一半查表配平恢复选择位
type: scenario
domain: ctf
path: ctf/crypto
technique: subset-sum-mitm-half-split
tags:
- ctf
- crypto
- mitm
- meet-in-the-middle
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
  verified_at: '2026-12-11T23:00:52+08:00'
  notes: 已对照原文核对：左半2^(n/2)枚举建和到位的字典、右半查S-s配平、n=32/32bit权重示例与原文MITM代码一致；复杂度O(2^(n/2))时间空间表述正确
url: /docs/ctf/crypto/ctf-crypto-subset-sum-mitm-half-split/
draft: false
kb_aliases:
- 中间相遇子集和
- meet-in-the-middle subset sum
- 折半背包
- MITM 背包
- 子集和折半枚举
---

## 一句话结论

n 元 0/1 子集和可把权重分两半，分别枚举 `2^(n/2)` 个半和：先建左半"和→位组合"字典，再枚举右半并查 `S - 右半和` 是否命中，命中即拼出完整解；时间与空间都是 `O(2^(n/2))`，n 在 40 上下可直接打穿，是格攻击失效（密度偏高）时的替代路线。

## 原理

- 把权重分为左半 `L`（前 `n/2` 个）与右半 `R`（后 `n/2` 个）。任一解 `x=(x_L, x_R)` 满足 `S = sum(x_L·L) + sum(x_R·R)`。
- 枚举左半全部 `2^(n/2)` 个 0/1 组合并记录 `和 → 位组合`；枚举右半时对每个右和 `s_R` 只需查表 `S - s_R` 是否存在，命中即得到左半位组合，与右半拼接即完整解。
- 复杂度：朴素搜索 `O(2^n)`；折半后时间 `2^(n/2)`（建表）`+ 2^(n/2)`（查表），空间 `O(2^(n/2))`。n=32 时每半仅 65536 项，n=40 时约 100 万项，单机可行。
- 与格攻击互补：`d ≥ 0.9408` 时 LLL 不保证成功，但若 n 不大，折半枚举仍可行；反之 n 很大时 `2^(n/2)` 爆炸，才需要格方法或利用明文结构。
- 哈希碰撞注意：多个左半组合可能有相同和，字典保留一个即可；若题目有额外约束（已知前缀、可打印），命中后用约束筛选。若有多组方程共享同一 0/1 向量，把多个和拼成元组作键即可（约束更强、命中唯一性更好）。

## 触发条件

- 单组或多组 0/1 子集和，`n` 约 ≤ 40–50（视算力与内存，哈希表存 `2^(n/2)` 项）；
- 目标和精确、无噪声；
- 需要恢复的是 0/1 选择位（而非小系数）；
- 可接受 `O(2^(n/2))` 的时间与内存。

## 利用步骤

1. 把权重列表分成两半（`half = n // 2`）。
2. 用 `itertools.product([0,1], repeat=half)` 枚举左半，累加和存入 dict：`sum -> 位组合`。
3. 枚举右半组合，计算右和 `s`，检查 `S - s` 是否在字典中；命中则拼接 `左位组合 + 右位组合`。
4. 多维情形把 `(S_1, …, S_k)` 与各半和元组作为字典键/校验。
5. 代回所有方程校验；若有多解，用外部约束（flag 格式等）筛选。

## PoC

```python
import random
from itertools import product
from Crypto.Util.number import getPrime

n = 32
bits = [random.randint(0, 1) for _ in range(n)]
a = [getPrime(32) for _ in range(n)]          # 32 个 32 bit 权重，密度≈1，LLL 不稳定
S = sum(bits[i] * a[i] for i in range(n))

half = n // 2
left = {}
for combo in product([0, 1], repeat=half):
    left[sum(combo[i] * a[i] for i in range(half))] = combo

for combo in product([0, 1], repeat=n - half):
    s = sum(combo[i] * a[i + half] for i in range(n - half))
    if S - s in left:
        full = left[S - s] + combo
        assert list(full) == bits
        print(full)          # 完整 0/1 解
        break
```

## 变体与关联

- 变体：多组方程共享同一 0/1 向量时，左表键用和元组、右半查 `(S_t - s_t)` 元组，即"多维折半"。
- 变体：内存受限时可排序左半和后用双指针/二分，空间降为存储元组、时间升为 `O(2^(n/2)·log)`。
- 关联：低密度实例优先用格约减，见 [[ctf-crypto-subset-sum-low-density-lll-svp-recovery]]；多维大实例用 BKZ，见 [[ctf-crypto-multidimensional-subset-sum-bkz-recovery]]。
- 关联：同属时间-内存折中的 MITM 思路，见 [[ctf-crypto-sparse-group-fingerprint-mitm-xor-path]]、[[ctf-crypto-bsgs-exbsgs-discrete-log-sqrt-n]]。
- 边界：n 超过约 50 时 `2^(n/2)` 级内存/时间不再现实；目标和有噪声、或解不是 0/1 时不适用。

## 检测与防御

- 检测（CTF 视角）：权重数量不大（≤64）且给出目标和，先评估折半枚举而不是 `2^n` 爆搜；密度高到格攻击失效时折半往往更直接。
- 防御：不要用小规模背包（n 在数十级）隐藏秘密；若必须用子集和类方案，n 需大到使 `2^(n/2)` 不可行，并保持低密度与随机化。
