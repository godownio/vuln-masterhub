---
id: ctf-crypto-deformed-shamir-linear-share-rank-deficiency-kernel-elimination
title: 变形 Shamir 线性组合份额：筛选随机填充系数矩阵秩亏的样本，用左核向量消去随机项后解线性方程组恢复秘密
type: scenario
domain: ctf
path: ctf/crypto
technique: deformed-shamir-linear-share-rank-deficiency-kernel-elimination
tags:
- ctf
- crypto
- shamir
- secret-sharing
- linear-algebra
- rank-deficiency
- left-kernel
- gf-p
- sage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1104
  verified_at: '2026-12-13T02:23:38+08:00'
  notes: 已对照原文与全部6张图核对：n=36/threshold=72/p=257、v=C1·flag+C2·g、C2秩亏取左核消去随机项、10000样本实测38个秩亏、L.solve_right解flag均一致；已删除正文中CTF字样并修正关联卡片id为ctf-crypto-dilithium-like-exact-t-as-linear-system-secret-recovery
url: /docs/ctf/crypto/ctf-crypto-deformed-shamir-linear-share-rank-deficiency-kernel-elimination/
draft: false
kb_aliases:
- 变形 Shamir 密钥分享
- 份额为随机系数线性组合
- 随机填充系数矩阵不满秩
- 左核消去随机数
- 秩亏样本筛选
- GF(p) 线性方程组恢复 flag
- threshold 大于参与者数
---

## 一句话结论

自定义的“Shamir”方案没有用多项式求值，而是给每个份额生成一组随机系数 `coefs`，把 `randoms = flag 字节 + 随机填充` 做线性组合取模得到份额值；单条样本是“36 个方程解 72 个未知量”，看似无解，但只要批量生成样本并挑出“随机填充部分系数矩阵 C2 秩亏”的那些，取 C2 的左核向量 T（满足 T·C2 ≡ 0）乘到份额向量上，随机填充被整体消掉，只剩 T·C1·flag = T·v 的线性方程；凑够 ≥ flag 长度的独立方程后解方程组即可恢复 flag。

## 原理

- **方案与常规 Shamir 的差异**：常规 Shamir 构造以秘密为常数项的多项式，在参与者编号处求值，任意 k 个点插值即得秘密；本例每个参与者独立生成 `threshold` 个随机系数，份额值是 `coef · randoms mod p`，秘密只是 `randoms` 向量中的前 n 段，等价于一个欠定的线性方程组，而不是多项式插值问题。
- **每轮为什么单独无解**：设 flag 长度 n、threshold=2n、模数 p=257。每轮样本有 n 条方程，未知量是 n 个 flag 字节加 n 个当轮随机填充，共 2n 个；且随机填充每轮重新生成，跨轮不共享，所以不能用多轮样本直接凑未知量。
- **秩亏筛选为什么有效**：把系数矩阵按列分块为 `C1`（flag 段，n×n）与 `C2`（随机段，n×n），则 `v = C1·flag + C2·g`。若 `C2` 不满秩，存在非零行向量 T 使 `T·C2 ≡ 0`，两边左乘 T 得 `T·v = T·C1·flag`——随机填充 g 被完全消去，得到一条只含 flag 的方程。
- **为什么能凑够方程**：GF(257) 上随机 n×n 矩阵满秩概率约为 `(1-1/257)`，秩亏概率约 1/257，因此 10000 个样本里期望约 38 个秩亏样本（原文实测 38 个），略多于 flag 长度 36，恰好够用。
- **组装求解**：每个秩亏样本给出一行 `L_i = T·C1` 与右端 `R_i = T·v`；把 38 行 stack 成 38×36 矩阵 L 与 38 维向量 R，只要 L 行满秩，`L.solve_right(R)` 即解出 flag 字节向量。
- **成立前提**：随机系数与随机填充都由同一小素数域生成、样本量远大于 `n·p`（这里 10000 ≈ 36×256）、求解端可对每条样本独立做 GF(p) 上的秩与核计算。

## 触发条件

- 秘密被拆进一个线性组合的固定前缀，剩余部分是每份样本独立生成的随机填充。
- 采样次数足够大（数量级 ≥ n × p），能筛出足够多的“随机部分系数矩阵秩亏”的样本。
- 模数为可做矩阵运算的小素数（如 257），求解方可自由取每条样本做秩/左核计算。
- 有足够的秩亏样本让拼接矩阵行满秩（通常 n+少量余量即可）。

## 利用步骤

1. 读取并解析全部份额样本：确认每份的 `coefs`（长度 threshold）与 `value`，以及 n_players=len(flag)、threshold=2×len(flag)、p=257。
2. 对第 i 份样本构造 `C1 = 前 n 列系数`、`C2 = 后 n 列系数`、`V = 份额值向量`。
3. 在 GF(p) 上计算 `rank(C2)`；若 rank < n 则保留该样本（约 1/p 概率）。
4. 求 `C2` 的左核向量 T（`C2.left_kernel().basis()[0]` 或解 `T·C2=0`），计算 `R_i = T·V`、`L_i = T·C1`。
5. 收集足够多的 `(L_i, R_i)`（≥ n 且 L 行满秩，原文 38 行解 36 个未知量），stack 成矩阵 L 与向量 R。
6. `flag = L.solve_right(R)`，把解向量逐字节转字符即得 flag。
7. 若 L 不满秩，继续扫更多样本补方程；若秩亏样本不足，扩大生成轮数。

## PoC

Sage 求解骨架（按原文思路重写）：

```python
from sage.all import *

p = 257
n = 72 // 2                      # flag 长度，由 threshold/2 推出
R, L = [], []
for i in range(10000):
    share = load(f"shares/share_{i}.sobj")
    C1 = matrix(GF(p), [s.coefs[:n] for s in share])    # flag 段系数
    C2 = matrix(GF(p), [s.coefs[n:] for s in share])    # 随机填充段系数
    V  = vector(GF(p), [s.value     for s in share])
    if C2.rank() < n:                                   # 秩亏样本
        T = C2.left_kernel().basis()[0]                 # T · C2 = 0
        R.append(T * V)                                 # T · v = T · C1 · flag
        L.append(T * C1)
L = matrix(GF(p), L)
R = vector(GF(p), R)
flag = L.solve_right(R)
print(''.join(chr(int(x)) for x in flag))
```

说明：原文对 10000 个样本实测筛出 38 个秩亏样本，38>36 后成功解出 flag；本卡未复跑原始数据。

## 变体与关联

- 变体（筛选条件）：秩亏可能不止 1，`left_kernel()` 的多个基向量每个都给出独立方程，可减少所需样本数。
- 变体（拼接）：若 C2 的核向量不唯一或 L 行数不足，可联合多个秩亏样本的零空间做块消元（广义最小二乘/联立零空间）。
- 变体（其它结构）：把“随机填充”换成“每轮共享但未知的口令”时，跨样本共享未知量，可用联立方程组/结式消元而不是秩亏筛选。
- 关联：[[ctf-crypto-berlekamp-welch-rational-function-interpolation]]（多项式插值类的秘密恢复）、[[ctf-crypto-asmuth-bloom-rsa-share-crt-recovery]]（同余类秘密分享的 CRT 恢复）、[[ctf-crypto-dilithium-like-exact-t-as-linear-system-secret-recovery]]（线性系统直接解秘密）。
- 边界：模数较大时秩亏概率降到 1/p，所需样本量按 p 放大；若随机系数按轮复用或填充被约束，筛选方法失效。

## 检测与防御

- 防御（方案设计）：秘密分享必须使用经过证明的门限方案（多项式插值 + 安全素数域），不要让份额成为“秘密与独立随机数的线性组合”；随机填充与秘密应通过域运算绑定（如作为多项式常数项），使任何线性消元都无法把秘密从随机项中分离。
- 防御（参数）：模数用足够大的素数（如 256 位），使随机矩阵秩亏概率可忽略；限制样本公开数量。
- 检测/审计：看到“每份额独立随机系数 + 拼接秘密与随机 padding”的实现，先检查随机部分系数矩阵是否可能秩亏以及样本量是否足以触发；对解题方，直接按秩亏概率估算所需样本数并筛核。
