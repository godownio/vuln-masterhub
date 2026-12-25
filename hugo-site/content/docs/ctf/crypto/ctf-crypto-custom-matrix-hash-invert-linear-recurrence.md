---
id: ctf-crypto-custom-matrix-hash-invert-linear-recurrence
title: ss0HURT：矩阵迭代自定义 hash 反解——z 分量泄漏 5^m，y 分量线性方程直接解出 m
type: scenario
domain: ctf
path: ctf/crypto
technique: ctf-custom-matrix-hash-invert-iteration-count
tags:
- ctf
- crypto
- hash-inversion
- linear-recurrence
- matrix
- modular-arithmetic
severity: medium
confidence: high
cve: []
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1080
  verified_at: '2026-12-12T15:37:30+08:00'
  notes: 已复算：公式恢复迭代次数可完全复现A B C；发现Mat(0)基例使实际迭代次数为m加2的bitlen次方，已修正卡片补换算步骤；标题别名正文无比赛名
url: /docs/ctf/crypto/ctf-crypto-custom-matrix-hash-invert-linear-recurrence/
draft: false
kb_aliases:
- ss0HURT
- 自定义 hash 反解
- 矩阵迭代 hash
- 线性递推反推 m
- 迭代次数恢复
---

## 一句话结论

自定义 hash 在 `Z_n` 上对向量反复施加线性变换 `process(x,y,z)=[5x+y-5z, 5y-z, 5z]`，秘密是迭代次数；输出 z 分量恒为 `209·5^t`，先解出 `k=5^t=C/209`，再由 y 分量闭式 `B=208·5^t-209·t·5^{t-1}` 得到 `t=(208·5·k-5·B)·(209·k)^{-1} mod n`。注意 `Mat(0)` 基例返回一次 process 而非恒等，实际迭代次数 `t=m+2^{bitlen(m)}`（m 为 flag 整数），故解出的 t 转字节首部会多一个字节，需换算回 m 才是 flag。

## 原理

- **变换结构**：`process` 使 `z'=5z`、`y'=5y-z`，x 分量不影响 y/z（下三角）。初始 `(x,y,z)=(2025,208,209)`。
- **z 分量解耦**：迭代 t 次后 `z_t = 209·5^t`，题目输出 C 即 `z_t`，于是 `k = 5^t = C·209^{-1} mod n` 直接得到，不需要求离散对数。
- **y 分量闭式**：`y_{j+1}=5y_j-z_j=5y_j-209·5^j`；两边除以 `5^{j+1}` 得 `a_{j+1}=a_j-209/5`（`a_j=y_j/5^j`），故 `a_t=208-209t/5`，即 `y_t=208·5^t-209·t·5^{t-1}`。代入已知 B、k 即可解出 t：
  `209·t·k = 208·5·k - 5·B` → `t=(208·5·k-5·B)·(209·k)^{-1} mod n`。
- **为什么成立**：状态转移是线性且有一个特征值 5 的分量只依赖自身，泄漏 `5^t`；剩余分量在该基底下是 t 的一次函数，一个同余方程就解出 t。
- **基例 off-by-one**：`Mat(0)` 返回 `process(*gens)`（一次变换）而不是恒等，递归计数满足 `count(0)=1`、`count(m)=2·count(m//2)+(m mod 2)`，可验证 `count(m)=m+2^{bitlen(m)}`；因此 `hash` 实际施加 `t=count(m)` 次变换，题解公式恢复的是 t，需再换算回 flag 整数 `m=t-2^{bitlen(m)}`。
- **t 唯一性**：flag 转整数远小于 1024 位素数 n，按同余解出的 t 即真实迭代次数，无歧义。

## 触发条件

- 自定义 hash/PRF 由固定线性（仿射）变换迭代未知次数 m 构成，且 m 即秘密（flag 整数）。
- 输出包含一个只随特征值幂次变化的分量（本例 z），或其线性组合可分离出 `λ^m`。
- 模数 n 为素数（`getPrime(1024)`），初始分量在模 n 下可逆。

## 利用步骤

1. 分析 `process` 的线性结构，识别 `z' = 5z` 使 z 分量解耦。
2. 由输出 C 计算 `k = C·inverse(209, n) mod n`，即 `5^t`。
3. 写出 y 分量的闭式，代入 B、k，解线性同余得迭代次数 `t`。
4. 按 `Mat(0)` 基例换算 flag 整数 `m = t - 2^{bitlen(m)}`（等价于去掉 `long_to_bytes(t)` 结果多余的首字节），`long_to_bytes(m)` 即 flag。

## PoC

```python
from Crypto.Util.number import long_to_bytes, inverse

n = <题目输出 n>
C = <z 分量>
B = <y 分量>

k = (C * inverse(209, n)) % n                 # k = 5^t
a = (208 * 5 * k - 5 * B) % n
b = (209 * k) % n
t = (a * inverse(b, n)) % n                   # 迭代次数
# Mat(0) 基例使 t = m + 2^bitlen(m)，还原 flag 整数 m
m = t - (1 << (t.bit_length() - 1))
print(long_to_bytes(m))
```

说明：公式与脚本取自题解输出数据，并已按 `Mat(0)` 基例修正还原步骤；未在 Sage 环境复跑。

## 变体与关联

- [[crypto-prng-lcg-parameter-recovery-delta-gcd]]：同为"从输出反推递推参数/状态"的题型，但 LCG 需要多组输出，本卡是线性变换 + 未知迭代次数。
- [[ctf-crypto-single-byte-seed-recurrence-stream-cipher-bruteforce]]：递推结构已知、秘密在小空间时直接爆破，与本卡的代数反解形成对照。
- 变体：若 z 分量不与初始值解耦，可对转移矩阵做特征分解，用 `λ^m` 项建立方程；多分量可联立线性方程组消元求 m；变换为仿射（带常数项）时可增广矩阵处理。
- 边界：变换含非线性项或 m 大于 n 时需额外约束；`209` 与 n 不互素时 z 分量不可逆（本例 n 为大素数，无此问题）；输出分量缺失时需另找不变量。

## 检测与防御

- 出题/防御视角：避免让迭代次数直接映射为秘密；在输出中加入非线性混淆或截断泄漏分量，防止线性结构被反解。
- 解题视角：先找状态转移矩阵的特征值/不变量，优先利用解耦分量泄漏的 `λ^m`，再解剩余线性方程。
