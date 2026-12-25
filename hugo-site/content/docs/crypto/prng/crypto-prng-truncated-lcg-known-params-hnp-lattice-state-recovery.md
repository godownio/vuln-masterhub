---
id: crypto-prng-truncated-lcg-known-params-hnp-lattice-state-recovery
title: 截断 LCG（a/b/n 已知、只给状态高位）：s_i=h_i+e_i 展开递推，A_i=a^i 与 B_i 累计常数建 HNP 格恢复低位与 seed
type: scenario
domain: crypto
path: crypto/prng
technique: truncated-lcg-known-parameters-hnp-lattice-state-recovery
tags:
- crypto
- prng
- lcg
- truncated-output
- hnp
- lattice
- lll
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1121
  verified_at: '2026-12-13T05:48:37+08:00'
  notes: 已对照原文与图08手绘图核对：s_i=h_i+e_i、l_{i+1}=a*l_i+(a*h_i+b-h_{i+1})、A_i=a^i、B_i=a*B_{i-1}+a*h_i+b-h_{i+1}、m对角+A行+B行+K的(t+2)维格与LLL取倒数第二分量恢复l0，均与原文wp代码(含+b)一致；图08手写推导省略b但代码含b，卡片以可运行代码为准无误；本地未独立复跑LLL(采信worker复算:63位e1,seed验证)；无比赛名/source/版本声明；dedup与Coppersmith截断/高16位枚举/HNP通用卡均非同一手法
url: /docs/crypto/prng/crypto-prng-truncated-lcg-known-params-hnp-lattice-state-recovery/
draft: false
kb_aliases:
- 截断 LCG
- output>>k
- LCG 高位输出
- A_i/B_i 格
- 低位恢复
- HNP 格恢复状态
---

## 一句话结论

已知 LCG 的 `a、b、n` 且每步只泄露状态高位（如 `output_i = s_i >> 64`）时，把状态写成 `s_i = h_i + e_i`（`h_i = output_i << k`，`e_i < 2^k` 未知），递推可展开为 `l_i = e_{i+1} ≡ A_i·l_0 + B_i (mod n)`，其中 `A_i = a^i`、`B_i` 按 `B_i = a·B_{i-1} + a·h_i + b - h_{i+1}` 累计；用模数对角行、A 行、B 行和权重 K 构造格并 LLL，取短向量的倒数第二分量即 `l_0 = e_1`，`s_1 = h_1 + e_1`，再反解 seed。

## 原理

- **截断模型**：`output_i = s_i >> k`，故 `s_i = (output_i << k) + e_i = h_i + e_i`，低 k 位 `e_i` 未知且小于 `2^k`。目标是从若干高位输出恢复完整状态/seed。
- **误差递推**：`s_{i+1} = a·s_i + b (mod n)`，代入 `s_i = h_i + e_i` 得
  `e_{i+1} ≡ a·e_i + (a·h_i + b - h_{i+1}) (mod n)`。
  即误差项 `l_i := e_{i+1}` 满足一个带已知源项 `a·h_i + b - h_{i+1}` 的仿射递推。
- **展开成 A_i/B_i**：定义 `A_0 = 1、B_0 = 0`，`A_i = a·A_{i-1} mod n`、`B_i = (a·B_{i-1} + a·h_i + b - h_{i+1}) mod n`，则 `l_i ≡ A_i·l_0 + B_i (mod n)`。也就是第 i 个低位的值 = `a^i·e_1` 加上一串可计算常数（模 n）。
- **格构造**：对 t+1 组输出建 `(t+2)` 维方阵：前 t 行第 i 位为 n（吸收模 n 的倍数）、倒数第二行为 `(A_0,…,A_{t-1}, 1, 0)`、最后一行为 `(B_0,…,B_{t-1}, 0, K)`。取系数 `(k_0,…,k_{t-1}, l_0, 1)` 使每个坐标等于对应低位 `l_i`（选择 `k_i` 抵消 A/B 的整数倍），得到的格向量为 `(l_1,…,l_t, l_0, K)`；所有 `l_i < 2^k`，K 取与 `2^k` 同量级即可把最后一位与非零解绑定。
- **为什么能恢复**：`2^k « n` 时该向量远短于随机格向量，LLL 会把它约到基的第一行；检查最后一位绝对值等于 K 的行，其倒数第二位就是 `l_0 = e_1`。随后 `s_1 = h_1 + l_0`，`seed = (s_1 - b)·a^{-1} mod n`。
- **本地复算**：用原文数据（a、b、n 各 199 位，10 个 `>>64` 的输出），按上式建 11×11 格，sympy `Matrix.lll()` 约出 63 位的 e_1，恢复 seed 并验证 `(a·seed+b) mod n == s_1`，seed 转字节得到可读明文，与原文 exp 一致。

## 触发条件

- LCG 的 a、b、n 已知（或可先由其他方法恢复），递推形式为一步仿射 `s_{i+1}=a·s_i+b mod n`。
- 每个输出只泄露高位：`output_i = s_i >> k`，截断位数 k 大到无法直接枚举低位（如 64 位，2^64 不可暴力）。
- 有足够多组连续输出（本例 10 组）构造维度足够的格；`2^k` 明显小于 n（误差相对模数很小）。
- 能运行 LLL（Sage `Matrix(ZZ,...).LLL()`、sympy `Matrix.lll()` 或 fpylll）。

## 利用步骤

1. 读取 a、b、n 与高位输出序列 `output`，确定截断位数 k（由题目 `>>k` 或输出位宽推断）。
2. 计算 `h_i = output_i << k`；构造 `A`、`B`：`A_0=1, B_0=0`，对 i≥1 计算 `A_i = a·A_{i-1} mod n`、`B_i = (a·B_{i-1} + a·h_i + b - h_{i+1}) mod n`。
3. 取前 t+1 组输出建 `(t+2)` 维格：对角 t 个 n、倒数第二行 A、最后一行 B，`M[-2][-2]=1`、`M[-1][-1]=K`（K 取 `2^k` 量级）。
4. LLL 后遍历约减基，找最后一位绝对值等于 K 的行，取倒数第二位为 `l_0`。
5. `s_1 = h_1 + l_0`；`seed = (s_1 - b)·inverse(a, n) mod n`；转字节/按题目还原。
6. 校验：用 seed 迭代全部步骤，重算的高位应与给定输出一致。

## PoC

```python
from sympy import Matrix
from Crypto.Util.number import inverse, long_to_bytes

a, b, n = ...            # 已知参数
output = [...]           # 高位输出，output_i = s_i >> k
k = 64
h = [0] + [o << k for o in output]
t = len(output) - 1
A, B = [1], [0]
for i in range(1, len(h) - 1):
    A.append(a * A[i - 1] % n)
    B.append((a * B[i - 1] + a * h[i] + b - h[i + 1]) % n)
A, B = A[1:], B[1:]

M = Matrix.zeros(t + 2, t + 2)
for i in range(t):
    M[i, i] = n
for i in range(t):
    M[t, i], M[t + 1, i] = A[i], B[i]
M[t, t], M[t + 1, t + 1] = 1, 2 ** k
R = M.lll()

row = [r for r in R.tolist() if abs(r[-1]) == 2 ** k][0]
l0 = row[t]                       # = e_1
s1 = h[1] + l0
seed = (s1 - b) * inverse(a, n) % n
print(long_to_bytes(int(seed)))
assert (a * seed + b) % n == s1
```

## 变体与关联

- 截断位数很小（如 2^16）时可直接枚举低位并用下一输出验证，见 [[crypto-prng-lcg-high16-state-recovery-enumeration]]；未知模数或同时对模数高位做 Coppersmith 的变体见 [[crypto-prng-truncated-lcg-coppersmith-lattice-cvp]]。
- 一般 HNP 形式 `g_i = t_i·key + z_i mod p` 的格构造见 [[ctf-crypto-hnp-small-additive-error-lll-key-recovery]]；本卡是 LCG 递推把累计误差变成 `A_i·e_1+b_i` 的特例，A_i 取 a 的幂。
- 参数未知时先用差分 gcd / Gröbner 恢复 a、b、n，见 [[crypto-prng-lcg-parameter-recovery-delta-gcd]]、[[crypto-prng-lcg-groebner-basis-parameter-recovery]]，再套本格。
- 变体：输出泄露中间位或带噪声时，调整误差界与权重 K，或改用 CVP/Kannan embedding。

## 检测与防御

- 不要用 LCG 承担安全随机数职责；即使只输出高位，连续高位也足以用 HNP/格在同一量级计算量内恢复完整状态。
- 必须截断输出时，使截断后的剩余信息不足以低维格攻击（增加输出位数、限制输出数量、加入不可预测扰动并做密钥化哈希）。
- 检测/审计：代码中出现 `state >> k` 打印、参数公开的 LCG、多组连续输出时，优先尝试本格/HNP 流程；高熵输出序列的线性递推检验也可作为检测手段。
