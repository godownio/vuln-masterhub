---
id: ctf-crypto-hnp-small-additive-error-lll-key-recovery
title: HNP 小误差形式 t_i·key+z_i≡g_i (mod p)：q 对角 + t/g 行 + K 缩放构 LLL 格恢复 key
type: scenario
domain: ctf
path: ctf/crypto
technique: hnp-small-error-lll-key-recovery
tags:
- ctf
- crypto
- lattice
- lll
- hnp
- hidden-number
- sage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1060
  verified_at: '2026-12-11T03:04:26+08:00'
  notes: 已对照原文通读并数值复核：30组(g-t*key)mod p均小于2^400且非零，文中key解AES-CBC得原文flag，格构造与读数公式一致；LLL未本地重跑仅作构造级验证
url: /docs/ctf/crypto/ctf-crypto-hnp-small-additive-error-lll-key-recovery/
draft: false
kb_aliases:
- HNP 小误差
- t*k+z mod p
- 隐藏数问题 LLL
- baby_lattice
- key 恢复格
---

## 一句话结论

已知若干组 `g_i = (t_i·key + z_i) mod p`，其中 `t_i` 公开、误差 `z_i < 2^n` 很小而 key < p 未知时，可把模 p 的倍数、t_i、-g_i 与缩放行组成格，LLL 约出短向量 `(-z_i, K·key/p, K)`，从倒数第二分量除以 K/p 即恢复 key（再用于 AES 等后续解密）。

## 原理

- **问题形态**：`t_i·key + z_i ≡ g_i (mod p)`，等价于 `t_i·key - g_i = z_i + m_i·p`；key 很大（512 位）但每个 z_i 很小（400 位以下）。
- **格构造**（n 组样本，示例 n=30，K 取误差上界 2^400）：

  ```text
  行 i (i<n): [0..p..0 | 0 | 0]        # 对角 p，吸收模 p 的整数倍
  行 -2:      [t_0 ... t_{n-1} | K/p | 0]
  行 -1:      [-g_0 ... -g_{n-1}| 0   | K]
  ```

  取系数向量 `(c_0..c_{n-1}, key, 1)` 左乘该格：前 n 个分量可写成 `c_i·p + key·t_i - g_i = -z_i`（选 c_i 消去模 p 的整数倍），倒数第二分量为 `key·K/p`（<K），最后一位为 `K`。目标向量 `(-z_i…, K·key/p, K)` 各分量同量级（≈2^400），远短于格行列式的典型尺度，LLL 会把它约出。
- **读数**：约减结果中找最后一维绝对值等于 K 的行，倒数第二维 `= K·key/p`，乘以 `p/K`（代码里写 `l[1][-2] / (K/q) % q`，其中 q 即模数 p）得到 key。
- **为什么成立**：这是 HNP 的“低比特/小加性噪声”形态——误差不再是 MSB 截断区间，而是完整 g_i 加上小于 K 的噪声；统一的 K 缩放让整数分量与误差分量处于同一竞争尺度，短向量即隐向量。

## 触发条件

- 有多组样本 `t_i, g_i`，模数 p 已知；误差界 K 已知且显著小于 p。
- key 未知但小于 p；样本数足够（示例 30 组，矩阵 32×32）。
- 有 SageMath 的 `Matrix(QQ/ZZ).LLL()`。

## 利用步骤

1. 收集 `t_i, g_i` 与模数 p，确定误差上界 K（如 2^400）。
2. 构造 (n+2)×(n+2) 矩阵：对角 p；倒数第二行填 t_i，`[-2][-2]=K/p`；最后一行填 -g_i，`[-1][-1]=K`。
3. LLL 约减，遍历各行找最后一维绝对值等于 K 的向量。
4. 取倒数第二维 `/(K/p) mod p` 得 key；用 key 解密后续密文（示例为 AES-CBC，key 取 `str(key)[:16]`）。
5. 若未出解：增大样本数、调整 K、检查 LLL 参数（BKZ block size）。

## PoC

```python
# sage
p = ...; ts = [...]; gs = [...]; n = 30
K = 2^400
M = matrix(QQ, n + 2, n + 2)
for i in range(n):
    M[i, i] = p
    M[-2, i] = ts[i]
    M[-1, i] = -gs[i]
M[-2, -2] = K / p
M[-1, -1] = K
L = M.LLL()
key = L[1][-2] / (K / p) % p
print(key)   # 再用 key 解 AES
```

## 变体与关联

- 变体：误差是 MSB 截断区间（只知道高位）时是经典 HNP，用 CVP/Babai 或 `pI` 格；见关联卡。
- 变体：多组样本可换成单个高维样本或 HNP-2H；模数可换成合数（需注意单位群结构）。
- 变体：key 用于 AES 时常见 `str(key).encode()[:16]` 或 hash 派生，按题目实现还原。
- 关联：[[ctf-crypto-hnp-msb-oracle-babai-nearest-plane]]（MSB 泄露 + Babai 最近平面）、[[ctf-crypto-lll-modular-inverse-small-multiplier]]（模逆形式的双小未知量 2D 格）、[[ctf-crypto-lll-linear-congruence-two-small-unknowns-2d]]。
- 差异：本卡是完整 g_i + 小加性噪声、LLL 直出短向量，读数方式是 K 比例还原，与 MSB 神谕的 CVP 构造不同。

## 检测与防御

- 现实协议中不要把 `t_i·key+z_i mod p` 的完整结果交给攻击者，或让误差足够大（接近 p）。
- 使用常数时间/盲化运算；对批量线性关系泄露做审计。
- CTF 出题侧：误差位数需明显小于模数，样本数 ≥ 未知量维度 + 安全余量。
