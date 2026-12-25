---
id: ctf-crypto-hnp-small-modulus-residue-quotient-leak
title: 对小模数取余泄露转 HNP：res=(t·m mod p) mod q，乘 q⁻¹ 把商变误差后用 LLL 恢复 m
type: scenario
domain: ctf
path: ctf/crypto
technique: hnp-small-modulus-residue-quotient-leak
tags:
- ctf
- crypto
- lattice
- lll
- hnp
- hidden-number
- modular-reduction
- quotient-leak
- sage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1149
  verified_at: '2026-12-13T11:20:45+08:00'
  notes: 已对照原文全文与24张图片核对；q逆元把商变误差的预处理、格构造与读数与原文图15一致；修正kbits为bitlen(p)-bitlen(q)+1使K=2^480与原文一致，并修正t_i无需可逆；未本地重跑LLL
url: /docs/ctf/crypto/ctf-crypto-hnp-small-modulus-residue-quotient-leak/
draft: false
kb_aliases:
- 余数泄露 HNP
- 模 2^32+1 取余
- enc mod small q
- 商变误差
- residue to HNP
- 小模取余转隐藏数问题
---

## 一句话结论

当乘法掩码的完整结果 `t_i·m mod p` 没有直接给出，而是只泄露它对一个小整数 `q` 取余的余数 `res_i`（如 `q=2^32+1`）时，因为 `enc_i < p`，相除的商 `k_i = enc_i // q < p/q` 位宽不超过 `bitlen(p)-bitlen(q)+1`；把同余式两边乘 `q^{-1} mod p`，即得到 `t_i·q^{-1}·m ≡ res_i·q^{-1} + k_i (mod p)` 的标准 HNP 小误差形式，用「对角 p + t·q⁻¹ 行 + −res·q⁻¹ 行 + K/p、K 缩放」的格做 LLL，短向量倒数第二分量乘 `p/K` 即恢复 m。

## 原理

- **泄露形态**：`enc_i ≡ t_i·m (mod p)`，`res_i = enc_i mod q`（q 小，如 `2^32+1`）。因为 `enc_i` 取模后小于 p，写成 `enc_i = res_i + k_i·q`，其中商 `k_i = enc_i // q < p/q`，位宽不超过 `bitlen(p) − bitlen(q) + 1`（示例 p 512 位、q=2^32+1 位宽 33，k ≤ 2^480），相对 p 是小量。
- **化成 HNP**：同余式两边乘 `q^{-1} mod p`：
  `t_i·q^{-1}·m − res_i·q^{-1} ≡ k_i (mod p)`。
  记 `A_i = t_i·q^{-1} mod p`、`B_i = res_i·q^{-1} mod p`，即得 `A_i·m ≡ B_i + k_i (mod p)`，误差 `k_i` 有已知上界 `K = 2^{bitlen(p)−bitlen(q)+1}`，是标准的小加性误差 HNP。
- **格构造**（n 组样本，(n+2) 维，QQ 域）：前 n 行对角放 p（吸收模 p 的整数倍）；倒数第二行第 i 列为 `A_i`、末位为 `K/p`；最后一行第 i 列为 `−B_i`、末位为 `K`。取系数 `(c_0..c_{n−1}, m, 1)` 左乘，前 n 分量被 c_i 调到 `k_i` 量级、倒数第二分量 `m·K/p`（因 m<p 约 ≤K）、末位 K；目标向量 `(k_0..k_{n−1}, mK/p, K)` 各分量同量级，远短于随机格向量，LLL 会约出。
- **读数**：遍历约减基，找最后一维绝对值等于 K 的行，其倒数第二维为 `m·K/p`，于是 `m = |row[-2]| / (K/p)`（有理除法取整/四舍五入均可，因该值精确）。
- **为什么成立**：对残差再做一次小模数取余没有销毁信息——余数加回未知但很小的商，本质上仍是"大未知量 + 小噪声"的线性关系；乘模逆只是把噪声从"商×q"换成"商"，正好落入 HNP 的误差界。
- **参数条件**：q 必须小到 `p/q` 仍远小于 p（示例 32 位），样本数足够（示例 32 组），且 q 与 p 互素才能求逆（p 素数且 q<p 自然满足）。

## 触发条件

- 已知多组 `t_i` 与 `res_i = (t_i·m mod p) mod q`，p 素数、q 为已知小整数（如 `2^n+1`），m < p 未知。
- 商的位宽 `bitlen(p)−bitlen(q)+1` 明显小于 p，使误差相对模数足够小。
- 样本数足以压过格维数（示例 32 组、格 34 维）。
- 能运行 Sage/LLL（`Matrix(QQ,...).LLL()`）。

## 利用步骤

1. 整理 `t`、`res`、`p`、`q`；确认 `res_i < q` 且 q 与 p 互素（构造只对 q 求逆，t_i 无需可逆）。
2. 计算 `kbits = p.bit_length() − q.bit_length() + 1`，`K = 2^kbits`，`iq = inverse_mod(q, p)`。
3. 构造 `(n+2)` 维 QQ 矩阵：`M[i][i]=p`；`M[-2][i]=t_i·iq`；`M[-1][i]=−res_i·iq`；`M[-2][-2]=K/p`；`M[-1][-1]=K`。
4. LLL 约减，找 `abs(row[-1]) == K` 的行；`m = abs(row[-2]) // (K/p)`。
5. `long_to_bytes(m)` 验证明文/flag 格式；若未出解，检查 q 是否取对整个残差、样本数、K 位宽，或改用 BKZ。

## PoC

```python
# Sage
from Crypto.Util.number import long_to_bytes
p = ...            # 512 位素数
ts = [...]         # n 个掩码，示例 n=32
res = [...]        # res_i = (ts[i]*m % p) % q
q = 2**32 + 1
n = len(ts)
kbits = p.bit_length() - q.bit_length() + 1   # 示例 480（q=2^32+1）
K = 2**kbits
iq = inverse_mod(q, p)

M = Matrix(QQ, n + 2, n + 2)
for i in range(n):
    M[i, i] = p
    M[-2, i] = ts[i] * iq
    M[-1, i] = -res[i] * iq
M[-2, -2] = QQ(K) / p
M[-1, -1] = K

for row in M.LLL():
    if abs(row[-1]) == K:
        m = abs(row[-2]) // (QQ(K) / p)
        print(long_to_bytes(int(m)))
        break
```

说明：原文用 32 组样本、`q=2^32+1`、p 约 512 位解出明文；PoC 未在本会话重跑，K 的位宽与样本数需按题目位宽调整。

## 变体与关联

- **一般小加性误差 HNP**：输入直接是 `t_i·key + z_i ≡ g_i (mod p)` 时，格与读数完全相同，见 [[ctf-crypto-hnp-small-additive-error-lll-key-recovery]]；本卡的差异只在"残差再取余 → 乘逆元把商变误差"这一步预处理。
- **MSB 神谕形态**：泄露的是高位而不是小模余数时，用 CVP/Babai 或 `pI` 格，见 [[ctf-crypto-hnp-msb-oracle-babai-nearest-plane]]。
- **LCG 截断**：把商的递推展开成 A_i/B_i 形式后同构，见 [[crypto-prng-truncated-lcg-known-params-hnp-lattice-state-recovery]]。
- **签名 nonce 短**：若误差是小 nonce 本身（k 位长泄露或 k<X），同样的 `(m+2)` 维格可恢复签名私钥，见 [[crypto-ecc-ecdsa-partial-nonce-leak-lattice]]。
- **变体**：q 换成任意小素数/小合数（需可逆）；泄露的是 `enc mod q` 的多个不同 q 时可 CRT 组合后再建格；误差上界 K 取得比真实商更紧有助于 LLL。
- **边界**：q 太大导致商不再短、样本太少、t_i 与 p 不互素、或 res 的取模对象与 enc 不一致时，链不成立。

## 检测与防御

- **协议/题目侧**：不要把掩码结果的低位残差（尤其对小模数的余数）与掩码一起公开；对泄露做 HNP 可行性评估。
- **防御**：对乘法掩码后的值做随机化再截断（如加随机倍数后再取余），或只公开与秘密无关的承诺值；关键运算使用常数时间实现。
- **审计**：出现 `% (2**n+1)`、`>>`、`mod small prime` 等对含秘密表达式取余/截断的代码时，优先检查能否转成 HNP/格攻击。
