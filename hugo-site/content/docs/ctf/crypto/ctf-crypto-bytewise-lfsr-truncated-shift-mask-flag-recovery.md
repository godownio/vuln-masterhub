---
id: ctf-crypto-bytewise-lfsr-truncated-shift-mask-flag-recovery
title: 字节型 LFSR 反馈掩码即 flag 位、新字节被随机右移 1~3 位后泄露：丢弃 MSB 侧置零填充位按位平面建 GF(2) 递推方程直接解出掩码
type: scenario
domain: ctf
path: ctf/crypto
technique: bytewise-lfsr-truncated-output-mask-recovery
tags:
- ctf
- crypto
- lfsr
- linear-system
- gf2
- mask-recovery
- truncated-output
- sage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1147
  verified_at: '2026-12-13T11:14:23+08:00'
  notes: 已对照原文全文与22张截图核对：按字节LFSR与右移截断模型解mask即flag成立；卡片原把右移置零侧写反，已修正为丢弃MSB侧填充列；独立用GF(2)消元复跑同一泄露数据解出flag，验证通过
url: /docs/ctf/crypto/ctf-crypto-bytewise-lfsr-truncated-shift-mask-flag-recovery/
draft: false
kb_aliases:
- 字节 LFSR 掩码恢复
- 掩码即 flag
- 截断输出 LFSR
- 位平面线性递推
- solve_left GF(2) 解 mask
- trick 移位泄露
---

## 一句话结论

当 LFSR 的反馈掩码直接由 flag 的二进制位生成（mask = flag 位串补零到 8 的倍数），且每步只泄露新反馈字节被随机右移 1~3 位后的高位时，泄露序列的每个比特位平面仍满足同一组线性递推 `b_t = ⊕ m_i·b_{t-n+i}`：把各泄露字节中未受移位影响的位展开成滑动窗口矩阵，解 GF(2) 线性方程组 `x·A = b` 得到的就是 n 位掩码，去掉补零位后 `long_to_bytes` 即恢复 flag。

## 原理

- **题目结构**：状态 `state` 是 n 个字节，反馈掩码 mask 由 `bytes_to_long(flag)` 的二进制串补零到 8 的倍数得到（n 位）。`next()` 计算 `new = ⊕ mask_i·state[i]`（对参与的字节做异或），再把状态左移一个字节并追加 `new`。因此反馈字节序列满足
  `b_t = ⊕_{i=0}^{n-1} m_i · b_{t-n+i}`（t ≥ n，此时状态窗口全由反馈字节组成）。
- **位平面同样线性**：上式对每个比特位独立成立——把 b_t 的第 k 位记作 a_t^k，则 `a_t^k = ⊕ m_i · a_{t-n+i}^k`。同一组掩码 m 作用在所有位平面上，这就是可以联立求解的原因。
- **掩码即 flag**：`bin(bytes_to_long(flag))` 会省略首字节的前导 0，随后补零到 8 的倍数；解出的 n 位向量去掉尾部补零、按整数转字节即可还原 flag（首字节前导 0 由 `long_to_bytes` 自动补齐）。
- **截断泄露的处理**：每次泄露 `state[-1] >> trick`，trick ∈ {1,2,3} 未知。右移使泄露字节的 MSB 侧出现 1~3 个恒为 0 的填充位，低 8−trick 位则是反馈字节的高位真实比特，因此丢弃 MSB 侧的 2~3 列（如矩阵切片 `[:, 2:]`）只保留确定有效的位平面作为观测；每个观测位平面都能提供一组递推方程。
- **为什么方程可解**：未知量只有 n 个掩码位，而泄露轮数通常是 n 的数倍、每位又拆出多个位平面，方程数远超未知数；LFSR 是纯线性系统，GF(2) 上满秩即可唯一解出 m。
- **根因**：把 flag 直接用作反馈系数（而非随机掩码），且输出只做移位/截断等线性操作，泄露比特对掩码是线性的，频率/暴力分析之外存在直接的线性代数解法。

## 触发条件

- 已知（或能从源码推出）LFSR 实现：状态按字节移位、反馈为新字节异或、mask 与 flag 的关系。
- 泄露值是反馈字节的右移截断，移位量小且范围已知（如 1~3），每个泄露字节仍保留足够多有效比特位。
- 收集轮数足够（一般 ≥ 数倍状态长度，配合多个位平面），GF(2) 方程组可解。
- 明文/flag 有可验证格式，用于确认解出的位串。

## 利用步骤

1. 还原实现：确认状态长度 n（字节数）、mask 位数 n 与反馈公式、状态移位方向；确认 mask 由 flag 比特补零而来。
2. 把泄露字节串展开为二进制矩阵（每字节 8 列，MSB 在前），丢弃右移后位于 MSB 侧、可能为 0 填充的 2~3 列，只保留低位中确定有效的位平面。
3. 按递推构造方程组：第 i 个窗口取连续 n 行（每行若干位）展平，要求掩码向量与窗口的内积等于最后一个窗口的值，即 `x·A = b`；x 即 n 位掩码。
4. 用 Sage/自写高斯消元在 GF(2) 上求解；用求出的掩码重新生成泄露序列，验证与观测一致。
5. 去掉掩码位串尾部因字节对齐补的 0，转整数后 `long_to_bytes` 得到 flag；用格式（`flag{...}`）校验。

## PoC

```python
from sage.all import *
from Crypto.Util.number import long_to_bytes

a = bytes.fromhex(leak_hex)                      # 泄露字节串
bits = [int(b) for byte in a for b in bin(byte)[2:].zfill(8)]
num_rows = len(bits) // 8
M = Matrix(GF(2), num_rows, 8, bits)[:, 2:]      # 丢弃 MSB 侧顶部 2 列（右移填充位），保留其余位平面

n = 304                                          # 状态字节数 = mask 位数
last = M[-n:, :]
b = vector(GF(2), last.list())                   # 最后一个窗口（展平）
A = Matrix([M[i:i+n, :].list() for i in range(num_rows - n)])
x = A.solve_left(b)                              # x = 反馈掩码
x = x[:-1]                                       # 去掉字节对齐补的 0
print(long_to_bytes(int(''.join(map(str, x)), 2)))
```

说明：`n`、丢弃位数按实际实现调整；解出的 x 若末位为补零需剥离，首字节前导 0 由 `long_to_bytes` 自动补齐。

## 变体与关联

- 变体（泄露方式）：泄露其它状态字节/反馈字节的截断值、带噪声或缺失位时，思路不变——只把确定有效的位平面纳入方程组；缺失位也可小幅爆破。
- 变体（未知掩码来源）：若掩码不是 flag 而是随机密钥，解出掩码后同样可用于还原初始状态、预测输出。
- 关联：[[ctf-crypto-lfsr-mask-recovery-output-state]]（已知 initState/outputState 的位级掩码恢复，本质同为 GF(2) 解 mask）；[[ctf-crypto-lfsr-bm-missing-bits-mask-recovery]]（输出缺失位靠爆破补齐后用 B-M/矩阵恢复掩码）；[[ctf-crypto-lfsr-known-plaintext-state-recovery]]（线性性 + 高斯消元解状态）。
- 边界：trick 大到使有效位过少、泄露轮数不足 n、或输出经过非线性函数（S 盒、哈希）时，线性方程不再直接成立。

## 检测与防御

- 防御：不要用 secret/flag 直接作为 LFSR 反馈系数；使用密码学安全伪随机数生成器，输出经非线性变换或加随机噪声。
- 防御：泄露接口应限制样本数量与精度，避免给出同一线性系统的足够多投影。
- 检测（CTF/审计侧）：源码中出现 `mask = bytes_to_long(flag)`、状态按字节移位异或、输出做 `>>` 截断或仅取部分字节，均提示线性反解风险；对泄露序列做线性复杂度/秩检查可快速确认。
