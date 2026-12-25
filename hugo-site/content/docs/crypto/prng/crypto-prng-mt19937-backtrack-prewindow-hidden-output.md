---
id: crypto-prng-mt19937-backtrack-prewindow-hidden-output
title: MT19937 回溯恢复观测窗口之前生成的隐藏随机量（IV 序列中夹带的挑战值）
type: scenario
domain: crypto
path: crypto/prng
technique: mt19937-backtrack-prewindow-output
tags:
- crypto
- prng
- mt19937
- state-recovery
- backtracking
- prediction
- getrandbits
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1113
  verified_at: '2026-12-13T03:47:27+08:00'
  notes: 已对照原文全文核对：服务端seed(os.urandom(8))后先getrandbits(192)生成chal再200次getrandbits(128)生成IV，156×128=19968位覆盖MT状态；exp用setrandbits逐组喂入、backtrack_getrandbits(128)共156次后backtrack_getrandbits(192)取chal，再predict_getrandbits(192)复位并预测后续IV，卡片步骤与库调用一致，命中20轮判据也吻合。卡片无比赛名/来源/作者/URL，原文未涉及组件版本，未设affected_versions
url: /docs/crypto/prng/crypto-prng-mt19937-backtrack-prewindow-hidden-output/
draft: false
kb_aliases:
- MT19937 回溯
- backtrack_getrandbits
- 恢复先于观测输出的随机数
- ExtendMT19937Predictor 回溯
- getrandbits(128) 序列预测
---

## 一句话结论

当服务端在同一个种子周期内先产生隐藏挑战值、再连续产生攻击者可见的随机数（如每轮 128 位 IV）时，只要可见输出总位数达到 MT19937 的 19968 位状态长度，就能用可见输出重建状态，再用 `backtrack_getrandbits` 按可见输出顺序逐块回退，移动到隐藏值生成之后、可见序列开始之前的位置，继续回退即可直接读出隐藏挑战值；之后用 `predict_getrandbits` 重新前进，预测尚未产生的后续随机数。

## 原理

- Python `random` 是 MT19937，内部状态 624×32=19968 位；`getrandbits(k>32)` 由多个 32 位输出拼成，`k=128` 消耗 4 个状态词。
- 本题每轮 `seed(os.urandom(8))` 后依次 `getrandbits(192)` 生成挑战值、循环 200 次 `getrandbits(128)` 生成 IV；攻击者能看到每轮前若干个 IV（IV 随密文一起返回）。
- 收集 156 个 128 位 IV：`156×128 = 19968` 位，恰好覆盖状态。`ExtendMT19937Predictor.setrandbits(iv, 128)` 按顺序喂入后，内部指针位于"最后一个观测 IV 之后"。
- 调 `backtrack_getrandbits(128)` 与观测个数相同的次数，等于把读指针逐块移回，最终回到"挑战值刚生成完、第一个 IV 尚未生成"的位置；再 `backtrack_getrandbits(192)` 即读出此前生成的挑战值。
- 若要继续预测后续 IV，先 `predict_getrandbits(192)` 重新消费挑战值把指针移回观测窗口起点，再连续 `predict_getrandbits(128)`；前 156 个预测值应与观测一致，可用于自检。
- 为什么可行：MT19937 的状态转移与 temper 变换都是可逆的，输出到内部状态是线性可逆映射；只要观测位数足够唯一确定状态，回溯与预测就只是对同一状态向前/向后读。`getrandbits(k)` 在 k>32 时的按词拼接与重采样细节由 `ExtendMT19937Predictor` 的 `setrandbits/backtrack` 处理。

## 触发条件

- 隐藏秘密与可观测随机数由同一 Python `random` 实例、在同一 seed 周期内生成，且隐藏值在可观测序列之前（在之后则直接用预测）。
- 可观测输出总位数 ≥19968（本例如 156 个 128 位 IV）；若结合种子空间枚举或其他约束，可少于该值。
- 能通过交互取得足够多的输出及其上下文（如 IV 随每轮密文返回）。
- 仅用于授权测试与竞赛/教学环境。

## 利用步骤

1. 确认服务端使用 Python `random`、每轮重新 seed，并确定输出顺序与宽度（先挑战值后 IV）。
2. 收集至少 156 个 `getrandbits(128)` 输出（本例如每轮返回的 IV）。
3. 初始化 `predictor = ExtendMT19937Predictor()`，对每个输出调用 `setrandbits(v, 128)`。
4. 调用 `backtrack_getrandbits(128)` 共 156 次，回到观测窗口起点之前。
5. `chal = backtrack_getrandbits(192)` 读出窗口前生成的隐藏值；随后 `predict_getrandbits(192)` 重新消费该值，再 `predict_getrandbits(128)` 依次预测后续 IV。
6. 用前 156 个预测 IV 与观测值比对自检；失配说明输出宽度/顺序或 Python 版本假设有误。

## PoC

```python
from extend_mt19937_predictor import ExtendMT19937Predictor

observed_ivs = [...]          # 156 个 int 形式的 128-bit IV
predictor = ExtendMT19937Predictor()
for iv in observed_ivs[:156]:
    predictor.setrandbits(iv, 128)

for _ in range(156):          # 回退到观测窗口之前
    predictor.backtrack_getrandbits(128)

chal = predictor.backtrack_getrandbits(192)   # 窗口前生成的隐藏挑战值
_ = predictor.predict_getrandbits(192)        # 重新消费，指针回到窗口起点
pred_ivs = [predictor.predict_getrandbits(128) for _ in range(200)]
assert pred_ivs[:156] == [v & ((1 << 128) - 1) for v in observed_ivs[:156]]
print(chal, pred_ivs[156:])
```

说明：PoC 按原文流程整理（原文使用同一库），未在本环境复跑；`observed_ivs` 为 `long_to_bytes` 后的整数形式。

## 变体与关联

- **隐藏值在窗口之后**：不需要回溯，直接 `predict_getrandbits` 按顺序预测即可。
- **输出形态不同**：字节串、取模值、截断高位等要先还原成 `getrandbits` 原始输出；截断输出可结合 GF(2) 线性方程恢复状态。
- **种子空间小**：若每轮 seed 来自时间戳/PID 等小空间，可直接枚举种子验证，无需状态恢复。
- 关联：`[[crypto-prng-mt19937-untemper-state-recovery-predict]]`（untemper/GF(2) 矩阵与 `ExtendMT19937Predictor` 的基础用法）、`[[ctf-crypto-mt19937-truncated-output-gf2-linear-recovery]]`（截断输出恢复）、`[[ctf-crypto-mt19937-bitstream-chinese-alignment-state-recovery]]`（位流与观测对齐）。
- 边界：观测位数不足、输出经过不可逆哈希/截断、使用 `os.urandom`/`secrets` 等 CSPRNG、每轮重新 seed 且无法在同一周期内累计足够输出时失效。

## 检测与防御

- 密钥、IV、挑战值等安全相关随机数禁止使用 `random`/MT19937，改用 `secrets`、`os.urandom` 或 `Crypto.Random`。
- 检测：同一连接内 IV/随机数序列呈 MT19937 可预测性、挑战值可由后续输出反推；审计源码中的 `random.seed`、`getrandbits` 使用。
- 防御：使用 CSPRNG 生成一次性随机值，不向客户端泄露足够连续、足够长的内部随机输出。
