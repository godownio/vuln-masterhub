---
id: crypto-side-channel-template-trace-bit-classification
title: SCA 模板轨迹分类恢复数据比特：用 0/1 模板与能量轨迹的皮尔逊相关或 SSD 逐条判定
type: scenario
domain: crypto
path: crypto/side-channel
technique: sca-template-trace-correlation-ssd-bit-classification
tags:
- side-channel
- sca
- template-attack
- correlation
- pearson
- ssd
- power-trace
- bit-recovery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1022
  verified_at: '2026-12-10T04:03:56+08:00'
  notes: 已对照原文核对：template_trace_0/1 与 energy_traces_with_flag.npy（424 条）、corrcoef 分类两种极性均乱码、SSD 分类成功、按 8 位转 ASCII 得 flag{...}，均与原文一致。未验证点：卡内对相关系数失败原因（整体偏移/归一化差异）为解释性推断，原文仅陈述现象；未运行脚本。CTF 题无组件版本，未设 affected_versions。
url: /docs/crypto/side-channel/crypto-side-channel-template-trace-bit-classification/
draft: false
kb_aliases:
- 模板攻击
- Template Attack
- 能量轨迹模板匹配
- 相关性分类比特
- SSD 模板判别
- SCA 恢复 flag
---

## 一句话结论

题目给出比特 `0`/`1` 的两条模板能量轨迹和一批未知数据的能量轨迹时，可把每条未知轨迹分别与两条模板做皮尔逊相关系数或平方差和（SSD）比较：相关系数更高（SSD 更小）者即判为该模板对应的比特；逐条分类得到比特串后按 8 位一组转 ASCII，即可恢复隐藏 flag（本题 424 条轨迹，SSD 分类成功得到 `flag{...}`）。

## 原理

- **模板攻击（Template Attack）**：侧信道分析中，先用已知数据（这里是已知为 0 与 1 的两条模板轨迹）刻画两类操作的能量/电磁特征，再把未知轨迹归类到最相似模板。相比 CPA 需要猜测密钥字节并构造泄漏模型，模板攻击是「有监督分类」，直接恢复数据位。
- **相关系数分类**：`np.corrcoef(trace, template)` 得到皮尔逊相关系数（对幅度缩放/平移不敏感，只看线性相关形状）。若 `corr0 > corr1` 判为 0，否则为 1。需要先确认模板与比特的对应极性（0↔template0 还是反过来），极性弄反得到的是按位取反的乱码。
- **SSD 分类**：`ssd = sum((trace - template)**2)`，距离更小的模板更相似。SSD 对整体幅度偏移/缩放敏感，但对形状差异直接；本题中相关系数两种极性都失败，而 SSD（template0→0、template1→1）恢复出了可读 ASCII，说明轨迹间可能存在整体偏移/归一化差异，使全局相关系数被淹没，而逐点距离仍能区分。
- **比特组装与校验**：把每条轨迹的分类结果拼成二进制串，按 8 位一组 `int(bits,2)` 转字符。用「长度是 8 的倍数」「前缀是已知 flag 格式」「全可打印 ASCII」快速校验分类是否正确；本题 424 条轨迹正好 53 个字符。
- **为什么同一批轨迹能被模板区分**：题目模拟的泄漏点在每次操作中稳定（模板与未知轨迹采样点对齐、噪声有限），因此模板与同类轨迹的逐点差异显著小于异类轨迹。实际 SCA 中还要求轨迹对齐（trigger/时钟同步）、去均值/标准化与多点组合。

## 触发条件

- 题目附带 `template_trace_0.npy`、`template_trace_1.npy`（或等价的两类模板）与未知数据的能量轨迹数组（本题 `energy_traces_with_flag.npy`，424 条）；
- 模板与未知轨迹采样长度一致、采样点对齐，且噪声/漂移不足以完全淹没泄漏；
- 已知明文/flag 前缀可用来校准模板与比特的极性及选择度量（相关系数/SSD/欧氏距离）。

## 利用步骤

1. `np.load` 读入两条模板与未知轨迹数组，确认 shape 与采样点数量一致。
2. 逐条轨迹计算与模板 0/1 的皮尔逊相关系数 `np.corrcoef(trace, t0)[0,1]` / `np.corrcoef(trace, t1)[0,1]`，按大小分类；若得到乱码，交换极性重试。
3. 同时计算 SSD `np.sum((trace - t0)**2)` / `np.sum((trace - t1)**2)`，取更小者对应模板分类；相关系数失败时 SSD 往往能成功。
4. 拼接比特串，按 8 位转字符；用已知 flag 前缀（如 `flag{`）验证极性/度量选择，必要时尝试多组（相关性/SSD × 极性）。
5. 输出并提交 flag。

## PoC

```python
import numpy as np

t0 = np.load('template_trace_0.npy')   # 对应比特 0
t1 = np.load('template_trace_1.npy')   # 对应比特 1
traces = np.load('energy_traces_with_flag.npy')  # 424 条未知轨迹

def bits_to_text(bits):
    return ''.join(chr(int(bits[i:i+8], 2)) for i in range(0, len(bits) - 7, 8))

# 方案一：皮尔逊相关（注意极性）
bits_corr = ''.join(
    '0' if np.corrcoef(tr, t0)[0, 1] > np.corrcoef(tr, t1)[0, 1] else '1'
    for tr in traces
)

# 方案二：平方差和（本题成功）
bits_ssd = ''.join(
    '0' if np.sum((tr - t0) ** 2) < np.sum((tr - t1) ** 2) else '1'
    for tr in traces
)

print('corr:', bits_to_text(bits_corr))
print('ssd :', bits_to_text(bits_ssd))
# ssd -> flag{...}
```

## 变体与关联

- [[crypto-side-channel-aes-cpa-hamming-weight]] 是同目录的相关功耗分析：CPA 用密钥猜测 + 汉明重量模型，本卡用已知 0/1 模板做有监督分类，不需要构造密钥模型，但需要模板与正确极性。
- [[crypto-side-channel-sage-is-prime-timing-oracle-crt]] 是计时预言机类侧信道；[[crypto-side-channel-whitebox-aes-dfa-round8-fault]] 是故障注入类，均与本卡的模板分类不同。
- 变体：模板可用均值轨迹 + 协方差矩阵做多维（多采样点）马氏距离分类；轨迹未对齐时先做互相关对齐；未知比特分组（如每字节 8 条）可用已知前缀/校验和做动态规划纠错。
- 边界：模板与比特极性、轨迹整体偏移/缩放会显著影响度量选择；相关系数对线性变换不敏感但对逐点偏移不敏感度有限，SSD 反之；实际 SCA 需考虑噪声、对齐与多点聚合。

## 检测与防御

- 该卡为侧信道数据恢复方法（CTF/评估场景），对应防御是密码实现的侧信道加固：常量时间实现、掩码（masking）、隐藏（hiding/加噪）、限制能量轨迹采集次数与接口调用次数，以及对关键操作做随机化。
- 评估视角：若同类模板轨迹可区分比特，说明实现存在一阶泄漏；应检查 S-box/分支/内存访问与数据相关性，必要时改用盲化或双轨逻辑。
