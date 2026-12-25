---
id: ctf-misc-wav-dual-channel-key-string-stream-xor-xy-oscilloscope-view
title: WAV 双声道 PCM 按 key 串自步进字节流 XOR 还原后用 GoldWave x-y 模式看波形图：每个 16-bit 采样异或一个 key 字节，key 游标按当前字节值 n += m 前进
type: scenario
domain: ctf
path: ctf/misc
technique: wav-dual-channel-key-string-self-stepping-xor-xy-oscilloscope-view
tags:
- ctf
- misc
- wav
- xor
- audio
- goldwave
- oscilloscope
- python
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:48:43+08:00'
  notes: 已对照原文脚本核对双声道 16-bit 采样 XOR、key 游标 n+=m 自步进与 GoldWave x-y 查看；原文未给受影响版本
url: /docs/ctf/misc/ctf-misc-wav-dual-channel-key-string-stream-xor-xy-oscilloscope-view/
draft: false
kb_aliases:
- WAV 双声道 XOR 解密
- key 串自步进异或
- GoldWave x-y 模式
- 示波器波形看 flag
- 音频 XOR 还原波形图
- wav 头跳过 0xC 0x18 0x8
---

## 一句话结论

一道音频题：`out.wav` 的 PCM 数据被一个「key 串自步进」的字节流 XOR 加密——每 2 字节（一个 16-bit 采样）与当前 key 字节异或，key 游标不是 +1 而是加当前 key 字节值（`n += m`），声道数 2、采样率 48000、`length=90000` 帧；用同一段代码（XOR 自反）解密写回 `dec.wav` 后，flag 不在文本里，而是把左右声道样本当 X/Y 坐标画出的波形图：用 GoldWave 的 x-y 模式打开就能直接看到 flag 图形。

## 原理

- **WAV 头**：`header=f.read(0xC)`（RIFF 头）、`fmt=f.read(0x18)`、`data=f.read(0x8)`，之后剩下的就是 PCM 数据 `buf`。
- **加解密算法**：`tmp=bytearray(buf); k=0; n=0`；`for i in range(length): for j in range(channel): m=key[n % ln]; tmp[k] ^= m; tmp[k+1] ^= m; n += m; k += 2`——内层 j 走 2 个声道，每个声道 2 字节样本（`tmp[k]`、`tmp[k+1]`）与一个 key 字节异或；key 的索引按 `n += m` 自步进（步长是当前 key 字节值本身）；XOR 自反，所以加密与解密是同一段操作。
- **为什么用 x-y 模式**：双声道 WAV 的左右声道样本常被当成示波器 X/Y 两轴画李萨如图形；GoldWave 的 x-y 模式把左右声道画成平面散点/曲线，就把 flag 画在波形里（声音可视化）。所以恢复 PCM 后不能只在文本或频谱里找，要开 x-y 视图。
- **key**：原文脚本里是硬编码的、形似 flag 的诱饵串（正文自注 not flag），不是答案；解密后还需看波形图。

## 触发条件

- 逆向/杂项题给出双声道 PCM WAV 与加密脚本（或可逆出的密钥串）；
- 加密为样本级 XOR + 自步进 key 游标这类可逆操作；
- 有支持 x-y（李萨如）视图的音频软件（GoldWave 等）或能自绘左右声道散点。

## 利用步骤

1. 读 WAV 头：跳过 0xC、0x18、0x8 三段后读入剩余 PCM。
2. 取 key 串与参数 `length=90000`、`channel=2`、`rate=48000`。
3. 按 `m=key[n%ln]; tmp[k]^=m; tmp[k+1]^=m; n+=m; k+=2` 解密，把原头部 + 解密后的 PCM 写回 `dec.wav`。
4. GoldWave 打开 `dec.wav`，切 x-y 模式，读出波形画出的 flag。

## PoC

```python
# 跳过头：header=read(0xC), fmt=read(0x18), data=read(0x8)；buf 为剩余 PCM
key = bytearray(b"<形似 flag 的诱饵串>")   # 原文脚本硬编码，逐字节
ln = len(key)
tmp = bytearray(buf)
k = n = 0
for i in range(90000):          # length
    for j in range(2):          # channel
        m = key[n % ln]
        tmp[k] ^= m
        tmp[k + 1] ^= m
        n += m
        k += 2
# 写回 dec.wav（header+fmt+data+tmp）后用 GoldWave 切 x-y 模式看波形
```

## 变体与关联

- 关联：[[ctf-misc-wav-manchester-encoding-waveform-extraction]]（WAV 波形读数）、[[ctf-misc-silenteye-wav-elf-aes-ecb-dirty-wrapper]]、[[ctf-misc-wav-pcm-window-amplitude-threshold-bitstream]]、[[ctf-reverse-wamp-custom-audio-codec-rle-decode]]。
- 变体：自步进 key 游标可换成普通循环密钥流/LCG；x-y 视图可用 Audacity 的 X-Y Plot 或 Python（matplotlib）直接画左右声道散点。
- 边界：单声道音频做不了 x-y；若音频被压缩（MP3 等）需先还原 PCM。

## 检测与防御

- **出题/防护**：音频隐写不要只靠「XOR + 波形作图」，可叠 LSB、频域或压缩；密钥与参数分开存放增加还原成本。
- **分析侧**：先看声道数/采样率/时长判断是否适合 X-Y 作图；XOR 解密后第一时间用 x-y 视图检查，而不是只在文本/频谱里找。
