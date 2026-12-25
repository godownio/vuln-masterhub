---
id: ctf-forensics-audio-spectrogram-literal-text-spectral-view
title: 音频频谱图（语谱图）直接画字：用音频编辑软件的光谱/频谱显示窗查看时间-频率平面上的文字隐写
type: scenario
domain: ctf
path: ctf/forensics
technique: audio-spectrogram-literal-text-view
tags:
- ctf
- forensics
- audio
- spectrogram
- stego
- spectral-view
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1404
  verified_at: '2026-12-20T03:47:38+08:00'
  notes: 已对照原文及图片核对（Cool Edit Pro 光谱显示窗、radio frequency spectrum 提示）；未实测
url: /docs/ctf/forensics/ctf-forensics-audio-spectrogram-literal-text-spectral-view/
draft: false
kb_aliases:
- 频谱图隐写
- 语谱图文字
- Cool Edit Pro 光谱显示窗
- 音频隐藏文字
- spectrogram text
- 声音频谱 看 flag
- 频谱显示窗
---

## 一句话结论

音频隐写的一类常见形态是把文字直接「画」进频谱图（语谱图）：给出提示「射频/频谱（radio frequency spectrum）」的音频文件，用带频谱视图的音频软件（原文 Cool Edit Pro 2）打开，在「查看 → 光谱显示窗」的时间-频率能量图里就能直接看到拼成 flag 的文字。

## 原理

- 频谱图（spectrogram）把信号画成「时间 × 频率 × 能量」二维图：横轴时间、纵轴频率、亮度/颜色为能量。
- 人为合成或改写的音频若在每个时刻把能量集中在对应字符笔画的频率上，人眼在频谱图上就看成文字；这是时频域隐写，不依赖 LSB、元数据或回放内容，正常播放听不出「话」。
- 提示词「频谱 / radio frequency spectrum / 谱」直接把思路指向频域查看；音频编辑软件（Cool Edit Pro、Audacity）、频谱分析工具（spek、Sonic Visualiser）均自带该视图。

## 触发条件

- 拿到音频文件（wav/mp3/原始采样等）与频谱类提示。
- 有可显示频谱图的工具（Cool Edit Pro 2、Audacity「频谱图」轨道、Sonic Visualiser、spek）。
- 原始采样文件（.cs8/.raw）可能需先设对采样率/转为 WAV 再查看（原文该题直接可用音频软件打开）。

## 利用步骤

1. 读题面提示（原文「无线射频频谱 radio frequency spectrum」）。
2. 用 Cool Edit Pro 2 打开音频文件。
3. 菜单「查看」→ 选择「光谱显示窗」（Spectral View）。
4. 调整缩放/频率范围/功率（亮度）使文字清晰，直接读出频谱图上拼出的字符串。
5. 其他工具等价操作：Audacity 轨道菜单切「频谱图」；Sonic Visualiser 加载即显示语谱图；spek 看频谱。

## PoC

```text
无脚本 PoC。GUI 操作：
Cool Edit Pro 2 打开音频 -> 查看(View) -> 光谱显示窗(Spectral Display)
Audacity 等价：导入音频 -> 轨道下拉 -> Spectrogram / 频谱图
```

## 变体与关联

- 关联：[[ctf-forensics-multilayer-png-wav-spectrogram-maze-stego]]（频谱图里放迷宫图案）、[[ctf-forensics-raw-pcm-spectrogram-morse-base32-rar]]（频谱图 Morse 码）、[[ctf-forensics-audio-per-char-single-frequency-fft]]（逐字符单频 FFT）、[[ctf-forensics-sstv-audio-image-decode]]（SSTV 图像）、[[ctf-misc-mp4-audio-rhythm-audacity-waveform-morse]]（波形图 Morse）。
- 变体：频谱图里除文字外常见 Morse、二维码、图案/迷宫、甚至频谱上叠加图片；原始 IQ/采样需先转 WAV 并设对采样率与 FFT 尺度。
- 边界：若文件经压缩（mp3）或重度滤波，频谱文字可能糊但一般仍可见；需「频谱/频率」类提示才会想到。

## 检测与防御

- 检测（取证/防外带视角）：对可疑音频生成频谱图（spek/sox/ffmpeg showspectrumpic）检查语谱图文字/图案；对原始采样确认采样率后再看。
- 防御：CTF 题外该技巧主要用于隐蔽信道/数据外带演示——敏感环境限制音频文件进出与录音，对可疑音频做频谱审查；普通业务无直接安全含义。
