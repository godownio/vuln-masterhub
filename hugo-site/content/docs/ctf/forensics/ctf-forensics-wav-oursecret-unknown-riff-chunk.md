---
id: ctf-forensics-wav-oursecret-unknown-riff-chunk
title: WAV 未知 RIFF 块 ID 9E 97 BA 2A 识别 OurSecret 隐写，用密码提取隐藏文件
type: scenario
domain: ctf
path: ctf/forensics
technique: wav-oursecret-unknown-riff-chunk
tags:
- ctf
- forensics
- wav
- riff
- stego
- oursecret
- audio
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1056
  verified_at: '2026-12-10T23:12:36+08:00'
  notes: 已对照原文与全部49张图核对：mypixel前层维吉尼亚解密得密码SolveI7ToG3tFl4g，010模板报UNKNOWNCHUNK且未知块ID 9E 97 BA 2A与OurSecret特征一致，OurSecret Unhide输入密码成功提取flag.txt；触发条件、步骤与原文一致，未在本机复跑GUI流程
url: /docs/ctf/forensics/ctf-forensics-wav-oursecret-unknown-riff-chunk/
draft: false
kb_aliases:
- OurSecret
- Our Secret 隐写
- 9E97BA2A
- WAV 未知块
- RIFF UNKNOWNCHUNK
- 音频隐写
---

## 一句话结论

当 WAV 用 010/模板解析时提示"模板错误"或存在无法识别的 RIFF 块，且该未知块 ID 为 `9E 97 BA 2A` 时，可判定为 OurSecret 隐写：用 OurSecret 打开载体音频、输入密码执行 Unhide，即可提取被加密封装在未知块中的隐藏文件（如 flag.txt）；密码常来自同一题的前层隐写（如维吉尼亚解密结果）。

## 原理

- RIFF/WAV 由若干 chunk 组成，结构为 4 字节 chunk ID + 4 字节小端长度 + 数据（奇数长度补 1 字节对齐）；播放器会跳过不认识的 chunk，因此隐写工具可以把加密后的隐藏数据封装为自定义 chunk 追加进音频而不影响播放。
- OurSecret 的封装特征即自定义 chunk ID `9E 97 BA 2A`（原文实测；010 模板会把它显示为 UNKNOWNCHUNK，导致"模板错误"提示）。识别出该 ID 即可确认工具，而不必分析块内加密格式。
- OurSecret 使用"载体 + 密码"模式：工具在 Unhide 时用密码校验并解密隐藏数据，因此拿到正确密码即可直接提取，无需逆向。

## 触发条件

- 音频文件体积异常或 010/RIFF 解析报未知块/模板错误，未知 chunk ID 为 `9E 97 BA 2A`。
- 已知密码，或能从前层（频谱解码、维吉尼亚、图片文字等）得到密码。
- 工具可运行（OurSecret GUI）。

## 利用步骤

1. 010 打开音频，查看 RIFF 结构尾部是否存在未知 chunk，记录其 ID 与大小。
2. 搜索块 ID 特征（`9E 97 BA 2A`）确认对应 OurSecret。
3. 打开 OurSecret，Unhide 页选择载体音频，输入密码，点 Unhide。
4. 在结果列表双击保存隐藏文件（如 flag.txt），读取 flag。

## PoC

无脚本 PoC（GUI 工具流程）。定位块可用 010 模板或脚本按 RIFF 结构遍历 chunk、匹配 ID `9E 97 BA 2A`。

## 变体与关联

- 同类音频封装工具：DeepSound（另一种块结构/加密）、SilentEye（LSB/格式内嵌）、steghide 等；识别思路同为"载体格式异常 → 匹配工具特征"。
- 关联：[[ctf-forensics-deepsound-audio-stego-extract]]、[[ctf-misc-silenteye-wav-elf-aes-ecb-dirty-wrapper]]、[[ctf-misc-wav-manchester-encoding-waveform-extraction]]（前层音频解码）。
- 边界：块 ID 可能因工具版本不同而变化，应以实际比对为准；密码错误时 OurSecret 不显示隐藏文件。

## 检测与防御

- 检测：音频文件出现非标准 RIFF chunk、尾部附加数据、文件体积与时长不符。
- 防御：隐写检测工具（binwalk、RIFF 结构遍历）做载体筛查；CTF 场景按上述流程分析。
