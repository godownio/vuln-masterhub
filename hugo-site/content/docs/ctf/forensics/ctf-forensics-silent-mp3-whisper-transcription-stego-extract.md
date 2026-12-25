---
id: ctf-forensics-silent-mp3-whisper-transcription-stego-extract
title: 近无声 MP3 的 Whisper 转写提取：批量 transcribe 直线频谱音频，借模型在量化噪声上的误识别还原隐藏字幕
type: scenario
domain: ctf
path: ctf/forensics
technique: silent-mp3-whisper-transcription-stego-extract
tags:
- ctf
- forensics
- audio
- mp3
- stego
- whisper
- ai
- hallucination
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1015
  verified_at: '2026-12-09T23:05:18+08:00'
  notes: 已对照原文与图1-5核对：种子题mp3无声且频谱直线、whisper批量transcribe提取出重复幻觉字幕（图2实际转写输出），批量脚本与调参transcribe与原文一致；构造隐写与对抗扰动部分原文自述推测未复现，卡内已按边界处理；无CVE与受影响版本
url: /docs/ctf/forensics/ctf-forensics-silent-mp3-whisper-transcription-stego-extract/
draft: false
kb_aliases:
- Whisper 隐写提取
- 无声 MP3 隐藏字幕
- 静音音频数据审计
- 模型幻觉隐写
- whisper 批量转写
- MP3 频谱直线却有字幕
---

## 一句话结论

数据审计/取证题里若出现「听起来无声、频谱图近乎一条直线」的 MP3，除常规音频隐写工具外，可用 Whisper 批量转写：模型会把极低振幅 16bit PCM 的量化噪声与梅尔频谱微观波动「识别」成可读字幕，从而还原隐藏在近无声音频里的文本；批量脚本一次加载模型、按文件名遍历目录逐文件 `transcribe` 并汇总输出即可。

## 原理

- **Whisper 的预处理**：音频先转成 80 通道梅尔频谱，滤波器组在 0–8kHz（人声核心频段）密集分布；即使原始波形看起来平坦，经过梅尔变换后也可能呈现微观能量波动。
- **量化噪声放大**：当振幅极低（如 1e-4 量级）时，16bit PCM 量化会产生阶梯状微结构，这些差异在梅尔频谱中被相对放大，形成模型可「读」的模式。
- **模型幻觉/高敏猜测**：Whisper 训练时见过大量含背景噪声的语音，即使输入信号微弱，它也会尝试从噪声中解析语音模式；对近乎静音的输入，模型可能输出训练分布中的词句。对手可以把信息调制到不可听频段/相位/噪声里，让人耳与常规频谱检查都看不到，只有 ASR 模型能转写出来——CTF 中的表现就是「无声 + 直线频谱」的 MP3 却能转写出隐藏字幕。
- **批量处理**：`whisper.load_model(size)` 只加载一次模型，遍历目录中 `.mp3`（排序保证结果可复现），`model.transcribe(path)` 取 `result["text"]` 写入汇总文件；模型大小可选 tiny/base/small/medium/large。
- **提高静音段转写率**：`temperature=0` 关闭随机性、调低 `no_speech_threshold`、放宽 `logprob_threshold`、`condition_on_previous_text=False` 可让模型更愿意对低置信度/静音段输出文本；`initial_prompt` 可提供关键词偏置（如 "The secret message is:"）。
- **边界**：模型输出可能只是幻觉而非真实嵌入数据，需要结合题目上下文与其它隐写层交叉验证；文中「构造可解码无声音频 / 对抗扰动控制输出」部分为推测性伪代码，未给出可复现结果，本卡只收录已被 CTF 场景验证的「转写提取」环节。

## 触发条件

- CTF/取证场景提供一批音频文件（MP3/WAV），其中部分「无声」或频谱图近乎直线，题目暗示数据审计或隐藏信息。
- 本地可离线运行 Whisper（openai-whisper + ffmpeg，最好有 GPU）；模型大小与语言可自选。
- 常规音频隐写工具（DeepSound/MP3Stego/帧头取位）检查无结果，或题目文件数量多需要批量筛选。
- 能对比转写文本与文件清单，找出含异常字幕/flag 的文件。

## 利用步骤

1. 安装依赖：`pip install openai-whisper`，准备 ffmpeg。
2. 批量转写目录内全部 MP3：加载一次模型，按文件名排序逐个 `model.transcribe()`，把文件名与转写文本写入汇总文件。
3. 检查汇总结果：重点看「无声/直线频谱文件却输出可读字幕」的异常项；必要时换更大模型（medium/large）复跑同一文件确认。
4. 对可疑文件调参复跑：`temperature=0`、降低 `no_speech_threshold`、放宽 `logprob_threshold`、关闭上下文依赖，提高隐藏字幕的转写率。
5. 从转写文本中提取 flag/密码/下一层线索，结合其它隐写层继续解题。

## PoC

```python
import os, whisper

model = whisper.load_model("base")  # 可换 small/medium/large
folder = "./audio"
out = open("whisper_transcriptions.txt", "w", encoding="utf-8")

for name in sorted(f for f in os.listdir(folder) if f.lower().endswith(".mp3")):
    path = os.path.join(folder, name)
    result = model.transcribe(
        path,
        temperature=0.0,
        no_speech_threshold=0.3,   # 降低静音判断阈值
        logprob_threshold=-0.5,    # 接受低置信度结果
        condition_on_previous_text=False,
    )
    text = result.get("text", "").strip()
    out.write(f"### {name}\n{text}\n\n")
    print(name, "->", text[:120])

out.close()
```

## 变体与关联

- 变体：换更大 Whisper 模型、`initial_prompt` 提示词偏置、多语言/翻译模式；WAV 载体同样适用；可先做高通/归一化再转写。
- 关联：[[ctf-forensics-rtp-pcap-audio-whisper-octal-7z]]（Whisper 转写 RTP 语音得到八进制口令，转写对象是可听语音）；[[ctf-forensics-deepsound-audio-stego-extract]]（DeepSound 文件级音频隐写）；[[ctf-misc-mp3-frame-header-private-bit-padding-stego]]（MP3 帧头位隐写）；[[ctf-forensics-xm-module-peak-window-bitstream-stego]]（按窗口峰值还原比特流）。
- 差异点：本卡的载体是「人耳听不到、频谱近似直线」的 MP3，利用的是 ASR 模型对量化噪声的误识别/幻觉来还原隐藏文本；RTP 卡转写的是正常可听语音并做八进制解码，其它卡是传统信号层/文件层隐写，触发媒体形态与提取机制均不同。

## 检测与防御

- 取证思路：对无声/低振幅音频不要只跑传统 stego 工具，补一轮 ASR 转写并对比异常输出；同一文件换不同模型交叉验证，排除纯幻觉。
- 防御/检测（非 CTF 场景）：对低熵、低振幅音频做隐写统计检测（高阶统计量、频谱异常）与 ASR 异常输出监测；对来自不可信来源的音频按敏感数据通道管理，不把「听不见」当作「没有内容」。
- 边界：ASR 输出可作为线索但不能单独作为证据；对抗扰动控制 ASR 输出的攻击（文中推测部分）需要另行验证。
