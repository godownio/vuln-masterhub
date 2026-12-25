---
id: ctf-misc-mp4-audio-rhythm-audacity-waveform-morse
title: CTF Misc 视频音轨摩斯：把 mp4 导入 Audacity 看波形，按节奏/脉冲形态区分点划（上下相连为点），手读摩斯串解出英文句子
type: scenario
domain: ctf
path: ctf/misc
technique: mp4-audio-waveform-morse-manual-decode
tags:
- ctf
- misc
- audio
- morse
- audacity
- mp4
- waveform
- manual-decode
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:42:41+08:00'
  notes: 已对照原文与 Audacity 截图核对：mp4 音轨、双声道/44100Hz/32位浮点、上下相连为点其余为划的判读规则、摩斯串与解码句 POETRY INSPIRED BY BAKED BEANS 均一致；卡片不含赛事名/题名/flag 内容。
url: /docs/ctf/misc/ctf-misc-mp4-audio-rhythm-audacity-waveform-morse/
draft: false
kb_aliases:
- 视频音轨 摩斯码
- Audacity 波形 摩斯
- mp4 音频隐写 摩斯
- 音频节奏 摩斯解码
- 手动读波形 点划
- 音频摩斯 CTF
---

## 一句话结论

CTF Misc 给一个 mp4，声音“有节奏”（原文：一匹马有节奏地打屁）——把文件导入 Audacity 看波形，音轨是一串按节奏排列的脉冲，按原文观察「上下相连的为 `.`，其他为 `-`」把每个脉冲转成点/划，逐段抄成摩斯串（空隙分隔字母、`/` 分隔单词），再按标准摩斯表解出英文句子，按题面模板提交。

## 原理

- **载体**：视频文件的音轨（mp4 内音频）被当作摩斯电码调制——脉冲=有信号、间隔=静音；点/划由脉冲特征区分。
- **为什么用 Audacity**：播放时只能听出“有节奏”，听感难辨长短；Audacity 把波形按时间轴展开，脉冲块的形态/分布一目了然（原文截图：双声道立体声、44100 Hz、32 位浮点，波形为成串明显间隔的脉冲块）。
- **点划判定（原文规则）**：原文按波形形态判读——“上下相连的为 `.`，其他为 `-`”（在 Audacity 双声道波形中按脉冲连接/形态区分点与划；这是该题的判读法。常规摩斯题多按短音=点、长音=划，或频谱亮带长短判读，见下文）。
- **解码**：按标准摩斯字符表转换，字母之间以空隙分组、单词之间以 `/` 或更大空隙分隔。原文读出的串为：
  `.--. --- . - .-. -.-- / .. -. ... .--. .. .-. . -.. / -... -.-- / -... .- -.- . -.. / -... . .- -. .....`
  解码为 `POETRY INSPIRED BY BAKED BEANS`——POETRY / INSPIRED / BY / BAKED / BEANS。
- **提交**：题面说明答案里没有 flag 格式串，需按 `前缀{mysolution}` 形式提交，故把解码出的句子按模板填入。

## 触发条件

- CTF Misc 附件为视频/音频文件，播放时声音有节奏感或明显电报蜂鸣；
- 音轨为摩斯电码调制（脉冲串间隔明显，可分点划）；
- 题目通常要求提交解码出的英文词句（按指定模板）。

## 利用步骤

1. 下载附件并播放，注意到声音“有节奏”（原文：马打屁很有节奏）。
2. 用 Audacity 打开该 mp4（或先提取音轨），查看波形；确认是成串脉冲而非连续音频。
3. 逐一判读每个脉冲：按原文规则「上下相连的为 `.`，其他为 `-`」，字母间以脉冲空隙分组，单词以更大空隙（或 `/`）分隔，抄写整段摩斯串。
4. 对照摩斯表逐字母解码，得到英文句子 `POETRY INSPIRED BY BAKED BEANS`。
5. 按题面要求的模板（`前缀{小写句子}`）提交。

## PoC

原文摩斯串与解码：

```text
.--. --- . - .-. -.-- / .. -. ... .--. .. .-. . -.. / -... -.-- / -... .- -.- . -.. / -... . .- -. .....
POETRY / INSPIRED / BY / BAKED / BEANS
```

（原文在 Audacity 中查看波形，截图显示双声道成串节奏脉冲；无脚本。）

## 变体与关联

- **变体**：同类音频摩斯题判读介质不同——频谱图亮带长短见 [[ctf-forensics-raw-pcm-spectrogram-morse-base32-rar]]、GIF 帧分类映射见 [[ctf-misc-gif-frame-hash-morse-symbol-map]]、原始 NBFM IQ 信号见 [[ctf-forensics-nbfm-iq-morse-digit-password-zip]]、古典编码链首段见 [[ctf-crypto-morse-hex-ascii-caesar-railfence-chain]]。
- **常规判读**：多数题目短脉冲=点、长脉冲=划（按时间长度阈值）；本题按作者观察用“上下相连”的波形形态区分，遇到按“形状”而非“时长”分点划时需留意通道/幅度差异。
- **关联**：[[ctf-misc-wav-manchester-encoding-waveform-extraction]]（同为 Audacity 读波形解调数字信号）。

## 检测与防御

- **CTF 解题识别**：视频/音频附件声音有节奏或明显蜂鸣，优先 Audacity 看波形；双声道信号可分别看左右通道（差异可能承载信息）；读出点划后先按标准摩斯表解码，不成词再调整分组或点划互换。
- **通用做法**：可先试自动化解码工具确认，再人工核对脉冲起止。
- **防御视角（内容审查）**：视频音轨可携带任意调制信号（摩斯、FSK、SSTV 等），只查画面/文本的过滤无法覆盖音轨隐写。
