---
id: ctf-reverse-wamp-custom-audio-codec-rle-decode
title: 自定义 WAMP 音频编码逆向：PCM16 归一化 float32 + 双字节 RLE（255 分块）反推并写解码器还原 WAV
type: scenario
domain: ctf
path: ctf/reverse
technique: wamp-custom-audio-codec-rle-reverse
tags:
- ctf
- reverse
- audio
- wav
- codec
- rle
- float32
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1029
  verified_at: '2026-12-10T06:25:53+08:00'
  notes: 已对照原文全部10张图片核对：tinywav读取PCM16、int16/32767归一化float32(2000→4000字节)、双字节RLE([长度,值],255分块先写FF+值)、补零到8000字节每块、收尾回填RIFF/data大小均与原文反编译及图06-08验证一致；图08两段比较均为True；图09语音转写证实flag；PoC为原文解码脚本的整理，未在仓库执行；CTF题无受影响版本。
url: /docs/ctf/reverse/ctf-reverse-wamp-custom-audio-codec-rle-decode/
draft: false
kb_aliases:
- Wamp Audio Format 逆向
- 自定义音频编码逆向
- float32 RLE 解码还原 WAV
- PCM16 归一化 32767
- tinywav 编码器逆向
---

## 一句话结论

CTF 给出自定义 `.wamp` 音频文件与 `wamp` 编码器二进制时，可在逆向中还原编码流程：tinywav 读取 PCM16 WAV，每 1000 个采样把 `int16/32767` 归一化为 float32（2000 字节→4000 字节），再做双字节 RLE（`[长度, 值]`，单段最多 255，满 255 先写 `FF <值>`），每块 RLE 结果补齐到 8000 字节写入文件头之后；按逆流程写解码器（RLE 展开→float32→round(f*32767) 转 int16→重拼 44 字节 WAV 头）即可还原原始 WAV 并听出/读出 flag。

## 原理

- 文件结构：编码器先写 44 字节类 WAV 头（`RIFF`/`WAVE`/`fmt `/`data` 等字段，最终大小在收尾函数里回填），随后每个数据块固定 8000 字节。
- 采样转换：读取函数从 WAV `data` 取 2000 字节（1000 个 int16 采样），逐样本 `float(v)/32767.0` 转成 4 字节 float32，得到 4000 字节浮点数组。
- RLE 编码（逆向 sub_555555555410）：输入按字节扫描，输出两字节一组 `[count, value]`；相同字节连续时 count 递增，达到 255 先输出 `FF <value>` 并重新计数；例如大量连续的 `\x00` 会表现为 `FF 00 FF 00 ...`。编码器再用一个填充函数把 RLE 结果补零到 8000 字节（浮点区间 [-1,1] 归一化后 RLE 通常远小于 8000）。
- 解码逆过程：对每个 8000 字节块按 `[count,value]` 展开为 4000 字节 float32；每 4 字节 `unpack('<f')*32767` 四舍五入为 int16（2 字节）；所有块拼接后重建 44 字节 WAV 头（`RIFF` 大小 = 数据长 + 0x24，`data` 大小 = 数据长）。
- 验证方法：用自己录制的小 WAV 跑编码器，动态调试提取 RLE 中间结果与自实现算法对比（原文两段验证均为 True），确认对编码的无误后再解题目文件。

## 触发条件

- 题目提供自定义格式音频文件 + 编码器（或解码器缺失），需要还原可播放音频/隐藏信息。
- 编码器可动态调试（IDA 设置 Debugger 参数：`input.wav output.wamp`），WAV 头可识别（tinywav）。
- 编码是确定性、无损/近无损变换（归一化 + RLE），可逆。

## 利用步骤

1. 识别输入输出：`./wamp input.wav output.wamp`；编码器用 tinywav 读写 WAV，输出自定义头 + 数据块。
2. 逆向主循环：每 1000 采样一组 → 归一化 float32 → RLE → 补零到 8000 字节写出。
3. 动态调试确认中间结果：提取 RLE 输出与写入文件的数据，和自实现编码脚本对照验证（先测第一段，再直接对照输出文件偏移）。
4. 实现解码：按块 RLE 展开（注意 255 分块与补零），float32→int16，拼接并重建 WAV 头。
5. 打开还原的 WAV（或做频谱/语音识别）得到 flag。

## PoC

```python
import struct

with open("flag.wamp", "rb") as f:
    data = f.read()

wav_bytes = b""
for i in range(0x2c, len(data), 8000):          # 44 字节头之后每块 8000 字节
    new_data = []
    for k in range(i, i + 8000, 2):             # 双字节 RLE：[count, value]
        new_data.extend(data[k] * [data[k + 1]])
    new_bytes = b""
    for j in range(0, 4000, 4):                 # float32 -> int16
        new_bytes += struct.pack("<h", round(struct.unpack("<f", bytes(new_data[j:j+4]))[0] * 32767))
    wav_bytes += new_bytes

wav_bytes = data[:4] + struct.pack("<I", len(wav_bytes) + 0x24) + data[8:0x28] \
            + struct.pack("<I", len(wav_bytes)) + wav_bytes
with open("flag.wav", "wb") as f:
    f.write(wav_bytes)
```

说明：原文在本地完整还原出可播放 WAV 并得到 flag；PoC 未在本仓库环境执行。解码时若某段展开超过 4000 字节（补零或跨块），按原文经验直接截取前 4000 字节。

## 变体与关联

- RLE 变体：不同题目的 run 上限/分块标记不同（255 截断、`FF` 转义、块大小对齐），需按编码器常量确认。
- 采样格式变体：PCM16 之外可能是 PCM32/float WAV（tinywav 会按 `bits per sample` 分支），归一化除数与类型随之变化。
- 验证思路可复用于任意「编码器在手、解码器缺失」的自定义格式（图像/音频/存档）：先复刻编码器并逐字节对齐，再写逆变换。
- 关联：[[ctf-misc-wav-manchester-encoding-waveform-extraction]]、[[ctf-forensics-audio-per-char-single-frequency-fft]]（WAV 波形/频域隐藏信息提取，与本卡「格式逆向」互补）。

## 检测与防御

- 本题为逆向题型，不涉及目标系统漏洞。出题/防护视角：自定义编码只提高逆向成本，确定性编码器与充足样本可被逐段对齐还原；涉密数据不要仅依赖私有格式混淆。
- 分析侧要点：动态调试参数设置（IDA Debugger 的 parameters）、小块样本验证、逐字节 diff 中间结果。
