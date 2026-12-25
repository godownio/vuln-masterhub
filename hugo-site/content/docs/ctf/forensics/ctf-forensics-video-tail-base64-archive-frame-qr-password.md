---
id: ctf-forensics-video-tail-base64-archive-frame-qr-password
title: 视频尾部 base64 藏加密压缩包 + 抽帧二维码拼接口令
type: scenario
domain: ctf
path: ctf/forensics
technique: video-tail-base64-archive-frame-qr-password
tags:
- ctf
- forensics
- stego
- video
- base64
- qr-code
- archive
- password
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1255
  verified_at: '2026-12-14T15:13:58+08:00'
  notes: 已对照原文与图01-09核对：视频尾部 base64 文本解码为 hex 后为 Rar! 压缩包（aaaaaa.rar/flag.txt），抽帧后各帧二维码依次扫码得口令 <口令>，解压得 flag；与原文流程一致。原文未标注组件版本，未设置 affected_versions。
url: /docs/ctf/forensics/ctf-forensics-video-tail-base64-archive-frame-qr-password/
draft: false
kb_aliases:
- 视频尾部 base64
- 抽帧二维码
- 视频隐写压缩包
- 二维码拼接密码
- 帧二维码口令
- 视频尾附加数据
---

## 一句话结论

视频文件尾部可以追加任意数据：把一段 base64 文本从视频末尾取出，解码成十六进制再还原为加密压缩包；压缩包口令则分散在视频的若干帧里——抽帧后逐帧扫二维码，把各帧二维码内容按顺序拼接即得口令，解压拿到 flag。

## 原理

- **视频容器的附加数据**：MP4 等容器按 box 结构解析，播放器只读到最后一个有效 box；在文件末尾追加的字节不会被播放，但会原样保留在文件中。题目把加密压缩包的 base64 文本直接附加在视频尾部。
- **两层编码**：尾部文本先 base64 解码得到十六进制字符串，再按 hex 还原为二进制，文件头（如 `Rar!`/`PK`）确认是压缩包；也可能直接是 base64 后的压缩包，需按魔数判断。
- **帧内二维码**：视频画面在特定时间点显示二维码，单帧二维码只承载口令的一部分；用抽帧工具按固定间隔导出帧，筛出含二维码的帧，逐帧扫码并按帧序拼接，得到完整口令。
- **为什么有效**：容器层与画面层是两个独立的隐蔽信道——尾部附加数据不进入解码器，帧内二维码不影响正常播放；分析者需要同时检查文件尾与画面内容。
- **边界**：视频被转码/压缩会破坏尾部数据与帧内二维码；二维码帧可能只出现很短时间，抽帧间隔过大会漏帧；二维码可能被旋转、缩放、遮挡，需要图像预处理。

## 触发条件

- 附件为视频文件，且文件大小与时长/码率不符（尾部有附加数据）。
- 存在需要口令的压缩包（或提示“口令在视频里”）。
- 视频画面中周期性出现二维码/条形码，或需要逐帧检查。
- 有抽帧工具（ffmpeg/Premiere）与扫码工具（zbarimg/pyzbar/手机）。

## 利用步骤

1. 检查文件尾：`binwalk`、`strings`、十六进制查看器定位 base64 文本或文件魔数；也可用 `tail -c` 提取尾部。
2. base64 解码，观察结果是 hex 还是二进制；hex 则 `xxd -r -p` 还原，按 `Rar!`/`PK\x03\x04` 等魔数确认压缩包类型。
3. 抽帧：`ffmpeg -i video.mp4 -vf fps=1 frames/%04d.png`（或按题目提示的间隔），也可用剪辑软件逐帧导出。
4. 逐帧扫码：`zbarimg frames/*.png` 或 pyzbar 批量识别；记录每帧二维码内容与帧序。
5. 按帧序拼接二维码内容得到口令；若单帧二维码不完整，尝试相邻帧、放大/二值化/旋转后再扫。
6. 用口令解压压缩包，读取 flag；若压缩包是 RAR5/特殊压缩方法，换 7-Zip/最新 unrar。

## PoC

```bash
# 1) 定位视频尾部附加数据（base64 文本）
binwalk video.mp4
strings -a video.mp4 | tail -n 20
tail -c 2000 video.mp4 > tail.txt

# 2) base64 -> hex -> 压缩包
base64 -d tail.txt > tail.hex
xxd -r -p tail.hex archive.rar   # 按实际魔数调整
file archive.rar

# 3) 抽帧并扫码
ffmpeg -i video.mp4 -vf fps=1 frames/%04d.png
for f in frames/*.png; do zbarimg -q "$f"; done

# 4) 拼接二维码内容后解压
unrar x archive.rar
```

## 变体与关联

- 变体：尾部数据可能是 base64→zip、base64→图片、直接二进制；用 `binwalk`/魔数识别。
- 变体：二维码可能分布在音频波形（频谱图）、视频帧 LSB、字幕轨；先做容器/轨道分析。
- 变体：口令可能是二维码内容的哈希/截断，按题目提示变换。
- 关联：[[ctf-forensics-hex-png-stream-qr-chain-base64]]（QR 码链与 base64）、[[ctf-forensics-raw-pcm-spectrogram-morse-base32-rar]]（音频频谱隐写 + 压缩包）、[[ctf-misc-png-trailing-data-lcg-xor-base62]]（文件尾附加数据）。
- 边界：转码会破坏尾部与帧二维码；抽帧间隔需覆盖二维码显示时长。

## 检测与防御

- 该卡为 CTF 隐写/取证手法；现实中视频转码、平台二次压缩会破坏尾部附加数据与帧内隐写。
- 检测思路：文件大小与容器 box 长度不一致、尾部存在 base64/压缩包魔数；画面中出现周期性二维码。
- 防御：对上传视频统一转码/重封装，剥离尾部附加数据与非标准轨道。
