---
id: ctf-forensics-video-corpus-fixed-frame-pixel-row-byte
title: 视频语料逐文件固定帧像素行取字节：八个像素阈值判位，按文件序号拼出 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: video-corpus-fixed-frame-pixel-row-bit-byte
tags:
- ctf
- forensics
- video
- stego
- pixel
- opencv
- bit-extraction
- misc
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1144
  verified_at: '2026-12-13T10:43:30+08:00'
  notes: 已对照原文核对：1 fps 抽帧取每集第 5 帧、第 0 行 x=32..39 八像素阈值(>=10,10,10)判位、按视频序号 90 字节拼 flag、fhl 数组未参与解法均属实；原文未展示最终 flag 全文，confidence medium 合理；无比赛名与 source 字段
url: /docs/ctf/forensics/ctf-forensics-video-corpus-fixed-frame-pixel-row-byte/
draft: false
kb_aliases:
- 多视频每集一个字节
- 固定帧像素位隐写
- OpenCV 抽帧 getpixel 取位
- 视频集合像素行拼 flag
- 行 0 像素阈值解码
- 90 个视频拼字节
---

## 一句话结论

当线索指向一组视频（数量与 flag 长度一致，如 90 个），且每集画面在固定位置出现“点阵”图案时，可以按 1 fps 抽帧后固定取每集第 5 张（第 5 秒）帧，读取第 0 行像素 `x=32..39` 共 8 个点：亮度 ≥ (10,10,10) 记为 1、否则为 0，8 位拼成一个 ASCII 字节，按视频文件序号把 90 个字节拼起来即得 flag。

## 原理

- **视频帧可承载任意比特**：每一帧都是像素矩阵，把 8 个像素的黑/白状态映射为 8 bit，即可在每集视频里藏一个字节；本案例中白点/黑底对比明显，阈值 `≥(10,10,10)` 足以判 1（纯黑背景的 RGB 值接近 0）。
- **“每集一个字节”的分布**：flag 有 90 字节，正好对应 90 个视频；每个视频只看第 5 秒（1 fps 抽帧后的第 5 张）——这一帧的固定像素行是数据位，其他帧/位置是干扰或动画。
- **为什么不是摩尔斯**：画面里的 `.-` 形点划长短不一致，人工按摩尔斯解不出；按像素比特读反而直接得到可打印 ASCII（首字节解出 `f`，随后“像 01 数据自增”，验证了字节流思路）。
- **索引与顺序**：按视频下载/文件名序号（pic0…pic89）拼接；题目给出的 JSON 索引中的 7 位十六进制数组（`fhl`）在最终解法中未被使用，作者推测其可能与位置/帧号有关但未证实，解题以实际像素结果为准。
- **抽帧采样**：用 OpenCV 按帧计数取 `count % 1 == 0` 保存为 001.jpg…；确保采样点（第 5 帧）稳定落在同一画面，避免视频编码导致的帧序漂移。

## 触发条件

- 拿到一组视频文件（数量与 flag 字节数一致或有明确索引），画面中有规律的点阵/亮点图案。
- 视频可正常解码（cv2/ffmpeg），像素位置与阈值可通过抽样确定。
- 有提示指向固定帧/固定行/固定列（或通过逐帧对比发现唯一变化区域）。
- 仅用于竞赛/授权分析。

## 利用步骤

1. 收集全部视频，按序号命名/排序；用 `cv2.VideoCapture` 逐个按 1 fps（或每帧）抽帧保存，确认目标帧（本例为每集第 5 张）。
2. 抽样对比不同视频/不同帧，定位唯一携带数据的区域（本例为第 0 行、x=32..39 的 8 个点）。
3. 确定判定阈值：读取像素 RGB，背景近黑、数据点为亮白；以 `>= (10,10,10)` 或自适应阈值判 1。
4. 对每个视频的固定帧按位拼字节：高位在前，`int(''.join(bits), 2)` 转字节。
5. 按视频序号拼接所有字节，得到 flag；若出现乱码，检查帧偏移、位序（MSB/LSB）、阈值或索引顺序。
6. 记录 JSON 线索（若有）与最终解码参数，便于复核。

## PoC

```python
import cv2, os
from PIL import Image

# 1) 抽帧：每个视频每秒一帧
def extract(video_path, dst, index=1):
    cap = cv2.VideoCapture(video_path)
    n = 0
    while True:
        ok, frame = cap.read()
        if not ok:
            break
        if n % 1 == 0:
            cv2.imwrite(f"{dst}/{index:03d}.jpg", frame)
            index += 1
        n += 1
    cap.release()

# 2) 对每个视频的第 5 帧，读第 0 行 x=32..39 的 8 个像素，阈值判位拼字节
m = b""
for i in range(90):
    img = Image.open(f"./pic/pic{i}/005.jpg")
    bits = ['0'] * 8
    for x in range(32, 32 + 8):
        if img.getpixel((x, 0)) >= (10, 10, 10):
            bits[x - 32] = '1'
    m += int(''.join(bits), 2).to_bytes(1, 'big')
print(m)   # b'flag{...}'
```

关键等价写法：`m += int.to_bytes(int(''.join(bits), 2), 1, 'big')`；原文首字节解出 `f` 后按同一逻辑跑完 90 集得到完整 flag。

## 变体与关联

- **逐帧 8×8 块位图隐写**：每位控制一个像素块并异或 0xAA，见 [[ctf-forensics-video-8x8-block-bitmap-stego-xor-aa]]；GIF 帧像素位流打包 ZIP 见 [[ctf-misc-gif-frame-pixel-bitstream-zip]]。
- **海量视频语料检索**：不固定位置、靠 OCR/VLM 扫画面找 flag 的做法见 [[ctf-forensics-video-corpus-frame-ocr-vlm-flag-search]]。
- **图片像素位隐写同族**：PNG 低位平面见 [[ctf-misc-png-16bit-low8-hidden-bitplane]]；图像网格子采样见 [[ctf-misc-image-grid-pixel-subsample-reconstruct-hidden-image]]。
- **边界**：视频经过二次压缩/缩放会破坏固定像素位；若帧率不是 1 fps 或起始偏移不同，需要按实际帧号重采样；点位不在行 0 时需先做差分定位。

## 检测与防御

- **CTF 侧**：拿到视频语料先做帧差分/通道统计找稳定隐藏区；确认每集字节数与 flag 长度匹配；注意位序与阈值。
- **真实场景**：视频隐写同样可用于隐蔽传输，检测上关注画面对比度异常区域、帧间固定噪声与非常规帧内容；防御上按业务需要对媒体做转码/重采样即可破坏像素级隐写。
