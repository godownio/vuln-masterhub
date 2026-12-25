---
id: ctf-forensics-pixel-rgb-byte-stream-zip-binary-image-hanxin
title: 逐像素 RGB 原始值拼接还原 ZIP，二值图黑1白0比特流还原汉信码图片
type: scenario
domain: ctf
path: ctf/forensics
technique: pixel-rgb-byte-stream-zip-binary-image-barcode
tags:
- ctf
- forensics
- stego
- image
- pixel
- zip
- barcode
- hanxin
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1056
  verified_at: '2026-12-10T23:12:39+08:00'
  notes: 已对照原文与全部49张图核对：mypixel题逐像素RGB原始值拼接输出以PK开头还原ZIP得output.png二值图，黑1白0逐像素转比特流4bit一组转hex还原汉信码PNG，在线扫码得 flag；原理、步骤与PoC一致，未在本机复跑
url: /docs/ctf/forensics/ctf-forensics-pixel-rgb-byte-stream-zip-binary-image-hanxin/
draft: false
kb_aliases:
- RGB 原始值隐写
- 像素值转字节流
- 二值图比特流
- 汉信码
- Hanxin Code
- 噪点图 ZIP
---

## 一句话结论

彩色噪点图若把每个像素的 R/G/B 通道值当作原始字节按行序拼接，可直接还原出内嵌文件（开头出现 `PK\x03\x04` 即为 ZIP）；解压得到一张二值图后，再按"黑=1、白=0"（或反之）逐像素转比特流，以 4 bit 一组转十六进制写入文件、还原 PNG 图片（本题为汉信码），扫码即可得 flag。

## 原理

- 图像像素的通道值是 0-255 的字节，按固定扫描顺序（逐行、R→G→B）拼接即是一条任意字节流，不经过 LSB 也能承载完整文件；随机噪点外观正是因为内容本身是压缩/加密数据。
- 判断字节序与位序的捷径是已知文件头：拼出的字节流以 `PK` 开头即为 ZIP，二值图比特流按 4 bit 一组得到 `89504e47` 即为 PNG；两种位序（黑=1/白=0 与黑=0/白=1）各试一次即可确定。
- 汉信码（Hanxin Code）是国产二维条码，在线扫码器可直接识别二值图；把比特流还原成 PNG 后扫码比人工读位图更可靠。

## 触发条件

- 图像呈随机彩色噪点、尺寸不大但文件体积与内容不匹配（无损格式如 BMP/PNG）。
- StegSolve 勾选全部 RGB 通道或按通道查看时出现可读结构/文件头。
- 二值图出现明显的条码/二维码结构。

## 利用步骤

1. 用 PIL 逐像素读取 `(r,g,b)`，按行序把三通道值依次追加为字节，写入文件。
2. 检查输出头部：`PK\x03\x04` → 按 ZIP 打开，解出下一层（如二值图）。
3. 二值图逐像素转比特：黑=1 白=0（若头部不是 `89504e47` 则反转位序）。
4. 比特流按 4 bit 转十六进制、写入 `.png` 或用图像库按位重建，得到条码图。
5. 在线/本地汉信码扫码器识别，读取 flag。

## PoC

```python
from PIL import Image
# 第一层：RGB 原始值 -> 字节流 -> ZIP
img = Image.open("attachment.bmp"); px = img.load(); w, h = img.size
data = bytearray()
for y in range(h):
    for x in range(w):
        r, g, b = px[x, y][:3]
        data += bytes((r, g, b))
open("1.zip", "wb").write(data)          # 头部 PK 即 ZIP

# 第二层：二值图 -> 比特 -> 十六进制 -> PNG(汉信码)
import numpy as np
bw = Image.open("output.png").convert("1")
# mode "1" 下 numpy 为 bool：黑=False、白=True；本题黑=1、白=0
bits = "".join("1" if not p else "0" for row in np.array(bw) for p in row)
bits += "0" * (-len(bits) % 4)
open("out.txt", "w").write("".join(hex(int(bits[i:i+4], 2))[2:] for i in range(0, len(bits), 4)))
```

## 变体与关联

- 通道选择变体：仅 R/B 通道、单通道模运算、位平面（bitplane）、LSB 等；识别思路同为"像素值承载比特/字节"。
- 关联：[[ctf-forensics-pixel-rb-channel-utf16-codepoint]]、[[ctf-forensics-image-r-channel-mod10-mlp-decode]]、[[ctf-misc-png-bitplane-zip-base85-shellcode-c2]]、[[ctf-forensics-aztec-barcode-password-appended-image-carve-png-ihdr-height-fix]]。
- 边界：有损格式（JPEG）会破坏原始值；需确认图像未被缩放或二次压缩。

## 检测与防御

- 检测：噪点图 + 体积异常；binwalk/foremost 可发现拼接字节流中的文件头。
- 防御：CTF 场景按上述流程提取；真实场景对图片做重编码/压缩可破坏此类原始值隐写。
