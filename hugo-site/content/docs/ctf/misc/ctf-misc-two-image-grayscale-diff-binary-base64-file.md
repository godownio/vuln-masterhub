---
id: ctf-misc-two-image-grayscale-diff-binary-base64-file
title: 两张同尺寸图片逐像素灰度差编码比特：非白像素取差拼接，8 位组转 ASCII → base64 解码还原文件，修好被改的文件头后是二维码
type: scenario
domain: ctf
path: ctf/misc
technique: two-image-grayscale-difference-binary-file-recovery
tags:
- ctf
- misc
- stego
- image
- pil
- pixel-diff
- base64
- file-header
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T10:59:50+08:00'
  notes: 已对照原文核对；图 05 为两图比对的字符差异（FLAG{THIS_IS_NOT...），PIL 脚本与原文逐行一致（data!=255 or data2!=255 取值、8位转chr、补=后 base64 解码），并如实保留「解出图片文件头被改、修复后为二维码」；dedup 与 ctf-forensics-two-tone-gray-128-129-binary(0.8981) 差异理由成立；非组件类无版本字段。
url: /docs/ctf/misc/ctf-misc-two-image-grayscale-diff-binary-base64-file/
draft: false
kb_aliases:
- 两图灰度差隐写
- 像素差隐写
- PIL 比较两张图片
- 差值二进制转 base64
- Different P
- 双图对比隐写
---

## 一句话结论

给两张「看起来一样」的同尺寸图片，用 PIL 转灰度后逐像素比较：对任一像素不是纯白（255）的位置取 `data - data2` 的差值（0/1）拼成字符串，每 8 位一组转 ASCII 得到一段 base64 文本，`base64.b64decode` 还原出下一层文件；原文解出的图片文件头被改坏，按十六进制把 PNG 文件头改回后是二维码，扫码得 flag。

## 原理

- **同尺寸双图差隐写**：两图除少量像素外完全相同，隐藏信息编码在差异像素上（差值为 0 或 1，即 1 bit/像素）。
- 脚本以 255（白）为背景：`if data != 255 or data2 != 255` 才采集 `str(data - data2)`——得到由字符 '0'/'1' 组成的比特串。
- 每 8 位按二进制转十进制 `chr` → ASCII 字符串，长度补齐到 4 的倍数后 `base64.b64decode` → 得文件字节（本例是图片）。
- 题目提示「PIL 是个好东西」「Different_P」；先试盲水印无效，用 Beyond Compare 对比可见字符区域有差异，才想到逐像素灰度差。
- 解出文件打不开是因为**文件头被改**：看十六进制把开头魔数修正（PNG 应为 `89 50 4E 47 0D 0A 1A 0A`）后图片正常，内容为二维码。

## 触发条件

- 拿到两张同尺寸、肉眼几乎无差的图片（题名/提示暗示「比较」「different」）。
- 两图差异是离散的 ±1 灰度，构成比特流。

## 利用步骤

1. 用 Beyond Compare 等比对比两图，发现文本/局部区域有差别，判断为像素级隐写。
2. 用 PIL 转灰度，双层循环比较每个像素，收集差值位串。
3. 每 8 位 `int(word,2)` → `chr` 拼成字符串；补齐 `=` 后 `base64.b64decode` 写出文件。
4. `xxd`/十六进制看文件头，修复被改的魔数；打开修正后的图片（二维码）→ 扫码得 flag。

## PoC

```python
from PIL import Image
import base64

im = Image.open("f1.png").convert("L")
im2 = Image.open("f2.png").convert("L")
width, height = im.size
dd, flag1 = "", ""
for x in range(width):
    for y in range(height):
        data = im.getpixel((x, y))
        data2 = im2.getpixel((x, y))
        if data != 255 or data2 != 255:
            dd += str(data - data2)          # 0/1 位串
for i in range(len(dd) // 8):
    word = int(dd[i*8:(i+1)*8], 2)
    flag1 += chr(word)
missing_padding = 4 - len(flag1) % 4
if missing_padding:
    flag1 += "=" * missing_padding
open("flag.png", "wb").write(base64.b64decode(flag1))
# 打开 flag.png 前先修文件头（如 PNG 89 50 4E 47 0D 0A 1A 0A），再扫码
```

## 变体与关联

- 变体：差值符号/顺序反了可试 `data2 - data` 或取绝对值；背景不是白时按实际底色调阈值；也可先试盲水印/通道分离再回到像素差。
- 关联：[[ctf-forensics-two-tone-gray-128-129-binary]]（双色灰度 128/129 编码比特，载体不同）；图片隐写族参见 ctf/forensics 下 stego 卡。
- 边界：两图若经过有损压缩（JPEG）会引入噪声，差值不再是干净的 0/1。

## 检测与防御

- （CTF 型）发现同尺寸双图时优先尝试逐像素差/通道差；
- 防御视角：这种像素级微差对重编码/缩放敏感；检测图片上传对中同名不同像素的比对异常。
