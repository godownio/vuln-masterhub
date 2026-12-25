---
id: ctf-forensics-coordinate-points-replot-qr-image
title: 坐标文本重绘点阵图：gnuplot 或 PIL 按 (x,y) 逐点画白恢复二维码/flag 图
type: scenario
domain: ctf
path: ctf/forensics
technique: coordinate-pairs-to-pixel-plot-qr-recovery
tags:
- ctf
- forensics
- image
- qr
- gnuplot
- pillow
- coordinate
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1081
  verified_at: '2026-12-12T15:37:34+08:00'
  notes: 已对照原文与img 23/24/43核对；gnuplot散点出二维码与PIL逐点画图两条路线均与原文一致
url: /docs/ctf/forensics/ctf-forensics-coordinate-points-replot-qr-image/
draft: false
kb_aliases:
- 坐标画图
- hint.txt 坐标重绘
- gnuplot plot 坐标
- PIL putpixel 二维码
- 内存取证坐标文本
---

## 一句话结论

取证题常把图像“拆成坐标点”存放：文本每行是 `x y` 坐标，空白画布上把这些点涂白即可还原出二维码或图案——坐标量大时用 `gnuplot> plot '<file>'` 直接出图，坐标少或需要固定画布时用 PIL `putpixel` 按 `(x,y)` 逐点绘制，再扫码/读图得到 flag 或下一层密钥。

## 原理

- **点阵即图像**：二值图案（二维码、文字、logo）可无损表示为“所有黑/白像素的坐标集合”；出题人把像素坐标按行写成文本，坐标顺序与画布尺寸决定重建方法。
- **gnuplot 的适用场景**：`plot 'hint.txt'` 把每行当 `(x,y)` 散点画在自动缩放的坐标系里，点足够密时直接呈现二维码形态；适合坐标已按矩阵排布、不需要精确画布尺寸的情况。
- **PIL 的适用场景**：已知画布尺寸（如 350×350）与底色（黑），用 `Image.new("RGB",(w,h),(0,0,0))` 建画布，逐行 `putpixel((x,y),(255,255,255))` 点亮坐标，最后 `save` 成 PNG；像素坐标一一对应，重建最精确。
- **二维码可直接识别**：还原出的图若有定位角（三个回字形）与静区，用扫码工具（微信/ZXing/QRazyBox）即可读出内容；即使点阵有噪声，二维码纠错也能容忍。
- **为什么成立**：坐标文本与图像是等价信息的不同表示，重建只依赖“画布尺寸 + 坐标语义（黑点或白点）”，不依赖原图文件。

## 触发条件

- 取证/取证题拿到纯文本，内容为大量两列数字（可能来自内存 dump 的 hint.txt、压缩包内文本、聊天记录）。
- 能确定坐标含义（前景点/背景点）与画布尺寸（题目提示、坐标最大值、二维码版本尺寸）。
- 有 gnuplot、Python+Pillow 或 CyberChef/在线绘图工具。

## 利用步骤

1. 查看文本前几行，确认是 `x y` 两列整数；统计最大 x/y 估计画布尺寸（二维码常见 21×21 起步，按模块放大后可能到数百像素）。
2. 快速路线：`gnuplot` 中执行 `plot '<hint.txt>'`，观察散点是否呈现二维码/图案；必要时 `set size square`、调整点大小。
3. 精确路线：用 PIL 建黑底画布，逐点 `putpixel((x,y),(255,255,255))`，保存 PNG。
4. 用扫码工具读取二维码内容；若不是二维码而是文字图案，直接放大辨认。
5. 把读出的内容（key/坐标/口令）接回题目后续步骤（如维吉尼亚解密、解压）。

## PoC

```python
from PIL import Image

im = Image.new("RGB", (350, 350), (0, 0, 0))
with open("flag.txt") as f:
    for line in f.read().splitlines():
        x, y = map(int, line.split())
        im.putpixel((x, y), (255, 255, 255))
im.save("flag.png")
```

```text
gnuplot> set size square
gnuplot> plot 'hint.txt'
# 点阵呈二维码形态后扫码读取内容
```

## 变体与关联

- 坐标语义变体：用坐标表示黑点/白点、或只给前景点；画布底色相应取反即可。
- 尺寸未知：可用坐标最大值 + 边距估计，或对二维码按 21/25/29… 版本尺寸放大倍数穷举。
- 输出形式变体：也可生成 SVG/PNG 后交给 zbar/ZXing 批量识别。
- 关联：[[ctf-forensics-perspective-warped-qr-angle-scan]]（已变形二维码的扫描）、[[ctf-forensics-png-ihdr-width-height-crc32-brute-force]]（图像尺寸字段修复）、[[ctf-forensics-multilayer-png-wav-spectrogram-maze-stego]]（多层隐写还原）。
- 边界：坐标有缺失/错位、画布尺寸或坐标原点判断错误时重绘图会失真，需要按二维码定位角校正。

## 检测与防御

- 取证侧：坐标文本是图像的等价表示，不要因“不是图片”而跳过；先画图再解码。
- 防御侧：该手法属于 CTF 数据表示技巧；现实中敏感图像拆散存放并不能提供保密性，应使用加密而非编码。
- 检测特征：文本中大量成对整数、取值范围与画布尺寸一致；gnuplot/PIL 绘图脚本痕迹。
