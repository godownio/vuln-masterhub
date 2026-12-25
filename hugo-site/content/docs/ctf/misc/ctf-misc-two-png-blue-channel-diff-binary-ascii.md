---
id: ctf-misc-two-png-blue-channel-diff-binary-ascii
title: 一个文件内追加两张同尺寸 PNG：foremost 分离后逐像素对比，取差异像素的第二图蓝色通道 0/1，8 位一组转 ASCII
type: scenario
domain: ctf
path: ctf/misc
technique: two-appended-png-blue-channel-diff-bit-ascii
tags:
- ctf
- misc
- stego
- png
- pixel-diff
- blue-channel
- binwalk
- foremost
- ascii
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1427
  verified_at: '2026-12-20T14:30:09+08:00'
  notes: 已对照原文与图22/23/24核对：binwalk 显示 0x0 与 0x35FABD 两个 2000×2661 PNG 头，foremost 分离出 00000000.png/00006909.png，compare 对比；原文脚本取差异像素的第二图蓝色通道 im2[x,y][2] 作 0/1 位、每 8 位 chr，末尾手动补 '}'，与卡片一致。dedup_review 核对成立：既有双图灰度差卡是转灰度取差值后 base64 还原文件，本卡为同文件追加 PNG 分离、取蓝通道 0/1 直接转 ASCII，非同一链。卡片未含题目名/flag 值；domain=ctf 与 path=ctf/misc 一致；原文无组件版本；非 DoS。
url: /docs/ctf/misc/ctf-misc-two-png-blue-channel-diff-binary-ascii/
draft: false
kb_aliases:
- 双图对比隐写
- 双图对比差异比特
- 蓝色通道差异比特
- binwalk 两张 PNG
- compare 找像素差异
- 差异像素 8 位 ASCII
---

## 一句话结论

一个 PNG 文件里实际叠了两张同尺寸 PNG（第二张接在第一张之后）：`binwalk` 能看到两个 `PNG image` 头，`foremost` 分出两张图；`compare` 或 PIL 逐像素比对后，只有隐藏信息的像素在两图间不同，取这些差异像素在第二图的蓝色通道值（0 或 1）作为 1 bit，按行优先每 8 位 `chr` 成字符即为 flag。

## 原理

- **文件内叠图**：在 PNG 的 `IEND` 之后追加第二个完整 PNG，`binwalk image.png` 显示 `0x0 PNG image 2000x2661 ...` 与 `0x35FABD PNG image 2000x2661 ...` 两段 PNG 头（中间还有 `Zlib compressed data`）；`foremost` 按魔术字节分出 `00000000.png` 与 `00006909.png`。
- **差异像素承载 1 bit**：两图肉眼几乎一致（题面「两条孪生鲸鱼长得一模一样…尾巴上有一小块胎记」），隐藏数据只改动少量像素；`compare a.png b.png diff.png`（ImageMagick）可直接标出差异区（原文在左下角）。
- **取比特**：PIL 遍历全部像素，`im1[x,y] != im2[x,y]` 时取第二图对应像素的蓝色通道 `im2[x,y][2]`（被改造成 0 或 1 的 B 值）作为一位二进制，按行优先拼 8 位 `chr(int(bits,2))`。
- **对齐/收尾细节**：原文脚本在「追加比特前」判断 `i==8`，最后一组比特没有后续像素触发输出，故末尾手动 `s=s+'}'` 补上（或脚本末尾手动 flush 残余位）。

## 触发条件

- 题目给一张「看似普通」的 PNG，提示两张图/不一样/找不同；`binwalk` 或文件大小异常提示叠了第二张图。
- 两张图同尺寸，且差异像素的某一通道值编码 0/1 比特。

## 利用步骤

1. `binwalk image.png`：确认存在两个 PNG 头；`foremost image.png` 分离出 `00000000.png`、`00006909.png`。
2. `compare 00000000.png 00006909.png out.png` 粗略定位差异（或在 PIL 里统计差异像素坐标）。
3. Python 逐像素比对：对 `im1[x,y] != im2[x,y]` 的像素取 `im2[x,y][2]`（蓝色通道 0/1）累加为 bit 串，每 8 位 `chr` 还原 ASCII；注意最后一组比特需手动 flush。
4. 拼出 flag，按题目格式提交。

## PoC

```python
# python2（原文风格）；python3 可用 PIL.Image 与 bytes 版
from PIL import Image
img1 = Image.open("00000000.png"); im1 = img1.load()
img2 = Image.open("00006909.png"); im2 = img2.load()
bits, s = '', ''
for y in range(img1.size[1]):
    for x in range(img1.size[0]):
        if im1[x, y] != im2[x, y]:
            bits += str(im2[x, y][2])          # 蓝色通道值 0/1
            if len(bits) == 8:
                s += chr(int(bits, 2)); bits = ''
if bits:                                    # 原文脚本漏 flush，靠手动补 '}'
    s += chr(int(bits.ljust(8, '0'), 2))
print(s)
```

```bash
# 前置分离与粗定位
binwalk image.png
foremost image.png
compare output/png/00000000.png output/png/00006909.png out.png
```

## 变体与关联

- 关联：[[ctf-misc-two-image-grayscale-diff-binary-base64-file]]（同为「两张同尺寸图逐像素差异编码比特 → 8 位 ASCII」，但该卡是转灰度后取非白像素的 `data-data2` 差值、解出 base64 再还原文件；本卡是不转灰度直接取差异像素第二图的蓝色通道 0/1，且两图来自同一文件内追加 PNG 的分离）。
- 变体：差异可落在任意通道（R/G/B/Alpha）或整像素差值；也可用像素 RGB 差值直接当字节（见关联卡）。
- 变体：两图来源还包括幻影坦克（alpha 混合）、棋盘格、LSB 对比等，见 [[ctf-forensics-mirage-tank-alpha-two-image-checkerboard]]。
- 边界：若图片被重编码/压缩，追加的第二张图会丢失；两图尺寸不同需裁剪对齐。

## 检测与防御

- 检测：`binwalk` 查多 PNG 头；`foremost` 分离；像素比对找差异。
- 防御（发布侧）：发布前重编码并检查尾部附加数据。
