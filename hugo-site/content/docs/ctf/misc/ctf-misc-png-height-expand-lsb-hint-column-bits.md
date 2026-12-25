---
id: ctf-misc-png-height-expand-lsb-hint-column-bits
title: PNG 隐写：LSB 读出“拉长图片”提示 → 改 IHDR 高度露出底部黑白行 → 按列 7 bit 拼 ASCII 得 flag
type: scenario
domain: ctf
path: ctf/misc
technique: png-height-expand-lsb-hint-column-bits
tags:
- ctf
- misc
- stego
- png
- ihdr
- lsb
- pixel
- ascii
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T00:48:19+08:00'
  notes: 已对照原文与截图核对：LSB 读出 Make Me Tall 提示、扩大 PNG 高度后下方黑白块按列 7 bit 拼字符、c1..c7 位串与脚本、flag 输出均与原文一致；PoC 文件名为泛化命名，CRC 修复脚本为按结构补充且卡内已注明未在原文执行；未复跑。
url: /docs/ctf/misc/ctf-misc-png-height-expand-lsb-hint-column-bits/
draft: false
kb_aliases:
- Make Me Tall
- PNG 拉高 露出隐藏行
- PNG 高度 隐写
- LSB 提示 调整尺寸
- 黑白块 按列 7 bit ASCII
- PNG 尺寸 扩展 隐写
---

## 一句话结论

PNG 像素最低位（LSB）里读出「拉长/加高」一类提示（原文为 `Make Me Tall`）时，说明隐藏内容在原始 IHDR 声明高度之外：把 PNG 的 height 改大（必要时重算 IHDR CRC），解码器会把被裁掉的底部像素行也解出来，露出一片黑白两色方块；按列读取 7 行黑白（黑=1、白=0）拼成 7 位二进制即还原 flag 的每个字符（原文 20 列 × 7 行 → 20 字符）。

## 原理

- **LSB 提示**：题目把一句英文提示写进图片像素的最低有效位。用 PIL 读每像素 R/G/B 值取 `&1`，按 8 位拼字节即可解出提示（原文解出 `Make Me Tall`，即“把我拉高”）。
- **PNG 结构**：PNG 的 IHDR 块记录 width、height（各 4 字节大端）。解码器按 IHDR 的高度解码 zlib 压缩的 IDAT 扫描线；若 IDAT 中实际像素行数多于声明高度，只要把 height 改大（并补齐文件仍有的数据），解码器就会继续解出原画布之外的额外行——这就是被“裁掉”的隐藏行。
- **隐藏行内容**：扩大高度后打开图片，原图下方出现按列排布的黑、白方块（原文截图为上方粉色底、下方一排黑块带白色缺口、再往下白行）。
- **按列 7 bit ASCII 编码**：这些方块不是按行 8 位编码，而是“每列一个字符”：把黑记 1、白记 0，从上到下共 7 行（c1…c7，c1 为第 1 行），对第 i 列取 `c1[i] c2[i] … c7[i]` 拼成 7 位二进制（最高位在 c1），`chr(int(bits,2))` 即为第 i 个字符；原文宽 20 列即 20 个字符的 flag。必须先按行收集 7 行再按列拼位，直接按行切 8 位会得到乱码。
- **为什么高度是被改小的**：如果原图按完整高度制作，在写入隐藏行后把 height 改回较小值，检查器/查看器只显示上半部分，看起来是一张正常图片；LSB 提示就是留给解题者“把高度改回去”的线索。

## 触发条件

- 题目为 PNG，直接从像素/最低位可读出提示文本，提示涉及调整图片尺寸/高度（如 “tall”“height”“size”）。
- IHDR 的 height 小于 IDAT 实际承载的扫描线数（高度被改小）；或至少存在可被新增高度读出的数据。
- 使用能改 PNG 尺寸/头字段并重算 CRC 的工具或脚本（010 Editor、TweakPNG、Python `struct`+`zlib.crc32`）。
- 隐藏像素有规律可循（黑白块/位平面）；需尝试行序、列序、高低位与 7/8 位切分方式。

## 利用步骤

1. 用 PIL 读 PNG 每像素通道最低位，按 8 位拼字节，得到提示文本（原文得到 `Make Me Tall`）。
2. 按提示增大 PNG 的 IHDR height：用十六进制编辑器/TweakPNG 把 IHDR 中的 height 改大，保存时工具会自动重算 IHDR CRC；若手工改则用 `zlib.crc32(b'IHDR' + ihdr_data)` 重算并把 CRC 写回，否则查看器会报 CRC 错误。
3. 打开修改后的图片，观察原图下方新增的像素行——出现黑白两色方块。
4. 按行读取 7 行：黑=1、白=0，得到 7 个等长位串 c1…c7（原文各 20 位）。
5. 对每一列 i 拼 `c1[i]+…+c7[i]` 转 `int(bits,2)` 取 `chr`，顺序输出 20 个字符即 flag。
6. 原文提示“经过多次尝试”才确定每列 7 位这一编码；若结果不通，试 8 行/列优先/行列互换/黑白反转/低位先行等变体。

## PoC

```python
from PIL import Image

im = Image.open('tall.png').convert('RGB')
w, h = im.size
px = im.load()

# 1) 读 LSB 提示（原文：每张图片最低位有变化，拼起来是一句话）
bits = [str(px[x, y][0] & 1) for y in range(h) for x in range(w)]
s = ''.join(bits)
print(bytes(int(s[i:i + 8], 2) for i in range(0, len(s) // 8 * 8, 8)))   # b'Make Me Tall...'

# 2) 用工具把 IHDR height 改大并重算 CRC；重新打开后按行读出下方 7 行黑白块（黑=1 白=0）
#    每行 20 位（原文结果）：
c1 = '11111111010111101111'
c2 = '11111011111110111111'
c3 = '00001100101010110001'
c4 = '01001010010000001101'
c5 = '11010011011101010111'
c6 = '10011011011010110110'
c7 = '00111001101101111101'

flag = ''
for i in range(20):                       # 每一列 7 位 → 一个 ASCII 字符
    c = c1[i] + c2[i] + c3[i] + c4[i] + c5[i] + c6[i] + c7[i]
    flag += chr(int(c, 2))
print(flag)
```

修改 IHDR 高度并重算 CRC（手工方式）：

```python
import struct, zlib
data = bytearray(open('tall.png', 'rb').read())
# PNG 签名 8 字节后是 IHDR 块：len(4) + 'IHDR'(4) + w(4) + h(4) + ...
off = 8 + 8
w, h = struct.unpack('>II', data[off:off + 8])
new_h = int(input('new height: '))
data[off + 4:off + 8] = struct.pack('>I', new_h)
ihdr = bytes(data[8 + 4:8 + 4 + 4 + 13])         # 'IHDR' + 13 字节数据
crc = zlib.crc32(ihdr) & 0xffffffff
data[8 + 4 + 4 + 13:8 + 4 + 4 + 13 + 4] = struct.pack('>I', crc)
open('tall_fixed.png', 'wb').write(bytes(data))
```

说明：原文未给出改高度的具体工具名，只写“调整 PNG 的尺寸，扩大高度”；上面 CRC 修复脚本为按 PNG 结构补充的最小实现，未在原文执行。PoC 中的 c1…c7 位串为原文脚本贴出的数据。

## 变体与关联

- **同类“文件头尺寸字段篡改”**：JPEG 改 SOF 高度露出被裁下半部分、PPM P6 按像素数重算高度、BMP 重算 biHeight 显示隐藏图像——机制相同（声明尺寸小于实际数据）。
- **提示位置变体**：提示可能在单通道 LSB、RGB 三通道 LSB、低 2 位平面或 alpha 通道；用 StegSolve 遍历位平面/通道。
- **位平面编码变体**：按列 7 bit 只是本题做法；可换按行 8 bit、每像素 1 bit 或 8 个像素拼 1 字节、黑白反转、行列转置，需结合图像尺寸（宽×高与位串长度）判断编码方式。
- **关联**：[[ctf-forensics-jpeg-sof-height-increase-cropped-content]]（JPEG SOF 高度改大恢复被裁内容）、[[ctf-misc-ppm-p6-header-height-tamper-hidden-rows]]（PPM 高度重算）、[[ctf-misc-bmp-header-size-repair]]（BMP 尺寸字段修复）、[[ctf-forensics-png-ihdr-width-height-crc32-brute-force]]（PNG IHDR 宽高 CRC 爆破恢复）、[[ctf-forensics-multilayer-png-wav-spectrogram-maze-stego]]（伪造 IHDR 高度截断画布 + 低位平面提取）。
- **边界**：IDAT 解压出的扫描线数量与 IHDR 高度本就一致（没有多余行）时，改大高度只会得到空白/乱码，说明隐藏不在高度裁剪而在别的通道；zlib 流被截断/损坏时需先修复数据再改高度。

## 检测与防御

- **检测**（隐写分析视角）：PNG IHDR 声明高度与 IDAT 解压后的实际扫描线长度不一致（`len(zlib.decompress(idat))` vs `height*(1+row_bytes)`）；文件 CRC 与重算值不符；位平面分析（StegSolve/`zsteg`）显示 LSB 平面有可读文本或大片纯色块；图片出现异常的黑白网格条带。
- **防御/出题**：CTF 平台侧可用上述一致性检查与位平面扫描做隐写检测；企业场景下敏感图片不做像素级水印外发即可，不依赖尺寸裁剪作为保密手段。
