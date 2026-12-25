---
id: ctf-misc-png-idat-zlib-bitgrid-qr
title: PNG 异常 IDAT 块的 zlib 数据解压得 1024 个 0/1 字符：32×32 位矩阵重绘二维码并扫码
type: scenario
domain: ctf
path: ctf/misc
technique: png-idat-zlib-decompress-binary-grid-redraw-qr
tags:
- ctf
- misc
- stego
- png
- idat
- zlib
- qr
- binary-grid
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1427
  verified_at: '2026-12-20T14:30:04+08:00'
  notes: 已对照原文核对（本章部分截图为外链未归档，正文描述完整；图12/17 为题面与扫码结果）：pngcheck 发现偏移 0x17345、长度 193 的异常 IDAT，截取 78 9C 开头 zlib 数据单独解压得 1024 个 0/1 字符，32×32 位矩阵重绘二维码后扫码，与卡片一致；已修正步骤 4 画布尺寸表述为 (32×9)×(32×9) 白底图。dedup_review 核对成立：既有 IDAT 异常卡侧重块异常识别与 unused_data，本卡是 0/1 位矩阵重绘二维码的后续解码链。domain=ctf 与 path=ctf/misc 一致；原文无组件版本；非 DoS。
url: /docs/ctf/misc/ctf-misc-png-idat-zlib-bitgrid-qr/
draft: false
kb_aliases:
- IDAT 隐写二维码
- PNG IDAT zlib 0 1 二维码
- pngcheck IDAT 异常
- 0/1 位矩阵重绘二维码
- PNG 源码隐藏二维码
---

## 一句话结论

PNG 里人工插入的异常 IDAT 块的 zlib 数据并不解出像素，而是解出一串 1024 个 `0`/`1` 字符；长度 1024=32×32 恰是正方形，把 `1` 画黑、`0` 画白按 32×32 重绘并放大（每格 9px），扫码即得 flag。

## 原理

- **IDAT 布局**：PNG 的 IDAT 块由 `长度(4B 大端)+"IDAT"+zlib 数据+CRC32(4B)` 组成；正常图像全部 IDAT 拼接后是一个 zlib 流，解压为像素扫描线。
- **异常块**：`pngcheck -v` 能列出每块偏移与长度；原文看到一个 IDAT 位于 `0x17345`、长度 193（0xC1，远小于正常的 8192/65536），其数据从 `78 9C` 开始——这是一个独立的、形如 zlib 的数据段（插入的伪 IDAT）。
- **单独 zlib 解压**：把这个 IDAT 的数据区（去掉长度、类型、CRC 三部分）单独 `zlib.decompress`，得到的是 1024 个 ASCII 字符 `'0'`/`'1'`（原文脚本 `binascii.hexlify(zlib.decompress(IDAT))` 打印长度 1024）。
- **1024 = 32²**：比特按顺序填 32×32 方格即可画出二维码；原文用 PIL 新建 `32*9 × 32*9` 白底图，按行优先取 bit，`1` 画 9×9 黑块、`0` 留白，保存后扫码。
- **为什么能骗过查看器**：追加的异常 IDAT 与像素流无关，大图仍能正常显示；只看像素/USB 隐写的常规套路会漏掉，需看块结构。

## 触发条件

- 题目给 PNG，提示涉及「源码/块/IDAT/压缩」或常规像素隐写无果。
- `pngcheck -v` 显示短 IDAT、位于文件尾部或长度与其他块明显不同，且其数据以 `78 9C`/`78 DA` 等 zlib 头开始。
- 单独解压后内容为可打印的 `0`/`1` 串（或其它等长可见字符）；长度是完全平方数（如 1024=32²）提示重绘位图。

## 利用步骤

1. `pngcheck -v image.png`：记下异常 IDAT 的偏移（如 0x17345）与长度（如 193）。
2. WinHex/十六进制编辑器跳到该偏移，截取数据区：跳过 4 字节长度与 `IDAT` 类型、跳过末尾 4 字节 CRC，即 `78 9C ...` 的 zlib 数据。
3. Python：`zlib.decompress` 该段并打印，得到 1024 个 `0`/`1`；`1024=32×32`。
4. 用 PIL 新建 (32×9)×(32×9) 像素的白底图，行优先取 bit：`1` 涂黑 9×9，`0` 留白；保存 PNG。
5. QR Research / 手机扫码得 flag。

## PoC

```python
# 1) 提取异常 IDAT 的 zlib 数据并解压（data 为从 78 9C 开始的 IDAT 数据区）
import zlib
IDAT = bytes.fromhex('789C....')          # 十六进制编辑器截取的 IDAT 数据（不含长度/类型/CRC）
bits = zlib.decompress(IDAT).decode()      # 形如 '0101...'，长度 1024 = 32*32
print(len(bits), set(bits))

# 2) 32x32 位矩阵重绘二维码（1=黑，每格 9px）
from PIL import Image
MAX = 32; S = 9
pic = Image.new('RGB', (MAX*S, MAX*S), (255, 255, 255))
i = 0
for y in range(0, MAX*S, S):
    for x in range(0, MAX*S, S):
        if bits[i] == '1':
            for dy in range(S):
                for dx in range(S):
                    pic.putpixel((x+dx, y+dy), (0, 0, 0))
        i += 1
pic.save('qr.png')
# 3) QR Research / 扫码器读取 qr.png 得 flag
```

## 变体与关联

- 关联：[[ctf-misc-png-idat-chunk-anomaly-stego]]（同一入口——IDAT 块长度/CRC 异常的识别与 zlib 提取；本卡补的是「解出 0/1 位矩阵 → 重绘二维码」这一后续解码链）。
- 变体：解出的可见串也可能是坐标文本、十六进制、Base64，需按内容决定后续（参考 [[ctf-forensics-coordinate-points-replot-qr-image]]）。
- 变体：异常数据也可能放在非 IDAT 的自定义/辅助块（tEXt/zTXt/iTXt/私有块），或 IEND 之后。
- 边界：若 IDAT 只是被重编码过的普通块，单独解压会失败或得到像素扫描线而不是 0/1 文本。

## 检测与防御

- 检测：`pngcheck -v` 看 IDAT 长度序列、CRC 是否异常；对每个 IDAT 单独尝试 zlib 解压。
- 防御（发布侧）：用图像库重编码图片会重建标准 IDAT 块并丢弃附加块。
