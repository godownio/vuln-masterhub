---
id: ctf-misc-lsb-stegsolve-plane0-anomaly-pil-rgb-bitstream-extract
title: 图片 LSB 隐写基础提取：StegSolve 切 Red/Green/Blue plane 0 三通道同现异常即判 LSB，PIL 按行取每像素 RGB 最低位（r&1,g&1,b&1）每 8 位拼字节写文件还原隐藏内容
type: scenario
domain: ctf
path: ctf/misc
technique: lsb-stegsolve-plane0-anomaly-pil-rgb-bitstream-extract
tags:
- ctf
- misc
- stego
- lsb
- stegsolve
- pil
- bit-plane
- bmp
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1487
  verified_at: '2026-12-21T19:43:57+08:00'
  notes: 已对照原文及2张截图核对：StegSolve 切通道观察 Red/Green/Blue plane 0 同现异常判定 LSB、PIL 按行(y 外层 x 内层)遍历每像素取 r&1/g&1/b&1 每8位拼字节写文件的脚本与原文一致；卡内已注明原文 Image.open 名与写出名前后不一致、Python2 下 chr()+wb 写 str 与 Python3 bytes([...]) 的等价写法；原题文件名、flag 值及原文思考所提赛事名均未入卡。dedup：与既有 StegSolve 位平面直接读文本卡为 likely_duplicate（该卡纯 GUI 直读，无脚本位流提取），触发条件/PoC/环境不同，按 append_scenario 保留。非组件漏洞，不设 affected_versions；未独立复现
url: /docs/ctf/misc/ctf-misc-lsb-stegsolve-plane0-anomaly-pil-rgb-bitstream-extract/
draft: false
kb_aliases:
- LSB 隐写提取
- StegSolve plane 0 异常判 LSB
- PIL 提取 RGB LSB
- 像素最低位拼字节
- LSB 位流还原文件
- 图片隐写 LSB 基础题
- StegSolve 通道切换看隐写
---

## 一句话结论

拿到一张外观正常的无损图片怀疑 LSB 隐写时，先用 StegSolve 依次切到各颜色通道的 plane 0（最低位平面）：若 Red/Green/Blue 的 plane 0 出现相同的异常图案，即可判定信息写在最低位；再用 PIL 按行（y 外层、x 内层）遍历每个像素，把 `r & 1`、`g & 1`、`b & 1` 依次收集成位流，每 8 位拼成一个字节写出文件（原文写 extracted2.bmp），打开输出文件即还原隐藏内容。

## 原理

- **LSB 隐写的不可见性**：图像像素由 R/G/B 三原色组成，每色占 8 位（0x00~0xFF，256 色，合 256³ 种颜色），人眼只能分辨其中一小部分；把各颜色分量最低二进制位改掉（±1）人眼几乎分辨不出，所以按位把秘密写进最低位即 LSB 隐写。
- **StegSolve 怎么看出痕迹**：StegSolve 可对图片做 xor/sub 等多种操作、按通道查看（Red/Green/Blue plane 0..7 位平面、Normal 等）。把某通道的 bit 0 平面单独显示（只剩该位构成的二值图），正常图该平面是噪声/自然纹理，被 LSB 写入文字或文件比特流的图在 plane 0 会呈现可见文字或成片异常；原文中 Red plane 0、Green plane 0、Blue plane 0 出现相同异常，据此断定是 LSB 隐写。
- **怎么提取**：出题人按固定顺序把比特流写进各像素最低位（原文实现为行优先：y 从 0 到 height、x 从 0 到 width，每像素先 R 后 G 再 B）。提取时按同一顺序取每像素的 `r&1`、`g&1`、`b&1` 还原比特流，按 8 位一个字节（`int(bitstr, 2)`，首位为最高位）转字节依次写入文件，即得原文件/文本。
- **简单题形态**：若把整段文本直接按位铺进某一位平面，StegSolve 切到该 plane 用肉眼即可读（原文「简单 LSB」即在通道切换时直接看到整句文本），不需要写脚本；「有一点难度的」才需要脚本提取位流。
- **为什么限无损格式**：JPEG 有损压缩会破坏最低位，LSB 隐写通常见于 PNG/BMP 等无损图片（原文实验图为 png 与 bmp）。

## 触发条件

- 题目给 PNG/BMP 等无损图片，普通查看器看不出异常（可能提示是隐写题）。
- 有 StegSolve（或任意位平面查看工具）与 Python + PIL 环境（原文实验环境：Windows XP，工具 Stegsolve / Python / Java）。
- 隐藏数据的写入顺序可从肉眼异常或试错确定（常见行优先 RGB；若列优先或单通道需调整脚本）。

## 利用步骤

1. StegSolve `File → Open` 打开图片，先看 Normal 视图确认外观正常。
2. 用底部按钮/菜单在不同通道位平面间切换（Red/Green/Blue plane 0 等）：若某 plane 直接显出文字 → 直接读出（简单题）；若 R/G/B 的 plane 0 同时出现相同异常 → 判定为 LSB 位流隐写。
3. 用 PIL 写提取脚本：行优先遍历 (x,y)，收集 `r&1`、`g&1`、`b&1`；每 8 位转一字节写入输出文件。
4. 打开/检查输出文件（file、strings 或直接打开）得到隐藏内容（原文运行脚本后打开提取文件得到 flag）。

## PoC

原文提取脚本（变量名与逻辑照录；写文件处以 Python 3 等价写法给出，见下注）：

```python
from PIL import Image

im = Image.open("challenge.bmp")     # 原文打开 extracted.bmp（应为待提取的图）
pix = im.load()
width, height = im.size

extracted_bits = []
for y in range(height):
    for x in range(width):
        r, g, b = pix[(x, y)]
        extracted_bits.append(r & 1)
        extracted_bits.append(g & 1)
        extracted_bits.append(b & 1)

extracted_byte_bits = [extracted_bits[i:i+8] for i in range(0, len(extracted_bits), 8)]
with open("extracted.bin", "wb") as out:
    for byte_bits in extracted_byte_bits:
        if len(byte_bits) < 8:
            break
        byte_str = ''.join(str(x) for x in byte_bits)
        out.write(bytes([int(byte_str, 2)]))
```

原文写文件为 `byte = chr(int(byte_str, 2))` 后 `out.write(byte)`（Python 2 下 wb 文件可写 str；Python 3 需 `bytes([int(byte_str, 2)])` 或改文本模式）；原文 `open("extracted.bmp")`、写出名 `extracted2.bmp`，命名前后不一致，按实际待提取文件名调整。运行后打开输出文件即得 flag。

## 变体与关联

- 关联：[[ctf-misc-stegsolve-bitplane-lsb-visible-text]]（StegSolve 位平面直接看到文本的简单题；本篇「简单 LSB」同此不另建卡）；[[ctf-misc-stegsolve-data-extract-channel-lsb-xor]]（Data Extract 抽位平面 + 通道间 XOR，需组合才显字）；[[ctf-misc-png-height-expand-lsb-hint-column-bits]]（PIL 取 LSB 读出提示后改 IHDR 高度按列取位）；[[ctf-forensics-png-lsb-column-major-scan-order]]（行优先无果改列优先、按编码特征判载荷）；[[ctf-misc-rawpy-arw-raw-image-visible-lsb]]（相机 RAW 的 LSB）；[[ctf-misc-lsb-xor-stego-zero-buffer-keystream]]（LSB 前先异或密钥流，用全零缓冲反推）。
- 变体：只改一个通道（原文思考：只改 R 或只改 B）→ 脚本只取该通道；顺序改列优先或像素内 BGR；写到 plane 1/2；输出为文件而非文本时直接保存 bytes 再按魔数判断类型；Python 3 下改成 `bytes([v])`。
- 边界：JPEG 有损不可用；写入的是压缩/加密数据时提取出字节流后还要再解包；写入顺序与脚本不一致会得到乱码（可先试行优先/列优先/单通道几种组合）。

## 检测与防御

- CTF 题型技巧；防御上：上传图片经重编码（有损压缩、缩放）可破坏 LSB 隐写。
- 检测：位平面分析看某 plane 0 是否出现文字/异常结构、卡方/RS 分析；脚本化可用 zsteg 等工具批量扫位平面，替代手工在 StegSolve 里逐通道切换。
