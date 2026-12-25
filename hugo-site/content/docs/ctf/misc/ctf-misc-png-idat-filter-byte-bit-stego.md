---
id: ctf-misc-png-idat-filter-byte-bit-stego
title: PNG 扫描线滤波类型隐写：IDAT 解压后每条扫描线首字节（filter type 0/1）编码比特，0x00→0、0x01→1，每 8 位逆序转 ASCII 还原隐藏文本
type: scenario
domain: ctf
path: ctf/misc
technique: png-idat-scanline-filter-type-bit-stego
tags:
- ctf
- misc
- stego
- png
- idat
- filter
- zlib
- scanline
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1489
  verified_at: '2026-12-21T22:59:00+08:00'
  notes: 已对照原文全文与 3 张本地截图核对：05.png pngcheck -v hidden.png 显示仅 IHDR(800x800, 24-bit RGB, non-interlaced, length 13)/IDAT(length 10980, zlib deflated)/IEND(length 0) 三块且 No errors detected，与卡片所述结构正常的 PNG 一致；原文脚本逻辑（getChunk 取前 3 块、zlib.decompress(chunks[1][3])、blocksize=width*3+1、每行首字节 0x00/0x01→0/1、每 8 位反转、遇全 0 停止、unhexlify 拼字符）与卡片 PoC（Py3 等价改写）一致；卡片正确指出原文正文称异常块与其截图/脚本实际行为（合法 IDAT 的扫描线 filter 字节）不符；原文 flag 字面量（含前缀）未入卡，无比赛名/作者/厂商入卡；03.png 与实验一（改高度+CRC 重算，草稿已 reject）相关、01.png 为 010 Editor PNG 头视图。dedup 仅命中自身，likely_duplicate ctf-misc-png-idat-zlib-bitgrid-qr（异常 IDAT zlib→1024 bit→二维码）触发/过程明显不同，append_scenario 理由成立；无 affected_versions（CTF 技巧卡）。未在本机复跑脚本。
url: /docs/ctf/misc/ctf-misc-png-idat-filter-byte-bit-stego/
draft: false
kb_aliases:
- PNG filter 隐写
- filter type 0 1 隐写
- 扫描线首字节隐写
- PNG 滤波器字节编码
- IDAT 解压 filterbits
- png 滤波类型 隐写
---

## 一句话结论

PNG 的 IDAT 解压后是"每行首字节为 filter type（0=None、1=Sub…）+ 行数据"的扫描线流；出题人把信息塞进每条扫描线的 filter type，只取 0 与 1 两种。脚本解压 IDAT，按 `width×每像素字节数+1`（24 位 RGB 为 `width*3+1`）步长取每行首字节，`0x00`→'0'、`0x01`→'1' 拼成比特流，再把每 8 位**逆序**（LSB 在前）转成字节→ASCII，即得隐藏文本（原文实验解出的 flag 为一段英文句子）。

## 原理

- **PNG 像素流**：`zlib.decompress(IDAT 拼接数据)` 得到 `height` 条扫描线，每条 = 1 字节 filter type + 行数据（`width × 每像素字节数`）。24-bit RGB 每行 `width*3+1` 字节。
- **filter type 语义**：0=None、1=Sub、2=Up、3=Average、4=Paeth；解码器按该字节逆向滤波。0 和 1 都是合法值——只要编码端按所选 filter 生成对应行数据，同一条像素行用 filter 0 或 1 编码都能让图像正常显示。于是每条扫描线选 0/1 就等价于每行藏 1 bit。
- **提取**：解压 IDAT → 以 `blocksize = width*3+1` 为步长取首字节；为 0 记 '0'、为 1 记 '1'；出现其它值说明不是这种隐写（原文脚本报 `Bit is not 0 or 1... Default is 0 - MAGIC!` 并退出）。
- **为什么要位逆序**：原文把 filterbits 每 8 位反转（`filterbits[i:i+8][::-1]`）再 `int(...,2)` → 十六进制 → `unhexlify` 成字符，即比特流按 LSB-first 每字节存放，反转后才是正常字节序；遇到 8 个 0（0x00）结束。
- **原文实验**：hidden.png 用 `pngcheck -v` 看很正常——只有 IHDR（800×800，24-bit RGB，非隔行）、IDAT（length 10980）、IEND 三块，无报错；用上述脚本对 IDAT 解压取 filter 字节即解出隐藏内容。也就是说隐藏信息不在"异常的块"里，而在像素流的滤波字节里。

## 触发条件

- PNG 正常显示，`pngcheck` 无错、常规像素 LSB/通道分析无果；题面提示 PNG/IDAT/像素流。
- 解压 IDAT 后每条扫描线首字节只出现 0 和 1 两种值（正常编码器常混用多种 filter 或单一固定值）。
- 知道正确的宽高和颜色类型/位深（用于计算行步长）。

## 利用步骤

1. 解析 PNG：签名、IHDR（宽、高、位深、颜色类型）与全部 IDAT 块数据。
2. `zlib.decompress(IDAT)` 得扫描线流；`blocksize = width × 每像素字节数 + 1`（24-bit RGB = `width*3+1`）。
3. 以 blocksize 为步长取每行第 1 字节：0→'0'，1→'1'（其它值则不是该隐写）。
4. 每 8 位反转位序 → 转字节 → ASCII；遇 0x00 停止。
5. 读出的文本即隐藏信息/flag。

## PoC

```python
import struct, zlib, sys

buf = open('hidden.png', 'rb').read()
assert buf[:8] == b'\x89PNG\r\n\x1a\n'
pos, chunks = 8, []
while pos < len(buf):
    size = struct.unpack('>I', buf[pos:pos+4])[0]
    ctype = buf[pos+4:pos+8]
    data = buf[pos+8:pos+8+size]
    chunks.append((ctype, data))
    pos += 12 + size
    if ctype == b'IEND':
        break

ihdr = chunks[0][1]
w, h = struct.unpack('>II', ihdr[:8])
bit_depth, color_type = ihdr[8], ihdr[9]
channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
bpp = max(1, channels * bit_depth // 8)
idat = b''.join(d for t, d in chunks if t == b'IDAT')
raw = zlib.decompress(idat)

stride = w * bpp + 1
filterbits = ''
for i in range(0, len(raw), stride):
    b = raw[i]
    if b == 0:
        filterbits += '0'
    elif b == 1:
        filterbits += '1'
    else:
        sys.exit('Bit is not 0 or 1')

out = ''
for i in range(0, len(filterbits), 8):
    bits = filterbits[i:i+8][::-1]      # 原文：每 8 位反转（LSB-first）
    v = int(bits, 2)
    if v == 0:
        break
    out += chr(v)
print(out)
```

（原文为 Python 2 脚本，用 `struct.unpack`/`hexlify`/`unhexlify`；此处按同逻辑改写为 Python 3。）

## 变体与关联

- 变体：filter 字节 0/1 编码只是一种；位序可能是 MSB-first（不必逆序）；步长随位深/颜色类型变化（16-bit、调色板、RGBA 各不同）；也可能把信息藏在 Up/Paeth 等其它合法 filter 组合里。
- 关联：[[ctf-misc-png-idat-chunk-anomaly-stego]]（IDAT 块长度/CRC 异常类）、[[ctf-misc-png-idat-zlib-bitgrid-qr]]（异常 IDAT 的 zlib 数据解出 0/1 重绘二维码）、[[ctf-misc-stegsolve-data-extract-channel-lsb-xor]]（像素 LSB 通道隐写）。
- 边界：正常 PNG 编码器不会只用 0/1 两种 filter（重编码会重写 filter 选择，破坏该隐写）；非 24-bit RGB 需按实际位深/颜色类型重算步长；IDAT 多块需先拼接 zlib 流。

## 检测与防御

- （CTF 型）PNG 结构正常但常规 LSB 无果时，解压 IDAT 统计各扫描线 filter 字节：只出现 0/1 或分布可疑即试此手法。
- 防御视角：对图片重编码（重新选择 filter 并重压缩 IDAT）可消除该隐写；来源完整性校验。
