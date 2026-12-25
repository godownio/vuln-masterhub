---
id: ctf-misc-gif-reversed-delay-password-frame-pixel-bitstream-zip
title: 逆序 GIF 修复 + 帧延迟码作口令 + 黑白帧像素逐帧取 0/1 重建加密 ZIP
type: scenario
domain: ctf
path: ctf/misc
technique: gif-reversed-delay-password-frame-pixel-bitstream-zip
tags:
- ctf
- misc
- gif
- stego
- frame-duration
- frame-pixel
- bitstream
- zip
- pil
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1105
  verified_at: '2026-12-13T02:20:01+08:00'
  notes: 已对照原文全文与15图核对：img05 逆序 GIF Hex、img06 identify 前15帧延迟 118/106/69/74/48/98/83/117/77/79/86/65/90/103/101 对应 vjEJ0bSuMOVAZge、img07 黑白帧比特流以 504b0304 开头含 flag.txt、img08 HxD 导入十六进制，均与卡一致；1536帧=192字节 ZIP 与原文循环一致；无比赛名与来源字段
url: /docs/ctf/misc/ctf-misc-gif-reversed-delay-password-frame-pixel-bitstream-zip/
draft: false
kb_aliases:
- GIF 逆序修复
- 黑白帧比特流
- GIF 帧像素编码 zip
- 帧延迟口令
- reversed gif stego
- GIF 双通道隐写
---

## 一句话结论

当文件无法被识别为 GIF 时先做整体字节反转（`data[::-1]`）修复；修复后的 GIF 有两路隐写：前若干帧的 GCE 延迟值直接是 ASCII 码（除以 10 得到口令字符串），而全部帧的画面只有黑/白两色，逐帧取左上角像素按亮度阈值转成 0/1、每 8 位拼成一字节，得到的字节流以 `50 4b 03 04` 开头即是一个 ZipCrypto 压缩包；用帧延迟解出的口令解压即得 flag。

## 原理

- **逆序文件**：出题者把 GIF 的全部字节倒序写出，`GIF89a` 魔数跑到文件尾，常规识别失败；`open(f,'rb').read()[::-1]` 还原后即可正常解码。
- **帧延迟信道**：GIF 每帧的 Graphic Control Extension 里 Delay Time 以 10ms 为单位；把延迟值当 ASCII 码（示例前 15 帧延迟 118/106/69/74/48/98/83/117/77/79/86/65/90/103/101 = `vjEJ0bSuMOVAZge`）即得压缩包口令。`identify -format "%s %T\n"` 或 Pillow 逐帧 `duration` 可直接读出；正常动画延迟多为 100ms 整倍数，非整百值即可疑。
- **帧像素信道**：GIF 的每帧画面就是 1 bit 存储位——黑色帧记 0、白色帧记 1（或相反），按帧序每 8 位转一字节。示例 1536 帧恰好还原出 192 字节的小 ZIP（`PK\x03\x04` 开头，随后可见 `flag.txt` 等文件名与 `PK\x05\x06` 结束记录），两种通道（延迟给口令、画面给密文）互相配合。
- **为什么用两通道**：单靠帧延迟只能藏很短的口令，单靠黑白帧藏文件又缺解密口令；拆成“延迟=口令、画面=密文”后容量与安全性（横向）都够用，而且都利用了 GIF 格式本身，不引入额外文件。
- **阈值注意**：黑白帧并非严格 rgb(0,0,0)/rgb(255,255,255)，存在 (1,1,1) 一类压缩噪声，取亮度 `0.299R+0.587G+0.114B >= 128` 判白，否则会丢位导致字节流错位。

## 触发条件

- 附件不是合法 GIF，但倒序后是 GIF87a/89a；
- 帧数较多且画面只有黑/白两色（或接近纯色），帧延迟出现非标准值；
- 帧延迟序列转 ASCII 后是可读字符串（通常是口令）；
- 帧数 × 1bit 与目标文件（如 ZIP）大小吻合（8 帧 = 1 字节）。

## 利用步骤

1. 修复：`data = open('file','rb').read()[::-1]`，写入 `.gif` 并确认 `GIF8` 头。
2. 读帧延迟：`identify -format "%s %T\n" fixed.gif` 或 Pillow 逐帧 `duration`；把前 N 帧的 `duration//10` 转字符得到口令。
3. 读帧像素：逐帧 `seek(i)`、`convert('1')` 或取 (0,0) 亮度阈值，输出 0/1 位串；每 8 位转字节。
4. 校验字节流：开头应为 `50 4b 03 04`；写成 zip 文件。
5. 用第 2 步口令解压（ZipCrypto），读取 flag。

## PoC

```python
from PIL import Image

# 1) 逆序修复
raw = open('challenge', 'rb').read()
open('fixed.gif', 'wb').write(raw[::-1])

g = Image.open('fixed.gif')
# 2) 帧延迟口令（示例：前 15 帧）
chars = []
for i in range(15):
    g.seek(i)
    chars.append(chr(g.info.get('duration', 0) // 10))
print('password =', ''.join(chars))

# 3) 帧像素 0/1 -> 字节 -> zip
bits, out, n = '', bytearray(), 0
while True:
    try:
        g.seek(n)
        px = g.convert('RGB').getpixel((0, 0))
        brightness = 0.299*px[0] + 0.587*px[1] + 0.114*px[2]
        bits += '1' if brightness >= 128 else '0'
    except EOFError:
        break
    n += 1
for i in range(0, len(bits) - 7, 8):
    out.append(int(bits[i:i+8], 2))
open('data.zip', 'wb').write(out)
# 4) 用口令解压 data.zip
```

## 变体与关联

- **帧延迟编码**：延迟直接存 ASCII（本卡口令通道）或延迟奇偶作 bit，见 [[ctf-misc-gif-frame-duration-ascii-stego]]；本卡的差异是同一 GIF 同时用画面通道藏文件。
- **帧内容隐写**：逐帧取像素/颜色差异是通用做法，视频版见 [[ctf-forensics-video-single-pixel-channel-extraction]]；黑白帧可换为两种颜色、亮度奇偶或二维码分批扫描（[[ctf-misc-gif-frames-qr-batch-scan-base64-join]]）。
- **变体**：字节反转可换成倒序帧序、镜像像素、帧内字节反向；比特序可 MSB-first/LSB-first 互换；黑=1/白=0 反转；也可只在部分帧编码。
- **边界**：GIF 被重新编码/调色板量化后黑白阈值可能失效；延迟被归一化则口令通道丢失。

## 检测与防御

- **识别**：文件尾出现 `GIF8`/`NETSCAPE` 一类倒序特征即按逆序修复；`identify` 统计帧延迟分布，非整百值密集出现即可疑。
- **提取**：逐帧导出画面做二值化统计（每帧是否近纯黑/纯白）；按位序假设批量还原字节并检查 `PK`、`MZ`、`%PDF` 等文件头。
- **防御/取证**：对 GIF 重新编码并统一帧延迟（如全部 100ms）、调色板量化可破坏两路信道；分析前保留原始文件，避免查看器/图床重编码。
