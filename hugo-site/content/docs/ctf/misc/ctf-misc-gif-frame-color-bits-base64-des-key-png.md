---
id: ctf-misc-gif-frame-color-bits-base64-des-key-png
title: GIF 分离帧颜色位隐写：576 帧按绿=0/紫=1 逐帧取色拼二进制，转 ASCII 得 56 字符 base64 密文（尾部 16 个 h 干扰需剥离），密钥藏在另分离出的 PNG 里，DES-ECB + zeropadding 解密
type: scenario
domain: ctf
path: ctf/misc
technique: gif-frame-two-color-bits-base64-des-png-key
tags:
- ctf
- misc
- stego
- gif
- frame-pixel
- bitstream
- base64
- des
- png
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1437
  verified_at: '2026-12-20T19:35:48+08:00'
  notes: 已对照原文与截图核对：576 帧 GIF、绿=0 紫=1、转 ASCII 得 56 字符 base64 后接 16 个 h、去 h 后 DES-ECB/zeropadding 用 PNG 中 key 解密，均与原文/截图一致；flag 原值未入卡；未实际复现
url: /docs/ctf/misc/ctf-misc-gif-frame-color-bits-base64-des-key-png/
draft: false
kb_aliases:
- GIF 帧颜色比特流
- 绿 0 紫 1 隐写
- GIF 帧分离 DES
- 双色帧二进制隐写
- PNG 给 key DES 解密
- GIF frames color bitstream
---

## 一句话结论

附件 GIF 先用文件分离拆出隐藏 PNG，其内容给出 DES 密钥（示例 `ctfer2333`）；再把 GIF 拆成 576 帧，每帧为纯色画面，绿色记 0、紫色记 1（反过来是乱码），按帧序拼二进制串转字符，得到 56 字符 base64 密文（`...==`）后跟 16 个 `h` 干扰字符；去掉尾部 `h`、base64 解码后用密钥按 DES-ECB / zeropadding 解密即得 flag。

## 原理

- 帧画面本身是信道：GIF 每帧画面只有两种颜色（绿/紫），一帧承载 1 bit；576 帧 → 576 bit = 72 字符（示例为 56 字符 base64 + 16 个 `h`）。
- 极性假定：绿色=0、紫色=1 时二进制转文本落在 base64 字符集内；绿色=1/紫色=0 时乱码，据此定极性。
- ASCII 结果尾部 `hhhh...` 是填充/干扰，剥离到 base64 `==` 结束；base64 解码即得 DES 密文。
- 密钥走另一路：分离/附加的 PNG 给出 key（文件分离类 stego 常见“一路给密文、一路给口令”）。
- 解密模式为 DES-ECB、填充 zeropadding（用在线工具或 pycryptodome `DES.new(key, DES.MODE_ECB)`）。

## 触发条件

- 附件 GIF 帧数多（本例 576）且每帧为两种纯色之一。
- 存在伴随文件/附加数据（PNG）给出 8 字节密钥字符串。
- 帧数 × 1bit 解码后是 base64 形态文本（可能带尾部干扰）。

## 利用步骤

1. `binwalk`/foremost 对 GIF 做文件分离，得到 PNG，读 PNG 内容/元数据拿 key（示例 `ctfer2333`）。
2. 用 `PIL.Image` 逐帧 `seek` 或 `convert gif frame_%d.png` 导出 576 帧。
3. 每帧取一个像素（帧为纯色，任意像素即可），绿→`0`、紫→`1`，拼成 bit 串。
4. 每 8 位转一字节再 decode 得字符串；乱码就交换 0/1 极性。
5. 得到 `base64 + 尾部 h`，剥离尾部非 base64 字符后 base64 解码得密文。
6. DES-ECB + zeropadding 解密（key 来自第 1 步）得 flag。

## PoC

```python
from PIL import Image
import base64

g = Image.open('x.gif')
bits = ''
i = 0
while True:
    try:
        g.seek(i)
        r, gr, b = g.convert('RGB').getpixel((0, 0))
        bits += '0' if gr > r and gr > b else '1'   # 绿=0，紫(红+蓝)=1
    except EOFError:
        break
    i += 1
raw = int(bits, 2).to_bytes((len(bits) + 7) // 8, 'big').decode()
raw = raw.rstrip('h')          # 去掉尾部 16 个 h 干扰
ct = base64.b64decode(raw)
# DES-ECB, zeropadding, key=b'ctfer2333' -> 明文 flag
```

```text
# 在线工具设置（原文截图）
DES 加密模式: ECB
填充: zeropadding
密码: ctfer2333
输出: base64
密文: o8DlxK+H8wsiXe/ERFpAMaBPiIcj1sHyGOMmQDkK+uXsVZgre5DSXw==
明文: flag{...}
```

## 变体与关联

- 变体：黑白帧 → 0/1（[[ctf-misc-gif-reversed-delay-password-frame-pixel-bitstream-zip]]）；帧延迟作 ASCII/bit（[[ctf-misc-gif-frame-duration-ascii-stego]]）；二维码帧批扫（[[ctf-misc-gif-frames-qr-batch-scan-base64-join]]）。
- 变体：两色可直接用 RGB 分量比较判断；位序 LSB/MSB 可互换；尾部干扰字符可以是任意非 base64 字符。
- 边界：GIF 被重编码/调色板量化后帧色可能失真，阈值判断失败。

## 检测与防御

- （CTF 场景）“检测”即解题路径：统计 GIF 帧数与帧色分布；`binwalk`/`strings` 看附加 PNG；解码文本检查是否 base64。
- 防御/取证：重编码 GIF（统一调色板）会破坏帧色信道；分离出的 PNG 也要检查元数据与文本块。
