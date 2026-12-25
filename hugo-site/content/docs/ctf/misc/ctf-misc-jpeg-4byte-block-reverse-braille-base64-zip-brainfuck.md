---
id: ctf-misc-jpeg-4byte-block-reverse-braille-base64-zip-brainfuck
title: JPEG 每 4 字节块倒序还原 + 图尾 base64 盲文口令 + binwalk 提取内嵌 zip + Brainfuck 解码
type: scenario
domain: ctf
path: ctf/misc
technique: jpeg-4byte-block-reverse-braille-password-zip-brainfuck
tags:
- ctf
- misc
- jpeg
- stego
- byte-reverse
- braille
- base64
- binwalk
- zip
- brainfuck
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1428
  verified_at: '2026-12-20T14:45:11+08:00'
  notes: 已对照原文与截图核对：xxd 首行 e0ff d8ff 464a 1000、按 4 字节块倒序还原 JPEG、strings 尾部 base64 与 flag.txt、盲文翻译口令 F4C3P4LM、binwalk 提取内嵌 zip、Brainfuck 解码得最终 flag（flag 值未写入卡）均与原文/截图一致。未实机复现。
url: /docs/ctf/misc/ctf-misc-jpeg-4byte-block-reverse-braille-base64-zip-brainfuck/
draft: false
kb_aliases:
- JPEG 4 字节反转
- 每四字节倒序图
- base64 盲文口令
- 图尾内嵌 zip brainfuck
- 打不开的 jpeg 字节块倒序
- braille base64 zip password
---

## 一句话结论

一张打不开的 JPEG 用 xxd 看，开头是 `E0 FF D8 FF`、`46 4A 10 00`——对照标准 JPEG 头 `FF D8 FF E0` + 段长 + `4A 46 49 46 00 (JFIF\0)`，发现每 4 个字节被倒序了。写脚本按 4 字节块反转 `s[i:i+4][::-1]` 还原出正常图片；`strings` 看到图尾有 base64 串，解码是盲文点阵（Unicode Braille），翻译得口令；binwalk 从图里提取内嵌 zip，用该口令解出 flag.txt，内容是 Brainfuck 程序，交解释器运行得最终 flag。

## 原理

- **JPEG 头结构**：SOI `FF D8`、APP0 `FF E0`、2 字节段长、`JFIF\0`（`4A 46 49 46 00`）。文件 xxd 读作 `e0ff d8ff 464a 1000 ...`，正是每 4 字节整体逆序的结果（`FF D8 FF E0` → `E0 FF D8 FF`），按块倒序即恢复。
- **图尾附加数据**：JPEG 允许尾部追加任意数据；`strings` 尾部直接能看到 base64 串和 `flag.txt`（zip 的文件名记录）。
- **盲文口令**：base64 解出的是由点号/全角符号拼成的盲文点阵图；按 Unicode Braille 字符（U+2800 起，低 6/8 位对应点位）或盲文字母表逐字翻译即可得 zip 口令（文中示例 `F4C3P4LM`）。
- **内嵌 zip**：binwalk 识别尾部 zip 签名 `PK\x03\x04`，`-e` 提取；zip 加密，用盲文翻译出的口令解压得 flag.txt。
- **Brainfuck**：flag.txt 是 Brainfuck 源码（`+ - < > [ ] . ,` 八个符号），交给 Brainfuck 解释器运行输出 flag。

## 触发条件

- 附件“图片”打不开，文件魔数与标准格式不符；
- 字节呈规律的块内逆序（如 4 字节）；
- 文件尾 strings 可见 base64 等文本或 zip 文件名；
- binwalk 能识别内嵌存档；zip 加密而口令藏在前面步骤。

## 利用步骤

1. `xxd 附件.jpeg | head` → 开头 `e0ff d8ff 464a ...`，对照 JPEG 格式（`FF D8 FF E0 ... JFIF 4A 46 49 46 00`）判断 4 字节一组倒序。
2. Python 每 4 字节块反转还原 → 正常图片 blind.jpeg。
3. `strings blind.jpeg | tail` → 图尾 base64 串（及 flag.txt 等 zip 目录项）。
4. base64 解码 → 盲文点阵 → 逐字翻译得口令。
5. `binwalk -e blind.jpeg` 提取内嵌 zip（或按 `PK` 签名手动 dd）→ 用口令解压 → flag.txt。
6. flag.txt 为 Brainfuck 代码 → 在线/本地 Brainfuck 解释器运行 → flag。

## PoC

```python
s = open('challenge.jpeg', 'rb').read()
data = b''.join(s[i:i+4][::-1] for i in range(0, len(s), 4))
open('blind.jpeg', 'wb').write(data)
```

```bash
strings blind.jpeg | tail        # 尾部 base64 串 + flag.txt
# base64 解码 -> 盲文点阵 -> 翻译得口令
binwalk -e blind.jpeg            # 提取内嵌 zip
# unzip -P <口令> ... 得 flag.txt（Brainfuck 源码）-> 解释器运行
```

## 变体与关联

- [[ctf-misc-byte-reversed-zip-text-restore]]（整文件字节逆序伪装）
- [[ctf-misc-gif-reversed-delay-password-frame-pixel-bitstream-zip]]（逆序 GIF + 延迟口令 + 像素 bitstream zip 的双通道）
- [[ctf-misc-binwalk-exif-model-hex-zip-password]]（JPEG 内嵌加密 ZIP + EXIF 字段作口令）
- [[ctf-misc-jpeg-steghide-exif-elf-xor-pseudo-zip]]、[[ctf-misc-png-zip-filename-base64-zero-width-aes-chain]]、[[ctf-misc-jpeg-segment-metadata-stego]]
- [[ctf-forensics-jpeg-sof-height-increase-cropped-content]]（另一种 JPEG 头被改：SOF 高度改大恢复裁切内容）
- 边界：JPEG 头被改法多样（4 字节倒序、整文件逆序、SOF 高度修改等）；内嵌 zip 若为伪加密可修加密位；盲文需按点阵逐字读。

## 检测与防御

- 识别：先 `file`/`xxd` 看魔数；按常见块大小（2/4/8 字节）尝试反转后 `file` 是否恢复为 image。
- 分析：`strings`/binwalk/foremost 扫尾部；base64 可读即解码；盲文等编码表用于口令还原。
- 出题/取证：可叠块大小变换或多层编码；对外来“图片”先沙箱查看再打开。
