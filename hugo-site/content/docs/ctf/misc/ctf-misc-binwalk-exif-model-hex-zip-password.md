---
id: ctf-misc-binwalk-exif-model-hex-zip-password
title: JPEG 内嵌 TIFF 与加密 ZIP：EXIF 设备型号字段的十六进制串转 ASCII 即压缩包口令
type: scenario
domain: ctf
path: ctf/misc
technique: binwalk-exif-model-hex-zip-password
tags:
- ctf
- misc
- stego
- jpeg
- exif
- tiff
- binwalk
- zip
- hex
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T00:48:22+08:00'
  notes: 已对照原文与截图核对：binwalk 分离内嵌 TIFF 与加密压缩包、设备型号(十六进制)字段转 ASCII 即口令、解压得 flag 一致；已修正原文查看环境为 macOS 显示简介、示例文件名泛化、hex 前缀统一为省略形式（不写出完整口令）；未复跑。
url: /docs/ctf/misc/ctf-misc-binwalk-exif-model-hex-zip-password/
draft: false
kb_aliases:
- EXIF 设备型号 十六进制 密码
- 图片 EXIF 藏 hex 口令
- binwalk 分离 tiff 压缩包
- JPEG 隐藏压缩包 exif
- exif hex 转 ascii 解压
---

## 一句话结论

拿到的图片先用 `binwalk` 看结构：若发现附加的 TIFF 信息段和一个加密压缩包，就分别分离出来；再看元数据里的“设备型号/相机型号”字段，值是一段十六进制字符串，按 hex 转 ASCII 得到的就是压缩包口令，用它解压隐藏包即拿 flag。

## 原理

- **图片附加数据**：JPEG 以 `FF D8` 开头、`FF D9` 结尾，其后（或段与段之间）可以再拼接任意文件。`binwalk` 按文件签名扫描，能发现内嵌的 TIFF 段（`49 49 2A 00` / `4D 4D 00 2A`）、ZIP（`50 4B 03 04`）等；用 `binwalk -e`、`foremost` 或 010 Editor 按偏移 carve 就能分离出这些文件。
- **EXIF/TIFF 文本字段藏提示**：JPEG 的 EXIF 本身就是一个 TIFF 结构，里面有 `Make`/`Model`（设备型号）等 ASCII 标签。题方把口令写成十六进制字符串放进这类不显眼的字段（看图软件的“显示简介/更多信息”或 `exiftool` 能看到）。
- **十六进制不是口令本身**：`73646E69...` 这类偶长 0-9a-f 字符串只是编码，`bytes.fromhex(s).decode()`（CyberChef From Hex）才能得到 ASCII 口令。
- **为什么单靠 binwalk 不够**：分离出的压缩包是加密的，不能直接看内容；口令不在图片像素或字符串里，而在 EXIF/TIFF 元数据字段中，必须把“结构分析（binwalk）+ 元数据查看（exiftool/看图软件）”两步合起来。

## 触发条件

- 附件为 JPG 等图片，`binwalk` 能检出附加/内嵌的其他文件（TIFF 段、ZIP 等）。
- 图片 EXIF/TIFF 元数据文本字段中存在可疑字符串：长度偶数、仅含 `0-9a-f`、明显不像正常型号值（可用 `exiftool` 或查看“显示简介”逐个字段看）。
- 分离出的压缩包用该 ASCII 字符串作为口令即可解开（常见 ZipCrypto 或普通 zip 口令）。

## 利用步骤

1. `binwalk photo.jpg`：看到 JPEG 段后还有 TIFF 与 Zip archive 数据。
2. `binwalk -e photo.jpg`（或 `foremost photo.jpg` / 010 Editor 按偏移）分离出 TIFF 信息与压缩包。
3. 看元数据：Linux 用 `exiftool photo.jpg`，macOS 访达右键“显示简介→更多信息”（原文做法），Windows 可右键“属性→详细信息”，重点看“设备型号”（Model）等字段，得到一串十六进制文本（原文形如 `73646E69...`）。
4. 十六进制转 ASCII 得到口令：`python -c "print(bytes.fromhex('73646E69...'))"` 或 CyberChef From Hex。
5. 用该口令解压分离出的加密压缩包（`unzip -P '<口令>' hidden.zip`、7z 或 ARCHPR 等），打开其中的文本即得到 flag。

## PoC

```bash
binwalk photo.jpg
# 例：JPEG image data ... / TIFF image data ... / Zip archive data ...

binwalk -e photo.jpg        # 或 foremost photo.jpg，按签名分离内嵌文件
exiftool photo.jpg          # 重点看 Model / Make 等文本字段
# Model : 73646E69...（十六进制串，非正常型号值）

python -c "print(bytes.fromhex('73646E69...'))"   # -> ASCII 口令
unzip -P '<口令>' <分离出的压缩包>.zip                      # 或 7z x -p'<口令>' ...
```

说明：原文用 macOS 访达“显示简介→更多信息”读“设备型号”，并用十六进制编辑器把字节按 2 个一组对照 ASCII 列（`73 64 6E 69` → `s d n i` …）；上面用 `exiftool`/`bytes.fromhex` 的最小等价操作替代，口令原文不在此复述。

## 变体与关联

- **口令承载位置变体**：EXIF 备注/Comment、文件名 base64、XMP 字段、图片内文字、归档注释等；拿到加密包先翻所有元数据与文件名。
- **编码变体**：除 hex 外还可能是 base64、ROT13、大小写/凯撒等，按字符集特征判断。
- **分离工具**：`binwalk -e`、`foremost`、`dd`/010 Editor 按偏移、`exiftool -b -ThumbnailImage` 取缩略图等。
- **关联**：[[ctf-misc-jpeg-segment-metadata-stego]]（JPEG 段与 EXIF/COM/DQT 元数据隐写：遍历 marker 提取隐藏片段）、[[ctf-misc-jpeg-steghide-exif-elf-xor-pseudo-zip]]（EXIF 备注口令 + steghide 取 zip）、[[ctf-forensics-cinnamon-image-steghide-zip-binary-leet-chain]]（EXIF ROT13 提示 → steghide → john）、[[ctf-misc-png-zip-filename-base64-zero-width-aes-chain]]（文件名 base64 作密码 + 内嵌加密 ZIP）、[[ctf-misc-zip-archive-comment-password-leak]]。
- **边界**：EXIF 被清空/压缩后字段不可读则失效；hex 串长度为奇数或含非 hex 字符说明不是单纯 hex 编码，需试其它编码；分离出的包若用与口令无关的随机密钥加密也无法解开。

## 检测与防御

- **检测**（隐写/取证视角）：`binwalk`/`foremost` 检查图片是否有尾随/内嵌文件；`exiftool -a -G1` 查看全部元数据字段，注意非正常型号值、偶长 hex 串；文件大小与分辨率不符、CRC 异常。
- **防御（出题/发布侧）**：对外分发图片前剥离 EXIF/TIFF 元数据（`exiftool -all= -overwrite_original`），不把口令藏进元数据；压缩包使用强口令而非可被字典/关系猜到的口令。
