---
id: ctf-misc-jpeg-dct-stegdetect-jphs-outguess-extract
title: JPEG DCT 域隐写检测与提取：Stegdetect 按 DCT 频率系数统计特征识别 jphide/outguess 等算法，再用 JPHS（Seek 口令可空）或 Outguess（Enter key 输口令）解出隐藏文件
type: scenario
domain: ctf
path: ctf/misc
technique: jpeg-dct-stegdetect-jphs-outguess-extract
tags:
- ctf
- misc
- stego
- jpeg
- dct
- jphide
- jphs
- outguess
- stegdetect
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1489
  verified_at: '2026-12-21T23:07:24+08:00'
  notes: 已对照原文全文（本文无本地图片，正文图均为外链未抓取）核对 Part 4：JPEG 8×8 DCT 量化载体与 JSteg/JPHide/Outguess/F5 背景、Stegdetect 可检测 jsteg/jphide/outguess/invisible secrets/F5/appendX/camouflage 及字典爆破能力、-q/-n/-s/-d/-t(默认 jopi，j=jsteg/o=outguess/p=jphide/i=invisible secrets)/-V 选项与 1~3 星、JPHS(JPHIDE/JPSEEK/JPHSWIN)、Outguess 不修改 0/1 系数与伪随机间隔及成对效应纠正，均与原文一致；实验一 jphide→JPHS Seek 空口令→保存 flag.txt、实验二 Outguess→Enter key 6 位数字口令→Load image→Extract file 与原文一致。已去除原文提及的工具作者人名（knowledge 卡与 staging 稿同步编辑）；卡片不含原文提及的某 CTF 赛事名、题目名与 flag 字面量（grep hctf/flag{/Good_you_got_it 无命中）；PoC 命令为按原文选项复述的最小示例。dedup 仅命中自身，related 均为不同工具/链（JSteg loader、steghide、SilentEye、JPEG 段隐写等）。无 affected_versions。未在本机复现。
url: /docs/ctf/misc/ctf-misc-jpeg-dct-stegdetect-jphs-outguess-extract/
draft: false
kb_aliases:
- JPHide 隐写提取
- JPHide 检测
- JPHS JPSEEK Seek
- JPHSWIN 提取
- Stegdetect 检测 JPEG 隐写
- Outguess 隐写提取
- DCT 域 JPEG 隐写
- JPEG DCT 隐写检测
---

## 一句话结论

一张外观正常的 JPG，先用 Stegdetect 对 JPEG 的 DCT 频率系数做统计分析，判断它是否用了 DCT 域隐写以及是哪种算法（如 jphide、outguess、jsteg，输出 1~3 颗星表示可能性）；再按算法选对应提取工具——jphide 用 JPHS 的 Seek（JPHSWIN 图形版或 JPSEEK，口令可为空）提取，outguess 用 Outguess 工具（Enter key 输入口令 → Load image → Extract file）提取——保存出来的文本即隐藏信息/flag。

## 原理

- **DCT 域隐写的载体**：JPEG 压缩把图像切成 8×8 像素块做离散余弦变换（DCT）并量化，量化后的 DCT 系数就是隐写载体；JSteg、JPHide、Outguess、F5 等把信息嵌入这些系数，视觉上几乎无损，普通看图看不出异常。
- **Stegdetect 检测**：用统计方法分析 JPEG 文件的 DCT 频率系数（直方图/卡方类统计）评估是否存在隐写，并输出疑似算法名；结果后用 1~3 颗星标注可能性（3 颗最大）。可检测 jsteg、jphide、outguess、invisible secrets、F5、appendX、camouflage 等。`-t` 可限定检测对象（j=jsteg、o=outguess、p=jphide、i=invisible secrets，默认 jopi）；`-s` 调整敏感度（默认 1，越大越敏感）；`-n` 检查 JPEG 头以降低误报（启用后带批注区域的文件视为未嵌入；JFIF 版本不是 1.1 时禁用 OutGuess 检测）；`-q` 只显示可能含隐藏内容的图；`-d` 打印调试信息。
- **JPHide 与 JPHS 提取**：JPHS 是面向有损压缩 JPEG 的信息隐藏工具集，包含 JPHIDE（隐藏）和 JPSEEK（探测提取），Windows 下的 JPHSWIN 图形版同时具备两者功能。原文实验中检测结果为 jphide 的图：打开图片 → Seek → 弹出密码输入框（本例空口令直接 OK）→ 把提取出的信息保存为文件。
- **Outguess 与提取**：Outguess 是针对 Jsteg 缺陷提出的方法——不修改取值为 0、1 的 DCT 系数，用伪随机数发生器产生间隔决定下一个嵌入位置，并用纠正过程消除成对效应；对应的隐写工具也叫 Outguess。原文实验中检测结果为 Outguess 的图：Enter key 输入隐写口令（本例为 6 位数字弱口令）→ Load image 加载图片 → Extract file 保存提取结果。
- **为什么先检测再提取**：各算法嵌入方式不同、提取工具互不通用；Stegdetect 先把算法类型判出来，才能对症选工具。原文还提到 Stegdetect 具有基于字典爆破密码、提取 jphide/outguess/jsteg-shell 隐藏信息的能力。

## 触发条件

- CTF 给出单个 JPG/JPEG 图片，画面正常，题面提示图片隐写。
- JPG 未经过二次重编码（有损重压缩会破坏 DCT 系数中的嵌入）。
- 有口令时：口令为空、题面给出、或属于可字典爆破的弱口令。

## 利用步骤

1. 用 Stegdetect 检测，先看是否命中以及算法名（必要时 `-t` 限定 j/o/p/i、`-s` 提高敏感度、`-q` 只看可疑）：
   `stegdetect -q image.jpg`
2. 若提示 jphide：用 JPHS（JPHSWIN 图形版：Open 加载图片 → Seek → 口令留空或输入题给口令 → OK）或 JPSEEK 提取；把结果保存为文件后打开即得 flag。
3. 若提示 outguess：用 Outguess 工具（Enter key 输入口令 → Load image 加载图片 → Extract file 保存输出），或命令行 `outguess -r image.jpg out.txt -k <口令>`。
4. 若检测未命中，仍可用对应工具直接试空口令/题给口令；口令未知时可对 Stegdetect 的字典爆破功能或对工具本身做弱口令字典尝试。

## PoC

```bash
# 1) 检测 DCT 域隐写算法（默认检测 j/o/p/i：jsteg/outguess/jphide/invisible secrets）
stegdetect -q image.jpg
# 例：输出 image.jpg: jphide(***) 等，星号 1~3 为可能性

stegdetect -t jop -s 2 image.jpg   # 只测 jsteg/outguess/jphide，提高敏感度
stegdetect -n image.jpg            # 检查 JPEG 头，降低误报

# 2) 按算法提取
#   jphide  -> JPHS：JPHSWIN 打开图片 -> Seek -> 口令留空（或题给）-> OK -> 保存输出文件
#              或 JPSEEK 命令行提取
#   outguess -> Outguess 工具：Enter key（输入口令）-> Load image -> Extract file
outguess -r image.jpg out.txt -k 123456
```

## 变体与关联

- 变体：其它 JPEG 隐写算法（JSteg、F5、appendX、Camouflage、Invisible Secrets）——Stegdetect 的 `-t` 可测 jsteg/outguess/jphide/invisible secrets，F5 等可换专用提取工具。
- 口令层：空口令（JPHS 实验）、题给口令（Outguess 实验为 6 位数字弱口令）、Stegdetect 字典爆破。
- 关联：[[ctf-forensics-foremost-zip-outguess-mp3stego-key-chain]]（outguess 作为多层钥匙链的一环）、[[ctf-misc-jpeg-steghide-exif-elf-xor-pseudo-zip]]（JPEG 用 steghide 提取）、[[ctf-misc-silenteye-wav-elf-aes-ecb-dirty-wrapper]]（SilentEye/JPEG 隐写多层）。
- 边界：Stegdetect 基于统计特征，存在误报/漏报（可用 `-n` 降低误报），提取是否成功以工具实际输出为准；重新保存/压缩 JPEG 会破坏 DCT 隐写数据。

## 检测与防御

- （CTF 型）拿到 JPG 先 `stegdetect`；输出算法名后用对应工具（jphide→JPHS/JPSEEK，outguess→Outguess）按空口令/题给口令提取。
- 防御视角：对外图片统一重编码/重新压缩可破坏 DCT 系数中的隐写；可用 Stegdetect 类统计检测做图片隐写筛查；隐写口令/密钥不要随图泄露。
- 取证时保留原始文件，避免二次压缩破坏证据。
