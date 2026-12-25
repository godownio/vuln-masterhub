---
id: ctf-forensics-foremost-zip-outguess-mp3stego-key-chain
title: 多层隐写串联：foremost 从图片拆出多个文件，加密 zip 爆破得 outguess 口令 → outguess -k 解图得下一把钥匙 → MP3Stego 解 mp3 得 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: foremost-zip-outguess-mp3stego-chained-stego
tags:
- ctf
- forensics
- stego
- foremost
- outguess
- mp3stego
- zip-bruteforce
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T11:00:28+08:00'
  notes: 已对照原文核对；图 04 foremost 输出 00000000.jpg/00000272.zip/273.jpg/00000477.zip，zip 口令 abc123、钥匙串 d2abd3fb... 与 95cca6c5...、outguess -r -t -k 命令均与原文一致；PoC 中 zip2john/john 为原文「工具简单爆破」的具体化；dedup 候选均为 related/new 不同链；非组件类无版本字段。
url: /docs/ctf/forensics/ctf-forensics-foremost-zip-outguess-mp3stego-key-chain/
draft: false
kb_aliases:
- The world
- foremost 拆分隐写
- outguess 解密
- MP3Stego
- 多层隐写链
- 钥匙传递隐写
---

## 一句话结论

给一张看似普通的图片，`foremost` 按文件头拆分出多份内嵌文件（jpg/zip 等）：加密 zip 简单爆破拿到第一把钥匙文本，钥匙是下一层 outguess 的 `-k` 口令（`outguess -r 图 -t 输出 -k 钥匙`），解出的文本再是 mp3 隐写（MP3Stego）的口令，解 mp3 得 flag——多层隐写的核心是前一层解出的「钥匙」串逐层接力。

## 原理

- **foremost 拆分**：图片尾部/内部可拼接别的文件（zip/jpg 等，靠各自 magic 定位）；`foremost` 按文件头签名把它切出来，得到多个候选。
- **逐层接力**：
  1. 加密 zip（非伪加密）→ 简单口令爆破（abc123 一类弱口令）→ 得到文本串（如 32 位 hex）+ 提示「钥匙」。
  2. 另一张图是 outguess 数据 → `outguess -r <图> -t <out> -k <上一步的串>` 解出下一段文本。
  3. 第三份是 mp3 隐写 → MP3Stego（`decode -P <口令> in.mp3 out.txt`）用上一把钥匙得 flag。
- 为什么按这顺序：每层输出都带提示（“新手村钥匙”“最后一关大门的钥匙”）且后层口令必须从前层输出取；先比较与 decoy（可见图片）排除无效文件。
- 若某层猜错工具：LSB/盲水印失败后转 outguess；outguess 需口令，口令常来自前层文件。

## 触发条件

- 题目给一个图片/音频等多媒体文件，提示信息少。
- 文件体积异常、foremost/binwalk 可拆出多个内嵌文件。
- 各层输出文本样式像「钥匙/口令」（hex/短串）。

## 利用步骤

1. `foremost -i <file>`（或 binwalk -e）拆出内嵌文件，列表查看：本例得到 `00000000.jpg`（可见，无用）、`00000272.zip`、`273.jpg`、`00000477.zip`。
2. 对加密 zip 做简单口令爆破（zip2john + rockyou / fcrackzip）→ 口令 abc123 → 读出文本 `d2abd3fb9d4c93fb064abf81f5fab84`（“新手村钥匙”）。
3. 对图片做 outguess：`outguess -r flag.jpg -t secret.txt -k d2abd3fb9d4c93fb064abf81f5fab84` → 得到 `95cca6c50e48e86c468ee329ddc11047`（“最后一关大门的钥匙”）。
4. 对 mp3 做 MP3Stego 解密（口令用上一步串）→ flag。

## PoC

```bash
foremost -i world.jpg -o out
zip2john out/00000272.zip > z.txt && john --wordlist=rockyou.txt z.txt   # -> abc123
unzip -P abc123 out/00000272.zip    # -> d2abd3fb9d4c93fb064abf81f5fab84 （新手村钥匙）
outguess -r flag.jpg -t secret.txt -k d2abd3fb9d4c93fb064abf81f5fab84
# -> 95cca6c50e48e86c468ee329ddc11047 （最后一关大门的钥匙）
MP3Stego/decode -P 95cca6c50e48e86c468ee329ddc11047 secret.mp3 out.txt   # -> flag
```

## 变体与关联

- 变体：zip 是伪加密时改标志位直接解；outguess 无口令（-k 省略）；MP3 层换 deepsound/silenteye 等。
- 关联：[[ctf-forensics-cinnamon-image-steghide-zip-binary-leet-chain]]（steghide/zip/进制链条）、[[ctf-forensics-mp3-appended-image-bitstream-mp3stego-jsfuck]]（MP3Stego 卡）、[[ctf-forensics-snow-whitespace-binwalk-known-plaintext-zip]]。
- 边界：outguess 要 32 位编译版本；MP3Stego 需原版 mp3 未重编码。

## 检测与防御

- （CTF 型）多文件拆出后按「提示文字」排序，先弱口令爆破再换工具。
- 防御视角：这类隐写靠重编码/剥离元数据即可消除尾部拼接；md5/体积异常可发现。
