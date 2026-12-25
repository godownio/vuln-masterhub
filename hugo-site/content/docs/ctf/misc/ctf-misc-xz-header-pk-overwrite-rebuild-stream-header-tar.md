---
id: ctf-misc-xz-header-pk-overwrite-rebuild-stream-header-tar
title: CTF 压缩包修复：xz 文件开头被 PK 头污染的 11 字节，按 xz 规范 dd skip=11 后补回 8 字节流头 FD 37 7A 58 5A 00 00 04 即可 xz -d 解出 tar
type: scenario
domain: ctf
path: ctf/misc
technique: xz-header-pk-overwrite-rebuild-stream-header
tags:
- ctf
- misc
- xz
- archive
- header-repair
- magic
- tar
- file-carving
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:42:45+08:00'
  notes: 已对照原文 xxd 输出与规范核对：前11字节 PK 污染、偏移11处 CRC32 e6d6b446、skip=11 后补 8 字节流头 FD 37 7A 58 5A 00 00 04、xz -d 解出 tar 步骤均一致；卡片不含赛事名/题名/flag 内容。
url: /docs/ctf/misc/ctf-misc-xz-header-pk-overwrite-rebuild-stream-header-tar/
draft: false
kb_aliases:
- xz 文件头修复
- xz 魔数 FD 37 7A 58 5A 00
- PK 头伪装的 xz
- xz -d 魔数损坏
- 压缩文件头重建 dd skip
- xz stream header 00 04 E6 D6 B4 46
---

## 一句话结论

题目给的文件扩展名是 `.tar.xz` 但 `xxd` 一看开头是 `50 4b 03 04`（PK，zip 魔数）——其实是 xz 流的头部被 11 字节 PK 前缀污染；参照 xz 文件格式规范，跳过前 11 个污染字节（`dd bs=1 skip=11`），在前面补回 8 字节 xz 流头 `\xFD7zXZ\x00\x00\x04`（6 字节魔数 + 2 字节 stream flags，后续 4 字节 CRC32 仍在原文件中完好），得到可用的 `.tar.xz`，`xz -d` 解压后 `cat` tar 直接看到内嵌 `flag.txt` 的内容。

## 原理

- **xz 流结构（规范）**：xz 文件以 12 字节 Stream Header 开始——6 字节魔数 `FD 37 7A 58 5A 00`（`\xFD7zXZ\x00`）、2 字节 Stream Flags（bit 0x01 保留、bit 0x02 表示 CRC32 未用…原文示例为 `00 04`）、4 字节 CRC32（对 Stream Flags 两字节计算，小端）。`00 04` 对应的 CRC32 是 `E6 D6 B4 46`，这正是 xz-file-format 规范里给出的示例头 `FD 37 7A 58 5A 00 00 04 E6 D6 B4 46`。
- **本题文件现状**：`xxd` 显示文件开头为 `504b 0304 1400 0800 0800 04e6 d6b4 4602 ...`——前 11 个字节（`50 4b 03 04 14 00 08 00 08 00 04`）是 PK/zip 风格的污染数据，而被污染的 xz 流头缺失的只是前 8 字节（魔数+stream flags）；原文件第 11 字节起紧接的就是正确的 CRC32 `e6 d6 b4 46`（后接块头 `02 00 21 ...`）。也就是说“损坏”的本质是 xz 流头前段被 11 字节 PK 数据顶替（而非真实压缩数据损坏）。
- **为什么这样修复有效**：xz 解压器先校验 12 字节流头的魔数与 stream flags 的 CRC32；把 8 字节 `FD 37 7A 58 5A 00 00 04` 拼回缺失位置、跳过 11 字节 PK 垃圾，使头部恢复为规范示例头，CRC32 校验通过，后续 LZMA2 数据与索引、footer 原封不动，`xz -d` 正常解压。
- **识别思路**：文件扩展名不可信，先 `xxd`/`file` 看真实魔数；发现 PK 头但内容既不似 zip 又 `xz -d` 报错（或题面暗示 xz 损坏），比对 xz 格式文档判断缺哪一段流头字节；用 `dd` 精确切除污染前缀并 `printf` 二进制补头。

## 触发条件

- 附件名为 `*.tar.xz`/`*.xz` 但 `xz -d` 失败、头部被别的魔数（如 PK）覆盖或长度异常；
- 文件体中仍保留 xz 流头的后半段（本例 CRC32 `E6 D6 B4 46` 与随后的 LZMA2 数据/索引）；
- 有 xz 文件格式规范可对照（https://tukaani.org/xz/xz-file-format-1.0.4.txt）。

## 利用步骤

1. `xxd challenge.tar.xz`（文件名示意）确认开头为 `504b 0304 ...`（PK）而非 `FD 37 7A 58 5A 00`，判断为 xz 流头被 PK 前缀污染。
2. 查 xz 格式规范：流头 12 字节 = 魔数 6B + stream flags 2B + CRC32 4B；本例 flags `00 04` 的 CRC32 为 `E6 D6 B4 46`。
3. 跳过被污染的 11 个字节：`dd if=challenge.tar.xz of=trimmed.bin bs=1 skip=11`（184 字节）。
4. 前置 8 字节流头魔数+flags 并拼回：`(printf "\xFD7zXZ\x00\x00\x04"; cat trimmed.bin) > fixed.tar.xz`。
5. `xz -d fixed.tar.xz` 得 `fixed.tar`，`cat fixed.tar` 直接看到 `flag.txt`（tar 头内明文存放 45 字节内容）——原文即如此拿到 flag。

## PoC

```bash
$ xxd challenge.tar.xz | head -3
0000000: 504b 0304 1400 0800 0800 04e6 d6b4 4602  PK............F.
0000010: 0021 0116 0000 0074 2fe5 a3e0 07ff 007d  .!.....t/......}
0000020: 5d00 331b 0847 5472 2320 a8d7 45d4 9ae8  ].3..GTr# ..E...

$ dd if=challenge.tar.xz of=trimmed.bin bs=1 skip=11
184+0 records in
184+0 records out
184 bytes transferred in 0.000920 secs (199988 bytes/sec)
$ (printf "\xFD7zXZ\x00\x00\x04"; cat trimmed.bin) > fixed.tar.xz
$ xz -d fixed.tar.xz
$ cat fixed.tar
flag.txt000644 001750 001750 00000000045 13340067500 013221 0ustar00... <flag 内容>
```

（最后一行为 tar 内 `flag.txt` 的 45 字节内容；修复后的流头即规范示例 `FD 37 7A 58 5A 00 00 04 E6 D6 B4 46`。）

## 变体与关联

- **变体**：若污染更长/更短，按 `xxd` 中保留的 xz 结构定位应跳过的字节数；若 CRC32 缺失则需按 stream flags 重算 CRC32 补齐 12 字节头；其他格式同类修复（文件头魔数被覆盖后按规范补回）：[[ctf-misc-zip-local-header-repair-pseudo-encryption]]、[[ctf-misc-rar5-header-repair-known-plaintext-weak-password]]、[[ctf-misc-bmp-header-size-repair]]。
- **关联**：[[ctf-misc-bmp-header-size-repair]]（同为“扩展名正常但二进制头被破坏→按格式规范重建头”）。
- **边界**：仅当压缩数据本体完整、只缺/被覆盖头部时有效；若 LZMA2 数据本身损坏需另寻他法（如找回其他副本、已知明文）。

## 检测与防御

- **CTF 解题识别**：压缩包打不开先 `xxd`/`file`；扩展名与魔数不符优先怀疑头被覆盖/拼接。“PK 开头却不是 zip”的 xz/tar 类附件，直接对照 xz 规范把 8 字节 `FD 37 7A 58 5A 00 00 04` 补回。
- **取证/事件响应**：真实取证中遇到被抹掉魔数的压缩包同样可用该法（先识别残留流结构，再补 12 字节头）；对多格式文件用 `binwalk` 也可以辅助定位内嵌段。
- **防御视角**：文件附件过滤应基于内容而非扩展名/魔数（魔数可伪造，本例 PK 头可绕过按魔数识别 xz 的简单过滤）。
