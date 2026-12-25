---
id: ctf-forensics-png-fragment-manual-carve-fill-header-iend-stitch
title: 损坏磁盘镜像中的残缺 PNG 手工雕刻与拼接：WinHex 按 49 48 44 52（IHDR）定位两处 PNG，补全缺失的 PNG 文件头(89 50 4E 47 0D 0A 1A 0A)与 IEND 尾，再把两张只显示半段文字的残片叠合读出 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: png-fragment-manual-carve-fill-signature-iend-stitch
tags:
- ctf
- forensics
- png
- file-carving
- disk-image
- winhex
- ihdr
- iend
- magic-bytes
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:25:17+08:00'
  notes: 已对照原文全文与图 07-13 核对：题面称文件系统取自一块损坏的旧硬盘；WinHex 打开 damaged.disk；图10 偏移 00196280 行 00 38 61 AD 49 78 01 01 00 04 FF FB 89 50 4E 47 / 0D 0A 1A 0A 00 00 00 0D 49 48 44 52 00 00 03 4F（宽度字段 0x34F=847）与卡内 PoC 字节逐一一致；两处 IHDR、第一张补 IEND 尾、第二张补 8 字节 PNG 签名+IEND、PS 拼接出答案串均与图 11-13 一致。已修正题面表述（'提示文件头损坏'→题面原意为损坏的旧硬盘）。未验证点：未在本地重做 WinHex carve；宽度解读按 IHDR 结构推出。
url: /docs/ctf/forensics/ctf-forensics-png-fragment-manual-carve-fill-header-iend-stitch/
draft: false
kb_aliases:
- PNG 残片手工雕刻
- 补 PNG 文件头 IEND
- IHDR 定位残缺 PNG
- 磁盘镜像手工 carve PNG
- WinHex 找 89504E47
- 两张残缺 PNG 拼接
---

## 一句话结论

给一个 `.disk` 后缀的虚拟磁盘镜像（题面称文件系统取自一块损坏的旧硬盘，挂载无用）：用 WinHex 全文搜索 PNG 魔数 `89 50 4E 47` / chunk 类型 `IHDR`（`49 48 44 52`），在偏移 0x196280 附近发现 PNG 签名 + IHDR，并发现共有两处 IHDR —— 说明镜像里藏着两张被截断的 PNG 残片；第一张有头缺尾（无 IEND），第二张缺头也缺尾；分别从各自起点导出，手工补上 PNG 签名（`89 50 4E 47 0D 0A 1A 0A` 的 8 字节头）与 IEND 块（`00 00 00 00 49 45 4E 44 AE 42 60 82`），得到两张各只显示半段字符的图片，再用图像软件把两张残片叠合/拼接即得完整 flag。

## 原理

- **文件头损坏 → 放弃挂载，直接按文件签名找**：`.disk` 是 Linux 虚拟磁盘（raw 镜像），题面称文件系统是从一块损坏的旧硬盘恢复的，正常挂载无意义；PNG 等格式有固定魔数，可在原始字节流里直接定位并手工 carve。
- **PNG 签名与 IHDR**：PNG 文件固定以 8 字节签名 `89 50 4E 47 0D 0A 1A 0A` 开头，其后是 chunk（4 字节长度 + 4 字节类型 + 数据 + 4 字节 CRC），第一个 chunk 必是 `IHDR`（`49 48 44 52`，13 字节数据：宽 4 + 高 4 + 位深 1 + 颜色类型 1 + 压缩/滤波/隔行 3）。WinHex 截图显示偏移 00196280 行：`00 38 61 AD 49 78 01 01 00 04 FF FB 89 50 4E 47` / `0D 0A 1A 0A 00 00 00 0D 49 48 44 52 00 00 03 4F`——签名后紧跟 `00 00 00 0D 49 48 44 52`（IHDR 长度 13），宽度字段 `00 00 03 4F`（0x34F = 847）。
- **两处 IHDR = 两张图**：全文搜索 `IHDR`（或 89504E47）统计命中两处；按截图说明，第一张残片有 PNG 头但末尾被截断（缺 IEND/CRC），第二张残片连文件头都丢了（从 IHDR 或更后开始），也都缺尾。
- **补全规则**：
  - 缺头 → 在残片起始处（IHDR chunk 之前）补 8 字节 PNG 签名 `89 50 4E 47 0D 0A 1A 0A`（注意 IHDR 还有自己的 4 字节长度+4 字节类型，不能丢）；
  - 缺尾 → 在数据末尾补 IEND chunk：`00 00 00 00 49 45 4E 44 AE 42 60 82`（长度 0 + "IEND" + CRC 确定值）。
- **为何要两张拼起来**：两张残片各自渲染出的图像各只包含 flag 文字的一半（一张图只剩左半/右半），单张看不全；用 PS 将两张图拼接或叠放（差值/叠加）后即可读出完整字符。
- **备选工具**：binwalk/foremost 能按签名自动 carve 出 PNG，但缺头者（没有 89 50 4E 47）与缺尾者（没有 IEND）常被漏掉或截断，仍需手工补头补尾。

## 触发条件

- 题目给的是磁盘镜像/未知二进制（.disk/.img/.dd 等）且提示磁盘损坏或挂载失败；
- 镜像内存在 PNG 签名或 IHDR chunk（可能不止一处）；
- 残片缺少头部签名或 IEND 尾（需手工补齐）；
- 单张残片内容不完整，需两张组合。

## 利用步骤

1. `file`/`hexdump` 看 `.disk` 类型；尝试挂载/fsck 确认文件系统无法解析，决定转为字节级 carve。
2. WinHex 打开镜像，搜索 Hex `89 50 4E 47`（PNG 签名）以及 `49 48 44 52`（IHDR），记录所有命中偏移（原文第一处位于 0x196280 行附近）。
3. 命中两处 IHDR → 判定有两张 PNG 残片：第一张有头缺尾，第二张缺头（且缺尾）。
4. 第一张：从 PNG 签名起选中到合适结尾（下一处签名之前/数据末端）导出 `.png`，手动在末尾补 IEND 块 `00 00 00 00 49 45 4E 44 AE 42 60 82`（必要时删掉截断的半截 chunk）。
5. 第二张：从其 IHDR 之前补上 8 字节 PNG 签名 `89 50 4E 47 0D 0A 1A 0A`，尾部同法补 IEND。
6. 分别打开确认各含半段文字；用 Photoshop 把两张图拼接/对齐叠放，读取完整 flag。

## PoC

WinHex 中定位到的字节（原文截图，偏移 00196280 起）：

```text
00196280  00 38 61 AD 49 78 01 01 00 04 FF FB 89 50 4E 47
00196290  0D 0A 1A 0A 00 00 00 0D 49 48 44 52 00 00 03 4F
          ...                                      │ width=0x34F(847)
```

需要补的固定字节：

```text
PNG 签名（缺头时前插）： 89 50 4E 47 0D 0A 1A 0A
IEND chunk（缺尾时追加）： 00 00 00 00 49 45 4E 44 AE 42 60 82
```

## 变体与关联

- 既有卡对照：[[ctf-forensics-disk-image-deleted-jpg-foremost-carving]]（foremost 自动 carve 被删 JPG）；[[ctf-forensics-aztec-barcode-password-appended-image-carve-png-ihdr-height-fix]]（PNG 宽高被改、按 CRC 修复）；[[ctf-forensics-hex-png-stream-qr-chain-base64]]；[[ctf-forensics-modbus-read-register-pdf-carve-password-hidden-text]]。
- 变体：缺头补签名、缺尾补 IEND 的套路同样适用于 JPG（FFD8…FFD9）、ZIP（PK\x03\x04…中央目录）、GIF 等；改宽高/CRC 的修复见上面关联卡。
- 边界：如果数据被压缩/加密，直接按魔数找不到；IEND 缺失但 IDAT 完整时浏览器有时仍能显示（容错渲染）。

## 检测与防御

- 这是 CTF 取证题型技巧；防御角度：敏感文件不要放在明文镜像中（使用全盘加密），或对文件做完整封装。
- 检测（应急响应）：镜像/磁盘上出现“合法魔数 + 缺头缺尾”的残片，常见于文件被删除或人工拼接——可用 foremost/binwalk 批量验证。
