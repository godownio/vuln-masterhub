---
id: code-analysis-reverse-firmware-vendor-zip-repair-fcrackzip-password
title: 厂商加密固件 ZIP 包处理：zip -FF 修复损坏结构后用 fcrackzip 爆破口令再解包
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: vendor-firmware-zip-repair-fcrackzip-crack
tags:
- iot
- firmware
- zip
- fcrackzip
- bruteforce
- extraction
- reverse-engineering
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1044
  verified_at: '2026-12-10T14:43:58+08:00'
  notes: 已对照原文核对；unzip与fcrackzip报错、zip -FF修复、口令beUT9Z与原文一致
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-vendor-zip-repair-fcrackzip-password/
draft: false
kb_aliases:
- 固件 ZIP 密码爆破
- zip -FF 修复固件包
- fcrackzip 固件
- 加密固件升级包
- DWR-932B 固件密码 beUT9Z
---

## 一句话结论

厂商发布的固件升级包常被加密 ZIP 保护，且下载后可能带额外头部/偏移导致 `unzip`、`fcrackzip` 直接报 "not a zipfile ver 2.xx"、`file` 只识别为 `data`；此时先用 `zip -FF` 重建中央目录生成修复包，再用 `fcrackzip -u -b` 爆破（或字典）口令，解出口令后即可正常解压出固件分区镜像继续分析。

## 原理

- **“不是 ZIP”的两种原因**：一是厂商在 ZIP 前附加了自解压头/升级头等额外字节，或传输损坏，使中央目录中的偏移整体错位；二是本来就被口令加密。`unzip` 报 `64 extra bytes at beginning or within zipfile`、`fcrackzip` 报 `found id ..., is not a zipfile ver 2.xx, skipping`、`file` 识别为 `data`，都是结构/偏移问题，不代表文件不可用。
- **zip -FF 的作用**：`zip -FF`（fix/fix archive）扫描本地文件头与中央目录，重建缺失/错位的中央目录并另存为新包；修复后的包保留原有加密标志，可以被标准工具与爆破工具正确解析。
- **为什么要先修复再爆破**：fcrackzip 依赖合法的 ZIP 结构定位加密段；结构损坏时它直接跳过文件（“no usable files found”），必须先修复。
- **口令强度决定可行性**：厂商常用短口令或基于型号/年份的弱口令；本例为 6 位口令，字典/暴力可在秒级命中。拿到口令后 `unzip -P` 解密，内部通常是 YAFFS2/SquashFS 分区镜像与引导组件。

## 触发条件

- 目标固件为加密 ZIP 包，且标准解压工具提示需要口令或结构损坏。
- 攻击者可在本地运行 `zip`、`fcrackzip` 及字典（如 rockyou.txt）。
- 口令为弱口令/短口令（否则爆破成本急剧上升）。

## 利用步骤

1. 识别：`file <fw>.zip`、`unzip <fw>.zip` 观察报错；若提示口令则确认加密，若报额外字节/结构异常则确认需修复。
2. 修复：`zip -FF <fw>.zip --out fixed.zip`（按提示确认，生成修复包）。
3. 爆破/字典：`fcrackzip -u -v -b fixed.zip`（纯暴力）或 `fcrackzip -u -D -p /usr/share/wordlists/rockyou.txt fixed.zip`（字典）。
4. 用得到口令解包：`unzip -P <password> fixed.zip`，得到 `*.yaffs2`、`*.img`、`*.mbn` 等分区镜像。
5. 继续固件分析：对 YAFFS2 用 `unyaffs`、对 SquashFS 用 `unsquashfs`，再审计配置与二进制。

## PoC

```bash
# 1) 观察失败现象
unzip DWR-932_B1_02.02EU.zip        # 提示 password / 额外字节
file DWR-932_B1_02.02EU.zip         # 输出 data
fcrackzip -u -v -b DWR-932_B1_02.02EU.zip   # not a zipfile ver 2.xx, skipping

# 2) 修复 ZIP 结构
zip -FF DWR-932_B1_02.02EU.zip --out fixed.zip

# 3) 爆破口令（示例实际命中 6 位口令 beUT9Z；字典模式更快）
fcrackzip -u -v -b fixed.zip
# 或
fcrackzip -u -D -p /usr/share/wordlists/rockyou.txt fixed.zip

# 4) 解包
unzip -P beUT9Z fixed.zip
```

## 变体与关联

- 与 [[ctf-misc-zip-local-header-repair-pseudo-encryption]] 对比：后者是 CTF 中 ZIP 伪加密（加密标志位被改）修复；本卡是真实口令+结构错位，需修复后爆破。
- 与 [[code-analysis-reverse-firmware-openssl-salted-extract-dictionary-bruteforce]] 对比：那种是固件镜像内 OpenSSL 加密段的字典试解；本卡是外层 ZIP 容器口令。
- 变体：若 `zip -FF` 后仍无法识别，可尝试 `binwalk -e` 直接按偏移提取、7z 修复或先去掉前置头部再修复；部分厂商用自定义头+固定口令，应结合固件升级程序逆向确认。

## 检测与防御

- 当前场景属于分析侧技巧，防御重点是厂商侧：不要在升级包使用可爆破的短口令；口令不应作为唯一保护，固件镜像需签名校验；升级包传输使用 TLS。
- 检测视角：设备侧无需该技巧；若担心固件被第三方分析，使用硬件唯一密钥加密镜像并做签名验证更有效。
