---
id: ctf-misc-zip-archive-comment-password-leak
title: ZIP 加密包先看归档注释：WinRAR 注释栏 / zipinfo -z 直接读出口令（打开前可先修 4F→50 魔数）
type: scenario
domain: ctf
path: ctf/misc
technique: zip-archive-comment-password-leak
tags:
- ctf
- misc
- zip
- archive-comment
- password
- metadata
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T12:44:01+08:00'
  notes: 已对照原文与 WinRAR/WinHex 截图核对：4F→50 头修复后 WinRAR 注释栏显示 S0mETh1ng_U5efuL 即密码，另附 zipinfo -z/unzip -z 通用读法；注释在 EOCD 的格式说明正确；无比赛名/题目名/URL/来源。
url: /docs/ctf/misc/ctf-misc-zip-archive-comment-password-leak/
draft: false
kb_aliases:
- ZIP 注释当密码
- ZIP archive comment 口令
- 压缩包注释泄露密码
- zipinfo -z 看注释
- WinRAR 注释栏口令
---

## 一句话结论

ZIP 提示需要密码时，先看归档注释（archive comment）：WinRAR 的“注释”栏会直接显示明文口令（如 `S0mETh1ng_U5efuL` 一类），`zipinfo -z` / `unzip -z` 也能读；用该串作密码即可解压。若 ZIP 打不开，可先确认文件头魔数是否被改（如首字节 `4F` 改回 `50` 得到 `PK\x03\x04`）。

## 原理

- ZIP 的 EOCD（End Of Central Directory，签名 `50 4B 05 06`）末尾带 2 字节 comment length 和任意长度的 archive comment，位于整个压缩包最后、不影响解压数据结构。
- WinRAR 打开归档会把该 comment 显示在“注释”栏；命令行 `zipinfo -z`、`unzip -z` 也打印它。出题人常把密码/线索写在里面——不需要任何爆破，属于元数据信息泄露。
- 注释也常在十六进制里靠文件尾可见（`unzip -z` 或直接 `strings`）；部分题会把注释与伪加密/已知明文结合。

## 触发条件

- 拿到加密 ZIP 但没有显式密码提示；
- 归档存在 comment 字段（WinRAR/7-Zip 打开时有注释栏；或十六进制尾部可见明文）。

## 利用步骤

1. 若 ZIP 打不开：先十六进制确认文件头是否 `50 4B 03 04`（本例被改为 `4F 4B 03 04`，把 `4F` 改回 `50`）。
2. 用 WinRAR/7-Zip 打开看“注释”栏；或 `zipinfo -z broken.zip`、`unzip -z broken.zip`。
3. 把注释中的字符串当作解压密码。
4. `unzip -P <comment> fixed.zip` 解出内层文件取 flag。

## PoC

```
python -c "b=bytearray(open('broken.zip','rb').read()); b[0]=0x50; open('fixed.zip','wb').write(b)"
unzip -z fixed.zip                      # 读 archive comment
unzip -P S0mETh1ng_U5efuL fixed.zip     # 注释串即密码
```

## 变体与关联

- 同类元数据藏口令：RAR5 注释泄露已知明文见 `ctf-misc-rar5-header-repair-known-plaintext-weak-password`；JPEG EXIF、Office 文档属性、文件名等。
- ZIP 头魔数修复与伪加密位清零见 `ctf-misc-zip-local-header-repair-pseudo-encryption`（本卡只把 4F→50 当打开前提，重点在注释口令）。
- 注释无用时可转伪加密检查、明文攻击（bkcrack）或爆破。

## 检测与防御

- 检测：加密压缩包存在可读 comment；`zipinfo -z` 输出非空。
- 防御：不要把口令放进注释/元数据；压缩包分发时去掉 comment 字段并真正加密。
