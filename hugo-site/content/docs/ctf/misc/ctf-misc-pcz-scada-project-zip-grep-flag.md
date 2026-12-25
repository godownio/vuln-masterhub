---
id: ctf-misc-pcz-scada-project-zip-grep-flag
title: 组态软件 .PCZ 工程文件实为 ZIP：记事本看文件头 PK → 改 .zip 解包演示工程 → grep -r flag 在工程描述文件（ProjectGuid）取值
type: scenario
domain: ctf
path: ctf/misc
technique: pcz-scada-project-zip-grep-projectguid-flag
tags:
- ctf
- misc
- pcz
- zip
- scada
- 组态软件
- grep
- file-identification
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1283
  verified_at: '2026-12-15T04:11:57+08:00'
  notes: 已对照 content.md 与截图核对：test.PCZ 记事本头部 PK(图12)、改 zip 解压出演示工程目录(图13)、grep -r flag 命中 Demo_eproj 的 ProjectGuid={flag{D076-4D7E-92AC-A05ACB788292}}(图14)均一致；已删除原文未支持的推测『如力控等』，改为原文未点名具体软件；无比赛名；未本机复现。
url: /docs/ctf/misc/ctf-misc-pcz-scada-project-zip-grep-flag/
draft: false
kb_aliases:
- PCZ 组态工程
- .PCZ 文件 解压
- 组态软件安全分析
- PCZ 改 zip
- grep -r flag 工程文件
- ProjectGuid flag
- 组态工程 flag
---

## 一句话结论

组态（SCADA）软件工程文件 `.PCZ` 被“改后缀伪装”了：用记事本打开看到文件头是 `PK`（ZIP 魔数），把 `.PCZ` 改名为 `.zip` 解压得到一个演示工程目录（BakData/bmp/db/doc/WebRoot/VbaEngine…），`grep -r "flag" ./` 很快在工程描述文件（`Demo_eproj`，真实 XML 的 `ProjectGuid="{flag{D076-4D7E-92AC-A05ACB788292}}"` 字段）里拿到 flag。

## 原理

- **文件头识别**：`.PCZ` 是某组态软件的工程包扩展名（原文未点名具体软件），本质是 zip 容器；记事本/hex 看到头两字节 `50 4B`（`PK`，ZIP 本地文件头 `50 4B 03 04`）就可按 ZIP 处理。
- **解包即见工程**：改后缀 `.zip` 解压得到 `演示工程` 文件夹，含 BakData、bmp、db、doc、DocTemplate、FileInfo、sys、VbaEngine、WebRoot 等组态工程结构（另有 Demo_eproj 之类的工程描述文件）。
- **grep 全目录**：题目说 flag 在文件里时不必逐一打开，`grep -r "flag" ./` 直接定位；本次命中工程描述 XML 的 `ProjectGuid` 字段（`flag{D076-4D7E-92AC-A05ACB788292}`）与若干 dll 的二进制匹配。
- 这是取证/CTF 常见套路：“文件类型看魔数不信后缀；已知关键字直接全目录 grep”。

## 触发条件

- 拿到一个扩展名不常见的工程/数据文件（.PCZ 等）。
- 文件头为 PK（ZIP）。
- 已知 flag/关键词在文件里（明文或文本文件内）。

## 利用步骤

1. 拿到附件 `test.PCZ`，用记事本/hex/`file` 看文件头：开头 `PK`。
2. 改后缀为 `.zip` 并解压（或用 unzip/7-Zip 直接开）。
3. 得到演示工程文件夹，查看目录结构（BakData、bmp、db、doc、WebRoot 等）。
4. Linux 下 `grep -r "flag" ./`（可加 `-a` 看二进制）搜索结果。
5. 查看命中的文本文件：工程描述 `Demo_eproj` 中有 `ProjectGuid="{flag{D076-4D7E-92AC-A05ACB788292}}"` → 即 flag。
6. 若 grep 找不到，换 `strings`/按 XML 关键字（ProjectGuid、Desc 等）逐个文件看。

## PoC

```text
# 记事本打开 test.PCZ 头部：
PK... ... PackBackup.xm...
# => 50 4B 03 04，ZIP

test.PCZ -> test.zip -> 解压 -> 演示工程/ { BakData, bmp, db, doc, DocTemplate,
   FileInfo, sys, VbaEngine, WebRoot, channel0.dat, DataLayCfg.xml, ... }

grep -r "flag" ./
# 命中：
# ./演示工程/Demo_eproj:ProjInfo ProjectName="演示工程"
#   ProjectGuid="{flag{D076-4D7E-92AC-A05ACB788292}}" ProjectDesc="" Resolution="1024*768" ...
```

原文通过 `grep -r "flag" ./` 得到 `flag{D076-4D7E-92AC-A05ACB788292}`；未在本机复现。

## 变体与关联

- 相关的包/文件识别既有卡：[[ctf-misc-image-appended-zip-pseudo-encryption-nested-pcz]]（图片尾 ZIP / 伪加密 / 嵌套 PCZ 的解法，不同）。
- 工业组态相关：[[iot-industrial-kingview-project-password-clear-without-old-password]]、[[iot-industrial-modbus-unauth-coil-register-plc-control]]。
- 变体：文件头只为 zip 但不是 .zip（.docx/.jar/.xlsx 同为 PK）；伪加密/加密码；grep 换 `strings`/binwalk。

## 检测与防御

- 通用：先识别文件魔数，再按实际格式解析；批量文件用 grep/strings 关键字。
- 组态工程文件注意来源可信——工程文件可被改（参见工程密码/组态安全问题）。
