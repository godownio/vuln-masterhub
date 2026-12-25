---
id: ctf-forensics-docx-zip-extract-extra-hidden-file
title: docx 当 ZIP 解压找包内隐藏文件：file 看出 Zip archive，7z x file.docx -oout 列出 word/… 之外的 flag.txt 直接读取
type: scenario
domain: ctf
path: ctf/forensics
technique: docx-zip-extract-extra-hidden-file
tags:
- ctf
- forensics
- stego
- docx
- zip
- ooxml
- hidden-file
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1485
  verified_at: '2026-12-21T18:26:34+08:00'
  notes: 已对照原文全文与配图核对，机制与操作步骤与原文一致；原文未给受影响版本
url: /docs/ctf/forensics/ctf-forensics-docx-zip-extract-extra-hidden-file/
draft: false
kb_aliases:
- docx 改 zip 解压
- docx 隐藏文件
- docx zip flag.txt
- 7z 解压 docx
- OOXML 额外文件
- word文档的xml转换
---

## 一句话结论

`.docx` 本质是 ZIP（OOXML 容器）：正文只写着 "This is not the flag you're looking for." 时，`file file.docx` 会显示 `Zip archive data`，用 `7z x file.docx -oout` 解压后，除 `word/…`、`_rels/…`、`[Content_Types].xml` 等标准部件外，包根目录还多出一个 `flag.txt`，打开即得 flag（原文）。

## 原理

- **OOXML 即 ZIP**：Word 2007+ 的 .docx/.xlsx/.pptx 是 zip 容器，内含 `[Content_Types].xml`、`_rels/.rels`、`word/document.xml`、`word/styles.xml`、`word/numbering.xml`、`word/settings.xml`、`word/fontTable.xml`、`word/_rels/document.xml.rels` 等标准部件。
- **出题人可在包里多塞文件**：任何多出来的条目（如 `flag.txt`）都会被 Word 忽略，但解压即可见。所以拿到「内容看起来不是 flag」的文档，第一步就是当 zip 看全部条目。
- **工具**：`file` 识别为 Zip archive；`7z x file.docx -oout`（或 `unzip`、`binwalk -e`、改后缀为 .zip 解压）列出并提取全部成员。
- **zip 结构与 XML 可互转**：文档的 XML 被重新打包回 docx 时同样可能夹带数据（「word文档的xml转换」），所以解压后要逐个部件看，而不是只看 document.xml。

## 触发条件

- CTF Misc/取证 给 .docx/.xlsx/.pptx，正文内容刻意提示「不是 flag」。
- 环境有 7z/unzip/file。

## 利用步骤

1. 打开 `file.docx`，看到 "This is not the flag you're looking for."——判断文档另藏东西。
2. `file file.docx` → `Zip archive data, at least v2.0 to extract`。
3. `7z x file.docx -oout`：输出 `word/numbering.xml`、`word/settings.xml`、`word/fontTable.xml`、`word/styles.xml`、`word/document.xml`、`word/_rels/document.xml.rels`、`_rels/.rels`、`[Content_Types].xml` 以及多出来的 `flag.txt`。
4. 打开 `out/flag.txt` 得 flag（原文 `flag{this_would_be_the_flag_you_are_looking_for}`）。
5. 也可用 7z/压缩软件直接以压缩包方式打开 file.docx 浏览包内 `flag.txt`（原文图 05：flag.txt 49 字节，2016-12-12 17:22）。

```text
$ file file.docx
file.docx: Zip archive data, at least v2.0 to extract
$ 7z x file.docx -oout
...
Extracting  word/document.xml
Extracting  word/_rels/document.xml.rels
Extracting  _rels/.rels
Extracting  [Content_Types].xml
Extracting  flag.txt
Everything is Ok
```

## PoC

无脚本 PoC（命令行即可）：

```text
file file.docx
7z x file.docx -oout
cat out/flag.txt
```

## 变体与关联

- [[ctf-forensics-docx-hidden-text-run-des-key-iv]]（docx 解压后看 document.xml 隐藏文字藏 key/iv）、[[ctf-forensics-docx-customxml-base64-comment]]（customXml/item1.xml 注释 Base64）、[[ctf-misc-broken-docx-zip-mtime-thumbnail-stego]]（docx ZIP 结构/mtime/缩略图）、[[ctf-misc-ooxml-multipart-slide-layout-media-comment-stego]]（OOXML 多部件藏段）。
- 变体：xlsx/pptx 同理；包内可能是加密附件、额外图片、嵌入对象（embeddings）等；zip 伪加密用 ZipCenOp 等处理。

## 检测与防御

- 文档侧：对包内出现非标准顶层条目的 OOXML 文档告警（DLP/邮件网关）。
- CTF 侧检查顺序：先 file → 7z l/x 看全部条目 → 再逐个 XML/资源部件。
