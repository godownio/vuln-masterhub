---
id: ctf-forensics-word-wps-hidden-text-view-option-reveal
title: Word/WPS 隐藏文字显示：文档打开只见提示语时，在「选项 → 视图 → 格式标记」勾选「隐藏文字」，被设为隐藏属性的文字（OOXML 的 w:vanish run）即显出
type: scenario
domain: ctf
path: ctf/forensics
technique: word-wps-hidden-text-format-marks-reveal
tags:
- ctf
- forensics
- stego
- word
- wps
- docx
- hidden-text
- vanish
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1485
  verified_at: '2026-12-21T18:27:10+08:00'
  notes: 已对照原文全文与配图核对，机制与操作步骤与原文一致；原文未给受影响版本
url: /docs/ctf/forensics/ctf-forensics-word-wps-hidden-text-view-option-reveal/
draft: false
kb_aliases:
- Word 隐藏文字
- WPS 隐藏文字
- 隐藏文字显示开关
- 格式标记 隐藏文字
- docx 隐藏文字
- w:vanish
- 隐藏文本功能
---

## 一句话结论

CTF 给一份 .doc/.docx，打开后正文只有一句「Flag in here。」之类提示语时，先怀疑「隐藏文字」：WPS/Word 里「工具 → 选项 → 视图 → 格式标记 → 勾选『隐藏文字』→ 确定」，被设为隐藏格式的文字立刻显示（原文由此看到 flag）；本质上文档 XML 里这些文字仍在，只是被 `w:vanish` 隐藏——解压 docx 在 `word/document.xml` 搜 `w:vanish` 同样能读。

## 原理

- **隐藏文字是显示层属性**：Word/WPS 的「隐藏文字」格式在 OOXML 中是 run 属性 `<w:vanish/>`（`<w:r><w:rPr><w:vanish/></w:rPr><w:t>…</w:t></w:r>`）。文字数据始终保存在 `word/document.xml` 中，只是默认渲染折叠/不可见，并默认不打印。
- **界面开关**：WPS 文字：`工具(T) → 选项(O)... → 视图 → 格式标记 → 隐藏文字(I) 打勾 → 确定`；Word 2003 同类路径为 `工具 → 选项 → 视图 → 格式标记 → 隐藏文字`。勾选后文档编辑界面即显示隐藏文字。
- **为什么先怀疑**：正文看起来过短/只有一句不自然的提示（如 "Flag in here。"），文件大小与可见内容不匹配，或题面提示「隐藏」。
- **等价做法**：docx 是 zip，改后缀/用 7z 解压后看 `word/document.xml` 的 `<w:vanish/>`；`.doc`（Word 97-2003 二进制）则用工具（如 oledump/strings 等）或直接在 Word/WPS 里开显示开关。
- **同类位置**：白色字体（与背景同色）、批注、页眉页脚、文本框、docProps 元数据等其它「看不见但仍在文件里」的载体。

## 触发条件

- CTF Misc/取证 给 .doc/.docx，正文只有可疑的短提示语或空白。
- 能用 Word/WPS 打开（或能解压 docx 看 XML）。

## 利用步骤

1. 打开 `flag.doc`，只看到 "Flag in here。"——怀疑隐藏文字。
2. WPS 文字：`工具(T) → 选项(O)...`（Word 2003：`工具 → 选项`）。
3. 切到「视图」，在「格式标记」里勾选「隐藏文字(I)」（红箭头处），点「确定」。
4. 回到文档，隐藏文字显示出来，得到 flag（原文 `flag{doc_stego_is_ez}`）。
5. 没有 Word/WPS 时：docx 改 zip 解压，在 `word/document.xml` 中搜 `<w:vanish/>` 的 run 文本。

## PoC

无 PoC（纯界面操作）。可选替代命令（对 docx）：

```text
7z x file.docx -oout
grep -o '<w:t[^>]*>[^<]*</w:t>' out/word/document.xml
# 或找 w:vanish 所在 run
```

## 变体与关联

- [[ctf-forensics-docx-hidden-text-run-des-key-iv]]：docx 解压后在 document.xml 的 `w:vanish` run / 白色字体中读出 key/iv（XML 法的深入版）。
- [[ctf-forensics-docx-customxml-base64-comment]]、[[ctf-misc-ooxml-multipart-slide-layout-media-comment-stego]]、[[ctf-misc-broken-docx-zip-mtime-thumbnail-stego]]：docx 的其他隐藏载体。
- 变体：白色字体、批注、页眉页脚、文本框、自动图文集等；Word 文档检查器可列出隐藏文字/批注。

## 检测与防御

- 文档侧：Word 的「文件 → 信息 → 检查文档（文档检查器）」能检出隐藏文字与批注；DLP 可对含 `w:vanish` run 或异常短正文的文档告警。
- CTF 侧检查顺序：先开隐藏文字显示 → 再解压 docx 全量看部件 → 再看元数据/批注。
