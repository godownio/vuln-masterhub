---
id: web-php-file-inclusion-mpdf-annotation-tag-embed-local-file
title: mPDF 旧版 annotation 标签 LFI：可控 PDF 模板里嵌 <annotation file="/etc/passwd" .../> 把服务器本地文件塞进生成的 PDF 供下载读取
type: scenario
domain: web
path: web/php/file-inclusion
technique: mpdf-annotation-tag-local-file-embed
tags:
- web
- php
- file-inclusion
- lfi
- mpdf
- pdf-generation
- template-injection
- file-read
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1372
  verified_at: '2026-12-18T17:51:24+08:00'
  notes: 已对照原文全文与全部 12 个图片文件（04.gif 抽样帧）核对：POST .../services/project/save/image 的 data/shopping/pdf/images 参数、pdf 为 URL 编码+Base64 的 HTML 模板（#BASEPATH#/#PROJECTCODE# 占位符）、搜索命中 mPDF 文档、CHANGELOG 7.0.0 的 allowAnnotationFiles 安全条目、commit d03e1ae、annotation 标签及 Foxit 中双击注释读出 /etc/passwd 均与原文/截图一致。原文仅称旧版 mPDF 存在该漏洞并引用修复 commit 与 CHANGELOG 7.0.0 安全条目，未明确写受影响版本号/区间，按 brief 未设 affected_versions；无 CVE。未验证点：未复现，未核实修复 commit 落在哪个发布版本。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-mpdf-annotation-tag-embed-local-file/
draft: false
kb_aliases:
- mPDF annotation LFI
- mPDF 任意文件读取
- annotation 标签 file 属性
- PDF 模板注入读文件
- mpdf annotation file
- 可控 PDF 模板本地文件包含
---

## 一句话结论

当应用把用户可控的 HTML 模板交给旧版 mPDF 生成 PDF 时，在模板里插入 `<annotation file="/etc/passwd" content="/etc/passwd" icon="Graph" title="Attached File: /etc/passwd" pos-x="195" />`，mPDF 会把服务器本地文件嵌入 PDF 的附件注释；下载生成的 PDF、双击注释即可打开服务器任意文件（如 `/etc/passwd`），构成 LFI。

## 原理

- mPDF 是 PHP 的 HTML→PDF 库，支持 `<annotation>` 自定义 HTML 标签用于生成 PDF 附件注释（annotation），其 `file` 属性可指向服务器本地文件并把内容作为附件嵌入 PDF。
- 旧版 mPDF 未限制 `annotation` 的 `file` 路径：后来提交 `d03e1ae` 修复了该问题；CHANGELOG 7.0 明确写 “Embedded files via `<annotation>` custom tag must be explicitly allowed via `allowAnnotationFiles` configuration key”（且 7.0.x 才支持 `SetAssociatedFiles` 传入文件内容/路径）——即修复后需显式开启才允许嵌入本地文件。
- 原文场景：bathroomplanner 子站保存购物清单导出 PDF 时 POST `.../services/project/save/image`，其中 `pdf` 参数是 **URL 编码后再 Base64** 的 HTML 模板（模板里有 `#BASEPATH#`、`#PROJECTCODE#` 等占位符）。用户能完全控制模板 → 插入 annotation 标签 → 生成的 PDF 带本地文件附件。
- PDF 里该附件注释在 Foxit Reader 显示为黄色小标签，双击即打开/另存被嵌入的文件；原文据此读出 `/etc/passwd`。

## 触发条件

- 应用允许用户提交 PDF 模板（如参数 `pdf`）并用旧版 mPDF（未含 annotation 限制修复）生成 PDF；
- 模板内容未过滤 `<annotation>` 等自定义标签；
- 攻击者可下载生成的 PDF 并在阅读器中打开注释附件。

## 利用步骤

1. 抓导出 PDF 的请求，定位模板参数（如 `pdf`）：先 URL 解码再 Base64 解码得到 HTML 模板。
2. 识别 PDF 库：用模板中的特征串（如 `#BASEPATH#`）搜索，命中 mPDF 文档；查 mPDF CHANGELOG/commit（`d03e1ae`）确认 annotation LFI 及其修复版本。
3. 在模板中插入：
   `<annotation file="/etc/passwd" content="/etc/passwd" icon="Graph" title="Attached File: /etc/passwd" pos-x="195" />`
4. 把改后的模板 URL 编码 → Base64 → 放回 `pdf` 参数，Repeater 重放。
5. 下载生成的 PDF，用 Foxit Reader 打开，点击黄色注释标签即可读取文件内容。

## PoC

```text
<annotation file="/etc/passwd" content="/etc/passwd" icon="Graph" title="Attached File: /etc/passwd" pos-x="195" />
```

放进可控 HTML 模板 → URL 编码 → Base64 → 作为 `pdf` 参数提交 → 下载生成的 PDF → 双击注释打开 `/etc/passwd`。

## 变体与关联

- 同类“文档生成器读本地文件”：[[web-generic-file-inclusion-libreoffice-fods-webservice-cve-2018-6871-file-read]]、[[web-generic-file-inclusion-libreoffice-ole-link-odt-external-file-read]]。
- 识别库→查 CHANGELOG/修复 commit 找历史漏洞的思路可套用于其它 HTML→PDF 库（node-html-pdf、wkhtmltopdf 等）。
- 修复后 mPDF 的 annotation 附件需 `allowAnnotationFiles` 显式开启（默认关闭）。
- 边界：升级到修复版本（默认禁止 annotation 嵌入本地文件）；模板不可控；PDF 附件注释需阅读器支持。

## 检测与防御

- 防御：不要让用户控制 PDF 模板（固定模板 + 只接受数据字段）；升级 mPDF 到修复版本（`allowAnnotationFiles` 默认限制）；在客户端生成 PDF（如 jsPDF）。
- 检测：模板中出现 `<annotation`、`file=`、`/etc/passwd` 等；导出 PDF 请求参数解码后是含自定义标签的 HTML 模板；生成的 PDF 含异常附件注释。
