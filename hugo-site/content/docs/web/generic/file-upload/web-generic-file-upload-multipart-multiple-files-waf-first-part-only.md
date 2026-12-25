---
id: web-generic-file-upload-multipart-multiple-files-waf-first-part-only
title: multipart 一次提交多个文件：WAF 只检查第一个文件 part，把恶意文件放到后面的文件 PART（合法文件打头）即可绕过后缀/内容检测
type: scenario
domain: web
path: web/generic/file-upload
technique: multipart-waf-only-first-file-part-bypass
tags:
- web
- file-upload
- waf-bypass
- multipart
- parser-differential
- multiple-files
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1506
  verified_at: '2026-12-22T05:05:32+08:00'
  notes: 已对照原文 3.3.4 节核对：一个 multipart 请求多个文件 part、WAF 只检查第一个文件 part、payload 放后续文件 PART；与同批其他 multipart 卡机制不同，append_scenario 差异成立；原文外链图未落盘；未本地复现。
url: /docs/web/generic/file-upload/web-generic-file-upload-multipart-multiple-files-waf-first-part-only/
draft: false
kb_aliases:
- 多文件上传绕 WAF
- 只检查第一个文件 PART
- 多文件 part 绕过
- multipart 多文件 WAF
- 后面的文件 PART payload
---

## 一句话结论

一个 `multipart/form-data` 请求可以同时上传多个文件；不少 WAF 只检查第一个上传文件 part 的 filename/内容，对后面的文件 part 不检查，而后端容器会解析请求里所有上传的文件。攻击者把正常文件放在第一个文件 part、把恶意文件（如 `.php`/`.jsp`）放到后面的文件 PART，即可绕过 WAF 的文件上传检测。

## 原理

- `multipart/form-data` 的单个 POST 请求可包含多个文件 part（多个 file 字段或多个同名字段）。
- WAF 的文件上传检测常只取它解析到的第一个文件 part（首个 filename/内容）做规则匹配，匹配完就放行整个请求——这是性能优先的折中，并非协议要求。
- 后端（PHP/Java/Tomcat 等）会遍历并保存请求里所有文件 part，按各自的 filename 落盘。
- 因此“被检测的文件”与“被保存的文件”不是同一个：WAF 看到的是无害的合法文件，落盘的却是后续 part 里的恶意文件。

## 触发条件

- 上传接口接受一次提交多个文件（或同一表单含多个 file 字段，服务端遍历所有收到的文件）。
- 前置 WAF 的上传检测只覆盖第一个文件 part（或只取首个 filename）。
- 后端把后续文件 part 也按原 filename/后缀落盘到可访问目录。

## 利用步骤

1. 找到一个 multipart 上传请求（多文件字段，或手工重复同一 file 字段）。
2. 第一个文件 part 放合法无害文件（如 `.jpg`/`.txt`），满足 WAF 的首个文件检查。
3. 把恶意文件（如 `shell.php`）放到后面的文件 part，保留可执行后缀。
4. 发送请求：WAF 只看第一个文件放行，后端解析全部文件，恶意文件按原名落盘。
5. 按落盘路径访问恶意文件验证执行。

## PoC

```http
POST /upload.php HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="file"; filename="ok.jpg"
Content-Type: image/jpeg

<jpeg bytes>
------x
Content-Disposition: form-data; name="file"; filename="shell.php"
Content-Type: application/octet-stream

<?php eval($_POST["x"]);?>
------x--
```

## 变体与关联

- 关联：[[web-generic-file-upload-multipart-duplicate-filename-waf-aspx-bypass]]、[[web-generic-file-upload-php-content-disposition-parser-differential-waf-bypass]]、[[web-generic-file-upload-dotnet-multipart-parser-differential-waf-bypass]] —— 同为 WAF 与后端 multipart 解析器差异绕过；本卡是“只检查第一个文件 part”的覆盖范围缺口。
- 关联：[[web-generic-file-upload-double-file-aspx-image-validation-bypass]] —— 应用层（非 WAF）只校验其中一个文件、另一文件照样落盘的同族思路。
- 变体：字段名可自定（`file[]`、`files[]` 等）；恶意文件放在最后一个 part 或紧随合法文件之后；也可与双扩展名/后缀变形叠加。
- 边界：若 WAF 与后端都遍历全部文件 part 并逐个校验，则本手法失效。

## 检测与防御

- 防御：WAF 遍历 multipart 请求的全部文件 part 与全部 filename/内容；上传接口只接受单文件，或服务端对每个 part 逐一校验后缀/内容并重命名。
- 检测：审计同一 multipart 请求中多个同名字段/多个文件 part 的上传；上传目录出现非预期后缀文件告警。
