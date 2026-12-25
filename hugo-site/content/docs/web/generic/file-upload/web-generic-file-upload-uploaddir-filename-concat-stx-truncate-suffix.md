---
id: web-generic-file-upload-uploaddir-filename-concat-stx-truncate-suffix
title: 上传保存路径由 uploaddir + filename 拼接并自动追加 .txt：把 .php 跨两个可控字段拆开绕过扩展名拦截，再在 filename 尾部塞控制字符（0x00 无效，爆破到 0x02）截断追加的 .txt 落到 ./flag.php
type: scenario
domain: web
path: web/generic/file-upload
technique: upload-dir-filename-concat-control-char-truncate-appended-suffix
tags:
- file-upload
- php
- path-manipulation
- truncation
- control-char
- upload-dir
- extension-filter-bypass
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1406
  verified_at: '2026-12-20T05:06:57+08:00'
  notes: 已对照原文截图09-13核对：php is not allowed!、uploaddir+filename 拼接追加 .txt、uploaddir=./flag.ph + filename=p 得 ./flag.php.txt、尝试00未果、uploaddir=./flag.p + filename=hp\x02 截断得 ./flag.php 并回显 flag 均一致；0x02 截断成因原文未说明，卡已标 confidence=low 并注明需实测。
url: /docs/web/generic/file-upload/web-generic-file-upload-uploaddir-filename-concat-stx-truncate-suffix/
draft: false
kb_aliases:
- uploaddir filename 拼接保存路径
- 追加 .txt 后缀被截断
- 控制字符截断上传保存路径
- filename 0x02 截断
- .php 跨字段拆分绕过扩展名检查
- 上传目录字段可控
---

## 一句话结论

上传页的保存路径由两个可控输入拼接——表单字段 `uploaddir` 与文件段 `filename`——并在末尾自动追加 `.txt`：把 `.php` 拆到两个字段（`uploaddir=./flag.ph` + `filename=p` → `./flag.php.txt`）可避开文件名上的 `.php` 拦截；再在 `filename` 尾部注入控制字符（`0x00` 失败，爆破控制字符到 `0x02` 成功）让服务端拼接出的路径在控制字符处截断，追加的 `.txt` 被丢弃，最终保存路径变为 `./flag.php`，响应回显 `uploaded to ./flag.php` 并给出 flag。

## 原理

- 两个可控点 + 拼接规则：抓包见表单有 `uploaddir`（示例 `./`）与文件段 `filename`（示例 `123.111`）。保存路径 = `uploaddir + filename + ".txt"`：`filename=123.111`、`uploaddir=./` 时响应 `uploaded to ./123.111.txt`，并提示 `please upload to ./flag.php`。
- 扩展名拦截的粒度：文件段 filename 是 `.php` 时直接弹 `php is not allowed!`（对原始 filename 做的检查）。把 `.php` 拆开——`uploaddir="./flag.ph"`、`filename="p"`（filename 无扩展名）——filename 本身不含 `.php` 即通过，而拼接后的路径是 `./flag.php`，追加后缀得到 `./flag.php.txt`。
- 截断追加后缀：目标是去掉末尾 `.txt`，让最终路径精确等于 `./flag.php`。做法是在 filename 末尾放控制字符：`uploaddir="./flag.p"` + `filename="hp\x02"` → 拼接串 `./flag.php\x02.txt`，服务端处理保存时在 `\x02` 处截断，控制字符及其后的 `.txt` 被丢弃，响应变成 `uploaded to ./flag.php`（原文：先试 `%00` 未果，随机爆破控制字符，在 `0x02` 截断成功）。
- 为什么 `0x02` 有效而 `0x00` 无效：原文未给出上传处理源码，未说明截断实现（推测服务端字符串处理/底层 C 层把控制字节当终止符，`\x00` 则先在 PHP 层被拒或丢弃）。按现象记：注入点位于 filename 末尾、追加后缀之前。
- 达成 `./flag.php` 后的回显：响应直接带上 flag（原文截图 13 为 `uploaded to ./flag.php` + flag 值），上传文件内容为空即可，说明题目以“最终保存路径是否为 ./flag.php”为判定，不依赖上传内容。

## 触发条件

- 上传接口把客户端可控的目录字段（如 `uploaddir`）与文件段 `filename` 直接拼接，再追加固定后缀（如 `.txt`）。
- `.php` 拦截只检查原始 filename（或其扩展名），不对拼接/规范化后的最终路径复检；`uploaddir` 未做白名单。
- 服务端对路径串中的控制字符存在截断行为（`0x00` 不可用、`0x02` 生效；不同实现/版本需实测）。
- 题目要求的最终路径（`./flag.php`）正可由上述拼接得到。

## 利用步骤

1. 抓上传包：确认 `uploaddir` 表单字段与 `filename` 都可控，响应回显保存路径 `uploaded to <uploaddir><filename>.txt`，并提示目标 `./flag.php`。
2. 验证拼接：`uploaddir=./flag.ph`、`filename=p` → 响应 `uploaded to ./flag.php.txt`，确认 `.php` 跨字段拆分绕过 `php is not allowed!`。
3. 截断 `.txt`：`uploaddir=./flag.p`、`filename=hp\x02`（`\x02` 为原始 STX 字节，在 Burp Hex 视图写入）→ `./flag.php\x02.txt` 被截断为 `./flag.php`。
4. 观察响应 `uploaded to ./flag.php` 与回显的 flag；若 `\x02` 无效则按 0x01~0x1F 枚举控制字符（`%00` 已试无效）。

## PoC

```http
POST /upload.php HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----X

------X
Content-Disposition: form-data; name="action"

submit
------X
Content-Disposition: form-data; name="fileField"; filename="hp\x02"
Content-Type: text/php

------X
Content-Disposition: form-data; name="uploaddir"

./flag.p
------X
Content-Disposition: form-data; name="button"

submit
------X--
```

（`filename` 中的 `\x02` 是原始 STX 字节，不是字面量 `%02`；`uploaddir("./flag.p") + filename("hp")` 拼出 `./flag.php`，`\x02` 截断其后的 `.txt`。原文截图字段名为 `action=submit`、`fileField`、`uploaddir`、`button`，值为 `./flag.p` 与 `hp\x02`。）

## 变体与关联

- 关联：[[web-generic-file-upload-null-byte-path-truncation]]（NUL 截断保存路径）、[[web-generic-file-upload-move-uploaded-file-trailing-dot]]（尾部 `/.` 归一化）、[[web-generic-file-upload-filename-newline-chunked-suffix-waf-bypass]]（filename 内嵌换行使 WAF 后缀检测失效）、[[web-generic-file-upload-filename-fixed-length-truncation-aspx]]（固定长度截断保留 ASPX 后缀）、[[web-generic-file-upload-save-name-pathinfo-trailing-space]]（尾空格使扩展名不匹配）。
- 变体：控制字符 0x01~0x1F 枚举；若为 C 字符串处理则优先 0x00；扩展名跨字段/跨路径段拆分（`.` 与 `php` 分居两字段）绕只查单字段扩展名的黑名单；去掉追加后缀还可用超长名固定长度截断或尾部 `/.` 归一化（视实现）。
- 边界：原文未给源码，0x02 截断的成因与版本依赖不明，哪些控制字符生效需按目标实测；若服务端对最终路径复检扩展名、过滤控制字符、或保存名完全由服务端生成则不成立。

## 检测与防御

- 防御：保存文件名完全由服务端生成（随机名 + 白名单扩展名），不接受客户端提供的目录字段；对 filename 取 `basename` 并做字符白名单，拒绝控制字符、路径分隔符与多段扩展名；在规范化后的最终路径上复检扩展名与所在目录。
- 检测：上传请求 filename 或目录字段含控制字符（0x00–0x1F、0x7F，或 URL 解码后为 %00–%1F）；`uploaddir` 等字段含 `.ph`、`..`、`/` 等异常片段；响应回显的保存路径与请求 filename 不一致（发生截断）。
