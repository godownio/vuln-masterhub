---
id: web-php-file-inclusion-base64-path-param-urlencode-suffix-bypass
title: base64 路径参数任意文件读取：share.php?<base64> 解码为文件路径，.php 后缀黑名单用 %70 URL 编码绕过（检查与 urldecode 顺序不一致）
type: scenario
domain: web
path: web/php/file-inclusion
technique: base64-path-param-urlencode-suffix-bypass-file-read
tags:
- php
- file-read
- arbitrary-file-read
- base64
- urlencode
- suffix-bypass
- traversal
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1286
  verified_at: '2026-12-15T05:07:18+08:00'
  notes: 已对照原文与图10-12核对：share.php?<base64> 路径参数、.php 后缀限制与 %70 urlencode 绕过（Li4vaW5kZXgucGglNzA= 解码 ../index.ph%70 → ../index.php）与原文一致。未本机复跑。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-base64-path-param-urlencode-suffix-bypass/
draft: false
kb_aliases:
- base64 编码路径 任意文件读
- .php 后缀限制 urlencode 绕过
- share.php base64 文件读取
- 路径参数 base64 urlencode 绕过
- share.php?<base64> 读源码
---

## 一句话结论

前端把某路径用 `btoa()`（base64）后拼进 `/media/share.php?<base64>`，服务端 `base64_decode` 该参数直当文件路径读——形成任意文件读取（`?` 后传 `../index.php` 的 base64 即读源码）；当它对 `.php` 后缀做了限制时，把路径后缀中的一个字符做 URL 编码（`../index.ph%70` 的 base64 `Li4vaW5kZXgucGglNzA=`）即可绕过：后缀检查看不到 `.php`，真正读取时 urldecode 后又还原成 `../index.php`。

## 原理

- **base64 编码的路径参数**：分享页 JS 里 `/media/share.php?` + `btoa('music/xxx.mp3')` 暴露了接口形态；服务端把 query 参数 base64 解码得到路径并读取（`urldecode path:../index.php` 的报错即解码后的结果）。
- **.php 限制**：直接传 `base64('../index.php')` = `Li4vaW5kZXgucGhw` 时返回 `.php is not allowed.`。
- **urlencode 绕过**：按提示把后缀里的 `p` URL 编码写成 `../index.ph%70`，其 base64 为 `Li4vaW5kZXgucGglNzA=`；后缀判断（针对 `.php` 字面量）不匹配，随后读取路径前的 urldecode 把 `%70` 还原成 `p`，打开 `../index.php` 得到源码。
- **根因**：检查用的字符串与真正用的路径在 `urldecode` 时机/归一化上不一致（检查在前、解码在后），等价于路径后缀黑名单绕过。

## 触发条件

- 某参数 base64 解码后直接作为文件路径/相对路径使用，无白名单。
- 存在 `.php` 等后缀黑名单，但未对解码后的路径做规范化/统一 urldecode（或检查先于 urldecode）。
- 攻击者能访问该接口。

## 利用步骤

1. 从页面 JS 发现 `share.php?<btoa(path)>` 形式。
2. 试 `base64('../index.php')` → 被 `.php` 限制挡。
3. 把后缀编码为 `../index.ph%70` → `base64` 得 `Li4vaW5kZXgucGglNzA=` 发送 → 返回 index.php 源码。
4. 递减 `../` 层数读其余源码，审计找后续链（如 FFI/管理口令）。

## PoC

```http
GET /media/share.php?Li4vaW5kZXgucGglNzA= HTTP/1.1
Host: target
```

```
base64_decode -> "../index.ph%70" -> (urldecode) "../index.php" -> 返回源码
被拦示例: share.php?Li4vaW5kZXgucGhw -> "urldecode path:../index.php  .php is not allowed."
```

## 变体与关联

- **关联**：[[web-php-file-inclusion-php-filter-base64-source-read]]（php://filter base64 读源码）、[[web-php-file-inclusion-base64-path-param-traversal-upload-temp-include-rce]]（base64 路径参数遍历）。
- **变体**：`%2e`/`%2f`、大小写 `.Php`、`php://filter` 后缀等同类后缀绕过。
- **边界**：统一 `realpath` 归一化后再校验后缀、白名单目录时失效。

## 检测与防御

- 路径参数先规范化为绝对路径再校验（`realpath` 后必须在白名单目录内，且后缀判断用规范化结果）。
- 不要把 base64 当作安全措施；禁止相对路径穿越。
- 检测：参数为长 base64 串、含 `%` 编码的路径读取请求；访问 `include/`、`config.php` 等敏感文件。
