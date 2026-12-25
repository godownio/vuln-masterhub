---
id: web-generic-xss-wordpress-upload-error-filename-reflected-text-html
title: WordPress 上传失败响应以 text/html 反射 multipart filename：无上传权限时构造恶意文件名触发反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: wordpress-upload-error-filename-reflected-html
tags:
- web
- xss
- reflected-xss
- wordpress
- file-upload
- filename
- json
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1266
  verified_at: '2026-12-14T18:39:34+08:00'
  notes: '已对照原文与图05-06核对：async-upload 无权限分支 JSON 回显 filename=<svg onload=alert(1) invalid> 且响应 Content-Type: text/html; charset=UTF-8，changeset 45936 修复为 esc_html 文件名并改 text/plain，PoC 请求/响应与图一致；nonce 限制说明与原文一致。原文未明确受影响区间，未设 affected_versions。未验证点：未在 WordPress 实例复现。'
url: /docs/web/generic/xss/web-generic-xss-wordpress-upload-error-filename-reflected-text-html/
draft: false
kb_aliases:
- 上传错误响应 filename XSS
- async-upload 反射型 XSS
- 文件名 HTML 注入
- text/html JSON 响应
- 上传失败回显文件名
---

## 一句话结论

WordPress 异步上传接口在"当前用户无权上传"时返回的 JSON 错误里原样包含 multipart 请求的 `filename`，且响应 `Content-Type` 是 `text/html`；攻击者构造形如 `<svg onload=alert(1) invalid>` 的文件名，受害者（如在该上下文无上传权限的用户）尝试上传该文件时，浏览器把 JSON 响应当 HTML 解析并执行脚本——一条由错误响应回显 + 错误 Content-Type 组成的反射型 XSS，nonce 保护使其不能被 CSRF 直接利用。

## 原理

- **回显点**：上传失败分支把 `$_FILES['async-upload']['name']` 直接放进 JSON 的 `filename` 字段（`data.filename`），未做 HTML 转义。文件名是攻击者完全可控的 multipart 字段。
- **Content-Type 放大**：该响应头是 `Content-Type: text/html; charset=UTF-8`（JSON 本应以 `application/json` 返回）。浏览器打开该响应时按 HTML 解析，JSON 字符串里的 `<svg onload=...>` 被当作标签执行，而不是纯文本。
- **触发面**：仅当执行上传的用户在当前上下文没有上传权限（如 `current_user_can('upload_files')` 为假、无法在指定文章上传、或替换标题/背景图无效）时才走该错误分支；受害者的浏览器需直接加载该响应（表单提交/AJAX 页面），因此属于"诱导目标自己上传特制文件名文件"的反射型场景，而非跨站直接打。
- **nonce 限制**：上传请求受 nonce 保护，攻击者无法构造 CSRF 让已登录用户静默提交；需要社工让受害者在目标站自己选择/上传攻击者提供的文件名（或通过本地文件名可控的渠道）。
- 5.2.3 安全更新（changeset 45936）用 `esc_html( $_FILES['async-upload']['name'] )` 转义文件名，并把响应内容类型从 `text/html` 改为 `text/plain`。

## 触发条件

- 目标 WordPress 的上传失败响应回显 multipart 原始文件名且未转义。
- 响应以 `text/html` 内容类型返回（或可被浏览器嗅探为 HTML）。
- 受害者在无上传权限的上下文尝试上传攻击者控制文件名的文件，并让浏览器直接渲染响应（表单页/AJAX 打开）。
- 攻击者无法跨站直接触发（nonce 保护），需社工配合。

## 利用步骤

1. 准备文件名为 `<svg onload=alert(document.domain)>` 之类的文件（注意操作系统对文件名字符的限制，可通过前端 multipart 字段直接改 `filename` 绕过本地文件名限制）。
2. 诱导在目标站该上下文无上传权限的用户（如低权限作者、受限编辑）选择该文件上传，或通过攻击者控制的页面让其表单提交到上传接口并打开响应。
3. 服务端拒绝上传并返回 JSON：`{"success":false,"data":{"message":"Sorry, you are not allowed to upload files.","filename":"<svg onload=alert(document.domain)>"}}`，`Content-Type: text/html`。
4. 浏览器按 HTML 解析响应，`<svg onload>` 执行脚本。

## PoC

```http
POST /wp-admin/async-upload.php HTTP/1.1
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="async-upload"; filename="<svg onload=alert(1) invalid>"
Content-Type: text/plain

test
------x--
```

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=UTF-8

{"success":false,"data":{"message":"Sorry, you are not allowed to upload files.","filename":"<svg onload=alert(1) invalid>"}}
```

## 变体与关联

- 与"原始文件名在附件列表原样展示"的存储型 filename XSS 相比：本卡是**错误响应中的反射**，触发依赖受害者自己上传，危害低一档；共同根因是"文件名是不可信输入"。
- 同类模式：JSON/错误页回显用户可控字段（filename、redirect、错误参数）且响应为 text/html 或被浏览器嗅探，均可构成反射型 XSS。
- 修复需要同时处理回显转义和响应 Content-Type，缺一不可。

## 检测与防御

- 所有响应中的用户可控字段（含文件名）统一 HTML 转义；JSON 响应使用 `application/json` 并加 `X-Content-Type-Options: nosniff`。
- 上传文件名做白名单/随机化重命名，错误信息不回显原始文件名。
- 部署 CSP 与 `Content-Security-Policy` 限制 inline 脚本；上传接口保持 nonce 校验。
