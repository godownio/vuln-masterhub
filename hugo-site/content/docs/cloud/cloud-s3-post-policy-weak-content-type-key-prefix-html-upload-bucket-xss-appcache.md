---
id: cloud-s3-post-policy-weak-content-type-key-prefix-html-upload-bucket-xss-appcache
title: S3 POST 上传策略的 Content-Type starts-with 条件可绕过（空串，或 image/jpeg 前缀接 ;text/html），再叠加 $key 前缀无路径分隔符/公共路径 + acl public-read + 无 content-disposition：在 Bucket 域上传并内联渲染 text/html → 存储型 XSS 与 AppCache 清单劫持
type: scenario
domain: cloud
path: cloud
technique: s3-post-policy-content-type-startswith-bypass-bucket-domain-html-xss
tags:
- cloud
- s3
- object-storage
- post-policy
- upload-policy
- content-type
- xss
- appcache
- misconfiguration
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-21T00:16:36+08:00'
  notes: 已对照原文第3/4点与 img02/03 bounty 报告标题核对；image/jpegz;text/html 按原文表述并注明未实测；无真实域名/作者名；dedup related 4 为同 sink 不同触发，--force 理由成立；无 affected_versions
url: /docs/cloud/cloud-s3-post-policy-weak-content-type-key-prefix-html-upload-bucket-xss-appcache/
draft: false
kb_aliases:
- starts-with Content-Type 绕过
- image/jpegz;text/html
- Bucket 域存储型 XSS
- 上传策略 HTML 托管
- Bucket 域 AppCache
- POST policy Content-Type 空串
- content-disposition 未定义 内联
---

## 一句话结论

对象存储 POST 上传策略若用 `["starts-with", "$Content-Type", ""]`（空前缀）或 `["starts-with", "$Content-Type", "image/jpeg"]`（前缀）约束类型，就能用 `text/html` 或 `image/jpegz;text/html` 这类值通过校验；再满足 Access=Yes（policy 含 `acl: public-read` 或能拿回签名 URL）与 Inline=Yes（policy 未定义 content-disposition，默认内联），攻击者可在 Bucket 域上传并渲染 HTML/JS——若 `$key` 前缀无路径分隔符或所有用户共用同一路径（可放到 Bucket 根/公共路径），即可在 Bucket（或公司子域）上执行脚本，或用 AppCache 清单把该路径下被访问的其他用户文件暴露给攻击者。

## 原理

- **三个判定维度（原文）**：
  - `Access=Yes`：上传后能以某种方式访问该对象——policy 里 `acl` 设为 `public-read`，或签名 URL 可取到上传的文件；policy 未定义 ACL 的对象默认私有。
  - `Inline=Yes`：能修改 `content-disposition`，或 policy 中根本没有定义它（默认以内联方式提供）。
  - `Content-Type` 可控：见下两条。
- **Content-Type 条件绕过 #3（starts-with 为空）**：`["starts-with", "$Content-Type", ""]` 空前缀接受任何 Content-Type → 表单直接填 `Content-Type: text/html`。
- **Content-Type 条件绕过 #4（starts-with 有值）**：如 `["starts-with", "$Content-Type", "image/jpeg"]`，表单填 `Content-Type: image/jpegz;text/html`——字符串仍以 `image/jpeg` 开头通过前缀校验，原文称该文件会被当作 `text/html` 处理。
- **$key 位置（#2）**：`["starts-with", "$key", "acc_1322342m3423"]` 这类前缀不含路径分隔符（或所有用户共用同一路径）时，可把内容直接放在 Bucket 根/共享路径；若 Bucket 托管在公司子域，上传的 HTML 还能在该子域运行 JavaScript。
- **后果**：Access+Inline+Content-Type 三条件同时满足 → 在 Bucket 域（sandbox 子域）上跑 JS / 存储型 XSS；还能在 Bucket 域安装 AppCache-manifest，原文称此后在该路径下被访问的所有文件（其他用户上传的 URL）都会泄露给攻击者（原文引用的两份 bounty 报告：`AppCache+cookie-stuffing ... log any access to any accessed file`、`Using HTML through XML+AppCache+cookie-stuffing ... to log any access to any accessed files`）。
- **与 URL 预签名对比**：URL 预签名在定义 Content-Type、访问控制和文件上传时比 POST 策略更宽松，自定义逻辑出错的频率也更高。

## 触发条件

- 应用向浏览器下发对象存储 POST 上传策略（policy 可见于上传表单/前端 JS），conditions 中 Content-Type 使用 starts-with 且为空串或可扩展前缀（如 `image/jpeg`）。
- Access=Yes：policy 允许 `acl: public-read` 或可取得已上传文件的签名 URL；Inline=Yes：policy 未限定 content-disposition（或其可控）。
- `$key` 前缀不含路径分隔符，或所有用户使用同一路径/可放到 Bucket 根。
- Bucket 域名可被浏览器访问（直接访问 `<bucket>.s3...` 或挂公司子域/CDN）。

## 利用步骤

1. 抓取上传 POST 请求（multipart 到 `s3.amazonaws.com` 或 Bucket 域名），base64 解码 `policy`，核对三个维度：Content-Type 的 starts-with 前缀、acl、content-disposition、`$key` 前缀。
2. 选 key：前缀无路径分隔符/公共路径时把对象放到 Bucket 根或共享路径（如 `<prefix>.html` 或 policy 允许的根下文件名）。
3. 选 Content-Type：starts-with 为空时直接 `text/html`；starts-with 为 `image/jpeg` 时用 `image/jpegz;text/html`。
4. 按 policy 抄回 policy、signature、AWSAccessKeyId、acl=public-read（若 policy 允许）等字段，发送上传 HTML 内容（含 `<script>` 或 `<html manifest="...">`）。
5. 用 `https://<bucket 域>/<key>` 访问：HTML 在 Bucket 域内联渲染并执行脚本；或在其中声明 AppCache manifest，让之后在该路径下访问的用户文件访问被记录/暴露给攻击者。

## PoC

```http
POST /<bucket> HTTP/1.1
Host: s3.amazonaws.com
Content-Type: multipart/form-data; boundary=----B

------B
Content-Disposition: form-data; name="key"

<前缀无路径分隔符时可选 Bucket 根/公共路径下的 key>.html
------B
Content-Disposition: form-data; name="acl"

public-read
------B
Content-Disposition: form-data; name="Content-Type"

text/html                       # 或（starts-with image/jpeg 时） image/jpegz;text/html
------B
Content-Disposition: form-data; name="policy"

<原 policy base64>
------B
Content-Disposition: form-data; name="signature"

<原 signature>
------B
Content-Disposition: form-data; name="file"; filename="x.html"
Content-Type: text/html

<html manifest="x.appcache"><script>...</script></html>
------B--
```

（字段与绕过值取自原文；`image/jpegz;text/html` 的浏览器解析按原文表述，未实测。）

## 变体与关联

- 关联（同源问题）：`cloud-object-storage-response-content-type-xss`（公共写 Bucket 上传 HTML + URL 加 `response-content-type=text/html` 强制 HTML 解析）；`cloud-object-storage-bucket-acl-misconfig`（Bucket ACL 公共读写直接上传）。
- 关联（AppCache 其他利用）：`web-generic-cache-poisoning-appcache-fallback-scope-hijack`（AppCache FALLBACK 不限制作用域劫持站点根路由）；`web-generic-xs-leaks-appcache-cache-field-redirect-oracle`。
- 关联（同篇文章）：[[cloud-s3-post-policy-empty-key-prefix-arbitrary-object-overwrite]]（starts-with $key 为空 → 任意覆盖）。
- 变体：$key 前缀含路径分隔符时，若全站用户共用同一路径，同样可把恶意 HTML 放在共享路径；Content-Type starts-with 用其它前缀（如 `image/png`）时同理改成 `image/pngz;text/html`。
- 边界：policy 未定义 ACL 时对象默认私有（Access=No）；content-disposition 被强制 attachment 时内容被下载而非内联；condition 使用精确值 `{"Content-Type": "image/jpeg"}` 时无法追加后缀；现代浏览器已移除 AppCache（Chrome 93 起），AppCache 部分仅影响旧环境。

## 检测与防御

- 检测：审计上传策略——`starts-with $Content-Type` 为空或宽前缀、acl public-read、content-disposition 未设、`$key` 前缀无路径分隔符/全用户共用；Bucket 访问日志中 `Content-Type: text/html` 或带 `;` 参数的可疑 MIME 对象；Bucket 域出现 HTML 响应。
- 防御（原文建议）：按每次上传/每用户生成策略；`$key` 完整定义（唯一随机名 + 随机路径）；`acl` 选 `private` 或不定义；`content-disposition: attachment`；`content-type` 精确设置或不设置（不要用 starts-with）；Bucket 域不与主站/公司子域共用 cookie，或对 Bucket 响应加 `Content-Disposition` 与 `X-Content-Type-Options: nosniff`。
