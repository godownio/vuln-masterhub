---
id: cloud-cloud-iam-temp-signed-redirect-s3-key-root-bucket-listing
title: 临时 URL 签名重定向接口：创建 s3_key 可控的记录（s3_key=/），GET /files/<random_key> 即 302 跳到 Bucket 根签名 URL → 列出全桶对象
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: temp-signed-url-redirect-s3-key-root-bucket-listing
tags:
- cloud
- aws
- s3
- signed-url
- presigned-url
- redirect
- bucket-listing
- information-disclosure
- cloud-iam
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-21T00:16:53+08:00'
  notes: 已对照原文示例3与 img04 赏金截图（15000 bounty + 10000 bonus）核对；无作者名/平台名；dedup 无重复，--force 理由成立；无 affected_versions
url: /docs/cloud/cloud-iam/cloud-cloud-iam-temp-signed-redirect-s3-key-root-bucket-listing/
draft: false
kb_aliases:
- s3_key=/ 重定向签名
- 临时签名链接列 Bucket
- random_key s3_key 可控
- /files/<random_key> 302 签名 URL
- temp signed redirect bucket root
---

## 一句话结论

站点"上传后生成临时访问链接"的逻辑若是：客户端先 POST 创建一条带 `random_key` 和用户可控 `s3_key` 的记录，之后 GET `/files/<random_key>` 以 302 跳到该 `s3_key` 的签名 URL——把 `s3_key` 设为 `/`，重定向的 `Location` 就变成 Bucket 根的签名 URL，一次性拿到整个 Bucket 的文件列表。

## 原理

- **业务流（原文示例 3）**：上传文件前先 `POST /api/s3_file/`（Host: secure.example.com）创建记录：
  ```json
  {"id":null,"random_key":"abc-123-def-456-ghi-789","s3_key":"/file.jpg","uploader_id":71957,"employee_id":null}
  ```
  返回同一记录；随后 `https://secure.example.com/files/abc-123-def-456-ghi-789` 会 302 重定向到
  `Location: https://example.s3.amazonaws.com/file.jpg?Signature=i0YZ...`（该 s3_key 的签名 GET URL）。
- **错误点**：`s3_key` 由创建记录的一方自由指定（或未绑定到服务端预生成的路径），且服务端直接为其签发 URL 并作为 302 的 Location。
- **利用**：提交 `{"random_key":"xx1234","s3_key":"/"}`，然后访问 `https://secure.example.com/files/xx1234`，`Location` 变为
  `https://example.s3.amazonaws.com/?Signature=i0YZ...`——Bucket 根的签名 GET，返回全桶文件列表。
- **危害放大**：原文该案例的 Bucket 存着公司全部文档、数百万文件，一次请求泄露全公司文件清单；发现者直接上报，获得赏金（原文截图：$15,000 bounty + $10,000 bonus）。
- **与"知道文件名即可签名"叠加**：列出对象名后再按同样方式生成各对象的签名链接即可读取任意私有文件。

## 触发条件

- 应用有"创建临时签名链接"功能：`random_key`/`s3_key` 等字段可由请求体指定，服务端据此生成预签名 URL 或重定向。
- 访问入口（如 `/files/<random_key>`）会把用户记录的 `s3_key` 拼成或直接签成 `Location`，未限制 `s3_key` 必须以 `/` 开头、必须落在某前缀、不能是根。
- 签名密钥对该 Bucket 有 ListObjects 权限（或 Bucket 允许 Bucket 级 list）。

## 利用步骤

1. 观察正常上传流程：先 `POST /api/s3_file/`（或类似接口）创建 `random_key` + `s3_key` 记录，再访问 `/files/<random_key>` 得到 302 到签名 URL。
2. 修改创建请求：`s3_key` 设为 `/`（或空、`.` 等能指到桶根的路径），`random_key` 自选一个值。
3. 访问 `https://<host>/files/<random_key>`，抓取 302 的 `Location`——应为 `https://<bucket>.s3.amazonaws.com/?Signature=...`（根签名 URL）。
4. GET 该 Location，解析 XML 对象清单，得到全桶对象名（含他人私有数据）。
5. 对目标对象名重复第 2 步（`s3_key` 设为该对象路径）拿签名 URL 读取内容。

## PoC

```http
# 1) 创建记录，把 s3_key 设为 Bucket 根
POST /api/s3_file/ HTTP/1.1
Host: secure.example.com

{"random_key":"xx1234","s3_key":"/","uploader_id":71957,"employee_id":null}

# 2) 访问临时链接
GET https://secure.example.com/files/xx1234 HTTP/1.1
# 响应：
# HTTP/1.1 302
# Location: https://example.s3.amazonaws.com/?Signature=i0YZ...
# 访问该 Location 即得到 Bucket 完整文件列表
```

（接口与字段名来自原文示例，域名已按原文示例保留；未执行。）

## 变体与关联

- 关联（同篇文章其它签名逻辑漏洞）：[[cloud-cloud-iam-signed-url-key-traversal-bucket-root-listing]]（key 路径穿越）、[[cloud-cloud-iam-signed-url-url-parser-confusion-bucket-root-listing]]（畸形 URL 解析）、[[cloud-cloud-iam-arbitrary-to-sign-request-signing-any-aws-service]]（任意 to_sign 签名）。
- 变体：`s3_key` 用 `../`、空串、`//`、绝对对象路径等；重定向接口不检查 `s3_key` 是否属于当前 uploader；创建接口允许更新已有记录的 `s3_key`。
- 关联：`cloud-object-storage-bucket-acl-misconfig`（公共 list）、`pentest/c2/pentest-c2-victim-upload-oss-presigned-dead-drop-relay`（预签名上传死信箱）。
- 边界：`s3_key` 由服务端生成且不可改、或限制前缀、或签名密钥无 List 权限时，无法列桶；若 Bucket 禁用了 Bucket 级 list（policy 只允许 GetObject 前缀）也不成立。

## 检测与防御

- 检测：创建记录接口请求中 `s3_key` 为 `/`、空值、`../` 或非常规路径；`/files/<id>` 的 302 Location 指向 Bucket 根（path 为空/`/`）；对 Bucket 根签名 GET 后大范围下载。
- 防御（原文）：永远不要基于用户的请求参数创建 URL 签名；`s3_key` 应由服务端按 random_key 生成并校验（前缀白名单、拒绝 `/`、拒绝 `..`）；签名用最小权限（限定 GetObject 前缀、不给 ListBucket）；临时链接与上传者身份绑定并短时过期。
