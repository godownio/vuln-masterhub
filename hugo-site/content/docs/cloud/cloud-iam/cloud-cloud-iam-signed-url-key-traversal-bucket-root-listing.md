---
id: cloud-cloud-iam-signed-url-key-traversal-bucket-root-listing
title: 自定义 URL 签名接口把用户可控 key 拼进对象路径后签名：key=../../../ 路径穿越让签名对象变成 Bucket 根，拿到可列出整个 Bucket（含他人私有对象名）的预签名 GET URL
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: signed-url-key-path-traversal-bucket-root-listing
tags:
- cloud
- aws
- s3
- presigned-url
- signed-url
- path-traversal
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
  verified_at: '2026-12-21T00:16:41+08:00'
  notes: 已对照原文示例1（get-image?key=../../../）核对；示例域名按原文保留；dedup 无重复；无 affected_versions
url: /docs/cloud/cloud-iam/cloud-cloud-iam-signed-url-key-traversal-bucket-root-listing/
draft: false
kb_aliases:
- URL 签名 key 路径穿越
- get-image key=../
- 预签名 URL 列 Bucket
- 签出 Bucket 根列表
- signed URL path traversal bucket listing
- 获取签名 URL 越权列目录
---

## 一句话结论

服务端自行拼接要签名的对象路径时，若 key 参数可被用户控制且未拒绝 `../`，把 key 设为 `../../../` 就会让签名服务为 Bucket 根 URL 签发预签名 GET URL；对 Bucket 根发起签名 GET 会返回对象清单（与公共 list bucket 相同），从而列出 Bucket 里其他用户的私有对象名，再凭名字逐个申请签名读取。

## 原理

- **签名 GET 的语义**：URL 签名/URL 预签名是服务器用长期密钥为某个 GET/PUT/DELETE 请求生成带 `X-Amz-Algorithm=AWS4-HMAC-SHA256` 等参数的临时 URL。对 Bucket 根（path 为 `/`）的签名 GET 等价于 ListObjects——返回 `ListBucketResult`，列出 Bucket 中对象。
- **默认行为**：原文指出，默认情况下"如何获取 Bucket 根目录下已签名的、可以显示 Bucket 文件列表的 GET-URL"——与公开列出 Bucket 基本相同，区别是这个 Bucket 肯定还存着其他用户的私有数据。
- **关键推论**：知道 Bucket 中其它文件名后，也可以为它们请求 URL 签名 → 拥有访问私密文件的权限。因此攻击目标始终是拿 Bucket 根或其它已知文件的签名。
- **本案错误（原文示例 1）**：`https://freehand.example.com/api/get-image?key=abc&document=xyz` 返回 `https://prodapp.s3.amazonaws.com/documents/648475/images/abc?X-Amz-Algorithm=AWS4-HMAC-SHA256...`；服务端在签名前对 URL 做规范化，把 key 拼进 `documents/648475/images/<key>` 路径。把 `key` 设为 `../../../`（配合 document 参数）后拼接路径回退到 Bucket 根：
  ```
  https://freehand.example.com/api/get-image?key=../../../&document=xyz
  → https://prodapp.s3.amazonaws.com/?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA...
  ```
  该 URL 提供 Bucket 中全部文件列表。
- **拿到的收益**：全桶对象名（包括私有文档）→ 对任意已知 key 再调签名接口拿签名 URL → 读私有对象；还能为后续针对性覆盖（配合上传策略漏洞）提供目标名。

## 触发条件

- 应用提供自定义 URL 签名接口，签名对象路径由服务端用用户可控参数拼接（如 `key`、路径片段）后规范化再签名。
- 接口未拒绝/归一化 `../`（或负数层级的路径穿越），且签名范围指向对象级路径（`<prefix>/<key>`）。
- 签名用密钥对该 Bucket 有 GetObject（以及对 Bucket 根的 ListObjects）权限；Bucket 本身非公开可列。

## 利用步骤

1. 找到签发 URL 的接口及参数（如 `get-image?key=<k>&document=<d>`），观察返回的签名 URL 结构，确定 key 在签名路径中的位置（`.../images/<key>`）。
2. 计算回退到 Bucket 根所需的 `../` 层数（按拼接路径深度），例如 `key=../../../`。
3. 请求接口，拿到形如 `https://<bucket>.s3.amazonaws.com/?X-Amz-Algorithm=...` 的 Bucket 根签名 URL。
4. GET 该 URL，解析 XML 对象清单，得到全桶对象名（含私有对象）。
5. 对感兴趣的对象名重复第 1 步申请签名（或用已知路径拼接）→ 读取私有对象内容。

## PoC

```text
# 正常签名（对象路径 = documents/648475/images/ + key）
GET https://freehand.example.com/api/get-image?key=abc&document=xyz
→ https://prodapp.s3.amazonaws.com/documents/648475/images/abc?X-Amz-Algorithm=AWS4-HMAC-SHA256...

# 穿越到 Bucket 根
GET https://freehand.example.com/api/get-image?key=../../../&document=xyz
→ https://prodapp.s3.amazonaws.com/?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA...
# 访问该 URL 返回 Bucket 全部文件列表
```

（域名与参数名来自原文示例，已原样保留；未执行。）

## 变体与关联

- 关联（同篇文章其它签名逻辑漏洞）：[[cloud-cloud-iam-signed-url-url-parser-confusion-bucket-root-listing]]（解析完整 URL 时构造畸形地址签出根）、[[cloud-cloud-iam-temp-signed-redirect-s3-key-root-listing]]（临时签名重定向接口 s3_key=/ → 302 到根签名 URL）、[[cloud-cloud-iam-arbitrary-to-sign-request-signing-any-aws-service]]（直接对 to_sign 任意签名）。
- 关联（其它 Bucket 列表问题）：`cloud-object-storage-bucket-acl-misconfig`（公共读 Bucket 匿名列对象）、`cloud-cloud-iam-s3-anonymous-enum-export-xml-privilege-escalation`。
- 变体：URL 编码穿越（`%2e%2e%2f`）、绝对路径 key（`/` 开头）、`key` 被规范化后再拼目录；以及"知道其它文件名即可为它们请求签名"（对象名泄露后逐个签名读取）。
- 边界：接口对 key 做了严格的 basename/白名单校验则不成立；签名 policy 限制在某个前缀且不允许桶级 List 时，即使签出根 URL 也可能无 List 权限。

## 检测与防御

- 检测：签名接口请求日志中出现 `..`、`%2e%2e`、以 `/` 开头或空白 key；签名 URL 的 canoncial resource 为 Bucket 根（path 为 `/`）却由对象级接口签出；对根签名 URL 的 GET 返回 ListBucketResult。
- 防御（原文）：永远不要基于用户请求参数创建 URL 签名；签名前用 `../` 归一化并校验 key 必须落在预期前缀内（拒绝含 `..`、绝对路径、空段）；签名 scope 使用最小权限（只给 GetObject 且限定前缀），不要给 ListBucket。
