---
id: cloud-cloud-iam-signed-url-url-parser-confusion-bucket-root-listing
title: URL 签名接口接收完整对象 URL 再解析出 bucket/key：构造畸形地址（如 https://.x./<bucket>）让解析结果错位成路径式 Bucket 根，签出可列全桶的预签名 URL
type: scenario
domain: cloud
path: cloud/cloud-iam
technique: signed-url-full-url-parser-confusion-bucket-root-listing
tags:
- cloud
- aws
- s3
- signed-url
- presigned-url
- url-parsing
- bucket-listing
- information-disclosure
- cloud-iam
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-21T00:16:47+08:00'
  notes: 已对照原文示例2（https://.x./example-bucket 解析错位签出 s3.amazonaws.com//example-bucket）核对；dedup 无重复，--force 理由成立；无 affected_versions
url: /docs/cloud/cloud-iam/cloud-cloud-iam-signed-url-url-parser-confusion-bucket-root-listing/
draft: false
kb_aliases:
- 签名接口 URL 解析欺骗
- s3_url_signature 畸形 URL
- 完整 URL 提取 bucket key 错位
- 路径式 Bucket URL 签名
- signed url parser confusion
- URL extraction bucket root listing
---

## 一句话结论

当 URL 签名接口接收用户提交的"完整对象 URL"、在服务端把它拆成 bucket 与 key 再改为路径式（`s3.amazonaws.com/<bucket>/<key>`）签名时，畸形 URL 可让拆解结果错位——原文用 `https://.x./<bucket>` 得到 `https://s3.amazonaws.com//<bucket>?...` 这样的签名 URL，访问即返回 Bucket 的完整文件列表。

## 原理

- **接口形态（原文示例 2）**：`POST /api/file_service/file_upload_policies/s3_url_signature.json`，请求体 `{"url":"https://example-bucket.s3.amazonaws.com/dir/file.png"}`，服务端"解析 URL 并将其部分附加到 URL 签名"，返回形如
  `{"signedUrl": "https://s3.amazonaws.com/example-bucket/dir/file.png?X-Amz-Algorithm=AWS4-HMAC..."}`
  ——即把虚主机式（virtual-hosted）URL 改写成路径式（path-style）Bucket URL 后签名。
- **解析错位**：S3 Bucket 既可用 `<bucket>.s3.amazonaws.com/<key>`（虚主机式）也可用 `s3.amazonaws.com/<bucket>/<key>`（路径式）访问；服务端正则/URL 解析若直接按分隔符切分用户提交的 URL，畸形输入会让 bucket 与 key 的切分同时失准。
- **原文构造**：提交
  `{"url":"https://.x./example-bucket"}`（主机部分故意写坏、路径写 bucket 名）
  返回
  `{"signedURL":"https://s3.amazonaws.com//example-bucket?X-Amz-Algorithm=AWS4-HMAC..."}`
  原文称"此 URL 将显示 Bucket 的完整文件列表"。
- **危害**：签名 URL 落到 Bucket 根（bucket 级 List）→ 列全桶对象（含他人私有文件），再逐名申请签名读取。

## 触发条件

- 存在"传完整 URL、服务端解析出 bucket/key 后签发预签名 URL"的接口。
- 解析逻辑是朴素字符串/正则切分，未做 URL 规范化与白名单校验（允许任意 host、空主机、双斜杠等）。
- 签名所用密钥对该 Bucket 有 ListObjects 权限，或 Bucket 允许 list。

## 利用步骤

1. 抓到签名接口的请求格式（如 `{"url":"https://<bucket>.s3.amazonaws.com/<path>"}`）及返回结构（`signedUrl`）。
2. 观察服务端把虚主机式改写为路径式：`https://s3.amazonaws.com/<bucket>/<key>?...`。
3. 构造畸形 URL：主机段使用无意义/空标签（如 `https://.x./<bucket>`），把 bucket 名放到路径段，使解析出的 bucket/key 错位。
4. 提交后检查返回的签名 URL 是否为 Bucket 根形式（`https://s3.amazonaws.com//<bucket>?...` 或路径为空）。
5. 访问该签名 URL，解析 ListBucketResult 得到全桶对象名，再逐名请求签名读取私有对象。

## PoC

```http
POST /api/file_service/file_upload_policies/s3_url_signature.json HTTP/1.1
Host: sectest.example.com

{"url":"https://example-bucket.s3.amazonaws.com/dir/file.png"}
# -> {"signedUrl":"https://s3.amazonaws.com/example-bucket/dir/file.png?X-Amz-Algorithm=AWS4-HMAC..."}

{"url":"https://.x./example-bucket"}
# -> {"signedURL":"https://s3.amazonaws.com//example-bucket?X-Amz-Algorithm=AWS4-HMAC..."}
# 访问该 URL 显示 Bucket 完整文件列表（原文结论）
```

（端点为原文示例域名/参数名；未执行。）

## 变体与关联

- 关联（同篇文章其它签名逻辑漏洞）：[[cloud-cloud-iam-signed-url-key-traversal-bucket-root-listing]]（key 参数 `../../../` 穿越签名根）、[[cloud-cloud-iam-temp-signed-redirect-s3-key-root-listing]]、[[cloud-cloud-iam-arbitrary-to-sign-request-signing-any-aws-service]]。
- 变体：其它解析器混淆输入——用户信息段（`https://<bucket>@evil/`）、反斜杠、URL 编码斜杠（`%2f`）、大小写 scheme、带端口、带片段/查询串的 URL、IPv6 字面量主机；目标都是让 bucket/key 切分与签名端不一致。
- 关联：`cloud-object-storage-bucket-acl-misconfig`（公共 list）、`cloud-s3-presigned-url-vpce-bypass`（预签名 URL 组合绕过）。
- 边界：接口若只接受 key 而非完整 URL、或对 host 做严格白名单、对解析结果再做 bucket 白名单，则不成立；签名密钥无 List 权限时根签名也列不出。

## 检测与防御

- 检测：签名接口收到 host 为空/非预期/带 `@`/`%2f` 等畸形 URL；返回的签名 URL 的 bucket/key 与请求中的对象不一致或出现双斜杠/空 key；对 Bucket 根的签名 GET。
- 防御（原文）：永远不要基于用户请求参数创建 URL 签名；不要接受用户传入的完整 URL 去反推 bucket/key，改为由服务端按内部记录确定 bucket 与 key；如必须解析 URL，用标准解析器并做 host 白名单、路径规范化与 `..`/空段拒绝；签名权限最小化（限定前缀、不给 ListBucket）。
