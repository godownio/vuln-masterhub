---
id: cloud-s3-post-policy-empty-key-prefix-arbitrary-object-overwrite
title: S3/对象存储浏览器直传 POST 策略的条件 starts-with $key 为空串：任意 key 都通过校验，可向 Bucket 任意路径上传并覆盖已有对象
type: scenario
domain: cloud
path: cloud
technique: s3-post-policy-empty-key-starts-with-arbitrary-overwrite
tags:
- cloud
- s3
- object-storage
- post-policy
- upload-policy
- starts-with
- arbitrary-overwrite
- misconfiguration
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-21T00:16:26+08:00'
  notes: 已对照原文 policy 示例与 img01 POST 请求核对；无真实 bucket/域名/作者名；dedup 仅自身重复，--force 的 append_scenario 理由成立；无 affected_versions
url: /docs/cloud/cloud-s3-post-policy-empty-key-prefix-arbitrary-object-overwrite/
draft: false
kb_aliases:
- starts-with $key 为空
- S3 POST Policy 任意 key
- Bucket 上传策略覆盖对象
- 上传策略 starts-with 空串
- POST policy arbitrary key overwrite
- bucket upload policy key condition
---

## 一句话结论

对象存储（AWS S3、Google Cloud Storage）的浏览器直传 POST 策略（policy）用 `["starts-with", "$key", ""]` 约束上传路径时，空前缀意味着任何 key 都满足条件：只要拿到这份已签名的 policy/signature，攻击者就能把对象写到 Bucket 任意位置，并覆盖任意已有对象（前提是知道/能猜出对象名）。

## 原理

- **Bucket 上传策略（POST Policy）**：服务端生成一个 JSON 策略（`expiration` + `conditions`），用密钥签名后连同 policy、signature、AWSAccessKeyId 一起发给浏览器；客户端直接向 Bucket 端点（如 `s3.amazonaws.com`）POST `multipart/form-data`，存储服务校验上传字段（key、Content-Type、acl 等）与 policy 的 conditions 是否匹配，匹配才接受。
- **原文 policy 示例**：

  ```json
  {
   "expiration": "2018-07-31T13:55:50Z",
   "conditions": [
    {"bucket": "bucket-name"},
    ["starts-with", "$key", "acc123"],
    {"acl": "public-read"},
    {"success_action_redirect": "https://dashboard.example.com/"},
    ["starts-with", "$Content-Type", ""],
    ["content-length-range", 0, 524288]
   ]
  }
  ```

- **`starts-with` 语义**：`["starts-with", "$key", "prefix"]` 要求表单字段 key 以 prefix 开头。prefix 为空串 `""` 时任何 key 都通过 → 可上传到 Bucket 任意路径、覆盖任意对象（原文列出的第 1 类错误）。
- **可访问性/内联（原文的判定维度）**：`Access=Yes`——policy 的 acl 被定义为 `public-read`，或能拿到上传文件的预签名 URL；policy 中上传但未定义 ACL 的对象默认私有。`Inline=Yes`——content-disposition 可控或未在 policy 中定义（默认内联提供）。
- **利用边界**：如果 Bucket 只用来上传从不公开、后续才使用的 UUID 命名对象，且攻击者没有 list 权限、不知道 Bucket 内其他对象名，则"能写任意 key"难以落到覆盖具体对象上；"知道目标对象名"是覆盖生效的关键。
- **与预签名 URL 的区别**：POST policy 只允许上传；URL 预签名/URL 签名能做什么取决于签名时定义的 HTTP 方法（可 GET/PUT/DELETE，且对 Content-Type、ACL 等更宽松）。

## 触发条件

- 应用使用对象存储浏览器直传（POST policy），且 policy conditions 对 `$key` 使用 `starts-with` 且前缀为空（或前缀覆盖任意目标路径）。
- 攻击者能拿到某次上传的 policy 与 signature（从页面 JS、上传表单、回包或移动端 API 抓包获取），且未过期。
- Bucket 中存在攻击者知道名称或可预测路径的对象（覆盖目标）。

## 利用步骤

1. 抓包上传请求或阅读页面 JS，找到 POST 到 `s3.amazonaws.com`（或 `<bucket>.s3.<region>.amazonaws.com`）的 multipart 表单，记录 `key`、`AWSAccessKeyId`、`policy`（base64 JSON）、`signature`、`acl`、`Content-Type`、`success_action_redirect` 等字段。
2. base64 解码 `policy`，查看 conditions 中 `["starts-with", "$key", "..."]` 的前缀是否为空串（或足够宽）。
3. 保留 policy、signature 等字段原样，把表单里 `key` 改为想覆盖的对象名（如 `target/existing-file.json`）；其余受条件约束字段（acl、Content-Type、content-length-range）按 policy 要求填写。
4. 发送 multipart POST；返回 204/303 或跳转到 `success_action_redirect` 即表示该对象已被替换。
5. 若目的是上传恶意对象而非覆盖：可选任意路径（受其它条件约束），若 policy 允许 `acl public-read` 还可直接公开托管内容（配合内容类型问题可进一步 XSS，见关联卡）。

## PoC

```http
POST /bucket-name HTTP/1.1
Host: s3.amazonaws.com
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary...

------WebKitFormBoundary...
Content-Disposition: form-data; name="key"

<任意目标对象名，例如 target/existing-file.json>   # policy 前缀为空时任意 key 均合法
------WebKitFormBoundary...
Content-Disposition: form-data; name="policy"

<base64 的 policy JSON，conditions 含 ["starts-with", "$key", ""]>
------WebKitFormBoundary...
Content-Disposition: form-data; name="signature"

<原样复用>
------WebKitFormBoundary...
Content-Disposition: form-data; name="file"; filename="x.bin"
Content-Type: application/octet-stream

<内容>
```

（表单字段名与结构来自原文截图的 POST 请求；未执行。）

## 变体与关联

- 变体：`starts-with $key` 前缀有值但无路径分隔符、或所有用户共用同一路径 → 可把对象放进 Bucket 根/公共路径并配合 Content-Type 绕过做 HTML 托管，见 [[cloud-s3-post-policy-weak-content-type-key-prefix-html-upload-bucket-xss-appcache]]。
- 关联：`cloud-object-storage-bucket-acl-misconfig`（Bucket ACL 公共读写时无需 policy 直接 PUT）、`cloud-object-storage-response-content-type-xss`（公共写 + `response-content-type` 覆盖 XSS）。
- 防御（原文建议）：按每次上传请求或至少按每个用户生成一份策略；`$key` 必须有完整定义（唯一随机文件名 + 随机路径）；`acl` 选 `private` 或不定义；`content-disposition` 优选 `attachment`；`content-type` 明确设置或不设置（不要用空的 starts-with）。

## 检测与防御

- 检测：审计上传 policy conditions：`$key` 的 starts-with 为空/过短、acl=public-read、Content-Type starts-with 为空、过期时间过长、一份 policy 被多个不同 key 复用；对象存储访问日志中同一 policy 签名的多次上传覆盖不同对象。
- 防御：`$key` 用完整、唯一、随机路径（UUID + 随机目录）；policy 每次上传独立生成并短时过期；`acl` 私有/不设；`content-disposition: attachment`；Bucket 开启版本控制与对象锁，保留被覆盖前的版本；对覆盖已有对象的 PUT/POST 告警。
