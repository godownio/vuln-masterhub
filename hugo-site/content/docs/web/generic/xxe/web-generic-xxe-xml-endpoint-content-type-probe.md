---
id: web-generic-xxe-xml-endpoint-content-type-probe
title: 未知端点的盲 XXE 入口判定：按 Content-Type 差分提交（无类型/JSON 返回空、application/xml 返回 XML OK）确认 XML 解析器
type: scenario
domain: web
path: web/generic/xxe
technique: xml-endpoint-content-type-probe
tags:
- xxe
- recon
- content-type
- blind-xxe
- soap
- probing
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1466
  verified_at: '2026-12-21T09:39:32+08:00'
  notes: 已对照原文与图 01-04 核对：GET /notifications 返回 200 application/xml 的 SOAP 模板且 SubscriptionStatus 为 TestRequestCalled；无 Content-Type 的 POST 返回 200 空体（非 405）；Content-Type application/xml 提交 <root><test/></root> 返回同一模板且 SubscriptionStatus 变 OK；application/json 返回空体，据此判定端点按 XML 解析请求体。与原文一致。dedup 仅自身自比，其余 related（如仅收 JSON 接口改 Content-Type 解锁 XML 解析卡，触发与后续链不同）非同链。cve [] 正确，原文无受影响版本。未实测。
url: /docs/web/generic/xxe/web-generic-xxe-xml-endpoint-content-type-probe/
draft: false
kb_aliases:
- XXE 入口探测
- Content-Type 差分探测 XML 端点
- 盲 XXE 端点判定
- application/xml 探测响应差异
- SOAP 通知端点 XXE
---

## 一句话结论

面对不认识的端点，可按响应判定它是否解析 XML：GET 返回 XML（SOAP 风格 SendNotificationResult/SubscriptionStatus 模板）说明它对 XML 说话；再分别以无 Content-Type、application/xml、application/json 提交探测体——只有 application/xml 得到 XML 响应（SubscriptionStatus 变为 OK）且 POST 不被 405 拒绝，即说明该端点按 XML 解析请求体，可继续用外部 DTD 做盲 XXE。

## 原理

- 服务端按 Content-Type（或请求特征）选择解析器；同一探测体换个 Content-Type，响应状态/长度/内容不同就暴露实际解析路径。
- 无 Content-Type 的 POST 返回 200 且空体（不是 405 Method Not Allowed）说明 POST 被该路由接受、只是没按 XML 处理。
- `Content-Type: application/xml` 提交任意合法 XML（`<root><test/></root>`）得到该服务的 XML 响应（原文返回同一个 SOAP 模板、SubscriptionStatus 变为 OK），说明请求体被 XML 解析器读取并回值。
- `Content-Type: application/json` 提交 JSON 得到空体，说明 JSON 不被处理。
- GET 返回 XML 模板（SubscriptionStatus: TestRequestCalled）是「该端点说 XML」的强提示；SOAP/通知类端点是盲 XXE 高发区（响应模板化、不回显）。

## 触发条件

- 对目标端点无文档/参数未知，允许黑盒发包观察；
- 端点响应与请求 Content-Type 相关。

## 利用步骤

1. GET 端点，看响应 Content-Type 与 XML 模板（原文 SubscriptionStatus 为 TestRequestCalled）。
2. POST 空体（不带 Content-Type），看是否 200（不是 405 即接受 POST）。
3. POST `Content-Type: application/xml` + `<root><test/></root>`，看是否返回 XML 且内容有变化（原文 SubscriptionStatus OK）。
4. POST `Content-Type: application/json` + `{"test":"test"}`，看是否被处理（原文空体）。
5. 确认 XML 被解析后，用外部 DTD 指向攻击者 VPS 验证盲 XXE（见通用 OOB 卡）。

## PoC

```http
GET /notifications HTTP/1.1

-> 200 Content-Type: application/xml
   <a:Envelope ...><a:Body><SendNotificationResult ...>
     <SubscriptionStatus>TestRequestCalled</SubscriptionStatus>
   </SendNotificationResult></a:Body></a:Envelope>

POST /notifications HTTP/1.1            (无 Content-Type、空体)
-> 200 Content-Length: 0

POST /notifications HTTP/1.1
Content-Type: application/xml

<?xml version="1.0" encoding="UTF-8"?><root><test/></root>
-> 200 Content-Type: application/xml ... <SubscriptionStatus>OK</SubscriptionStatus>

POST /notifications HTTP/1.1
Content-Type: application/json

{"test":"test"}
-> 200 Content-Length: 0
```

## 变体与关联

- 同族卡「只收 JSON 的接口改 Content-Type 为 application/xml 触发 XML 解析」：[[web-generic-xxe-json-content-type-switch-local-dtd-docbookx-error-read]]（该卡后续走本地 DTD 报错回显；本卡是端点原生说 XML、以差分探测确认入口）。
- 确认入口后的盲 XXE OOB：[[web-generic-xxe-oob-exfil]]；FTP userinfo 外带：[[web-generic-xxe-ftp-userinfo-user-command-oob-exfil]]。

## 检测与防御

- 检测：同一端点短时间内出现多种 Content-Type 的探测；XML 请求体含 DOCTYPE/ENTITY。
- 防御：不解析用户 XML 的端点显式拒绝 XML；必须解析时禁用 DOCTYPE 与外部实体。
