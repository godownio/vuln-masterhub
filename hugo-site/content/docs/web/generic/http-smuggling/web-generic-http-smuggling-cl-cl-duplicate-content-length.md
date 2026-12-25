---
id: web-generic-http-smuggling-cl-cl-duplicate-content-length
title: CL.CL 双 Content-Length 请求走私：前端按第一个长度放行、后端按第二个截断，剩余字节成为下一请求前缀
type: scenario
domain: web
path: web/generic/http-smuggling
technique: cl-cl-duplicate-content-length-desync
tags:
- http-smuggling
- cl-cl
- content-length
- duplicate-header
- desync
- http1
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1251
  verified_at: '2026-12-14T13:23:33+08:00'
  notes: 已对照原文与全部图片核对：双CL取值分歧原理、CL:8/CL:7 PoC 与原文一致；原文实测仅双CL同值探测且前端报400仍转发，不同值分歧未在原文实测；走私未本机复现。
url: /docs/web/generic/http-smuggling/web-generic-http-smuggling-cl-cl-duplicate-content-length/
draft: false
kb_aliases:
- CL.CL
- CL-CL 请求走私
- 双 Content-Length 走私
- 重复 Content-Length 头
- double Content-Length smuggling
---

## 一句话结论

同一请求携带两个不同值的 `Content-Length` 时，若前端代理取第一个值、后端源站取第二个值（或取值方向相反），前端按自己的长度认为请求完整并整包转发，后端按另一个更短的长度读完即结束，多出的字节留在 keep-alive 连接缓冲区里成为下一请求的前缀，实现请求走私。

## 原理

- HTTP 规范用 `Content-Length` 定义请求体边界；RFC 7230 第 3.3.3 节要求同一请求出现多个不同值的 `Content-Length` 时返回 400。部分服务器不严格实现该检查，各自取其中一个值。
- 前端代理与后端源站对重复 CL 的取值策略可能不同（常见组合是一个取第一个、另一个取最后一个），导致两者对「请求在哪里结束」判断不一致。
- 前端按自己的 CL 认为请求已完整，经反向代理到源站的 keep-alive 连接把整包转发；后端按另一个更小的 CL 读完就生成响应，剩余字节留在连接缓冲区，等待与后续复用该连接的正常用户请求拼接。
- 拼接后的下一请求被加上了攻击者控制的前缀（例如 `aGET /index.html HTTP/1.1`），后端返回方法不存在之类的错误，说明剩余字节被当成了新请求；进一步可把前缀换成完整的管理请求，绕过前端 WAF/ACL 或污染其他用户的请求。
- 为什么成立：安全边界（前端对请求边界的判断）与实际执行（后端对同一字节流的解析）不一致，而连接复用让攻击者的字节进入受害者请求之前。

## 触发条件

- 前端和后端都接受重复 `Content-Length` 头，未按 RFC 返回 400，且两者取值策略不同。
- 前端与后端之间复用 keep-alive 连接（反向代理→源站是常态）。
- 攻击者能发送原始 HTTP 请求并控制两个 CL 的值（Burp Repeater 需关闭 `Update Content-Length`，否则工具会重算并覆盖手写值）。
- 存在值得绕过的前端 WAF/ACL 或需要劫持的后续请求。

## 利用步骤

1. 在 Burp Repeater 关闭 `Update Content-Length`，手写两个不同值的 `Content-Length` 头。
2. 让第一个 CL 覆盖整个 body（含走私前缀），第二个 CL 只覆盖合法 body 部分，使多出的字节正好是下一请求的起始片段。
3. 在同一连接上紧接着发送一个正常请求（Repeater tab group 用 `Send group in sequence (single connection)` 发送）。
4. 观察正常请求的响应是否变成方法错乱/404/异常页面，确认剩余字节被后端当成了下一请求的前缀。
5. 把前缀替换为完整的走私请求（如 `GET /admin HTTP/1.1`），按需补尾随头吸收后续请求的剩余头，完成绕过/劫持。

## PoC

原文示例（`\r\n` 为行结束符）：

```text
POST / HTTP/1.1\r\n
Host: test.com\r\n
Content-Length: 8\r\n
Content-Length: 7\r\n
\r\n
12345\r\n
a
```

Body 共 8 字节：`12345\r\n`（7 字节）加 `a`（第 8 字节）。前端取 CL=8，认为请求完整并转发；后端取 CL=7，读完 `12345\r\n` 即结束，`a` 留在缓冲区。随后正常用户请求 `GET /index.html HTTP/1.1` 到达时被拼成 `aGET /index.html HTTP/1.1`，后端返回类似 `aGET request method not found` 的错误，走私成立。

说明：PoC 按原文整理，未在本机复现；不同产品取第一个/最后一个 CL 的策略不同，需先用无害探测请求确认方向。

## 变体与关联

- 取值方向可反转：前端取最后一个、后端取第一个时，把大值放在后面即可。
- 原文测试中前端对重复 CL 返回 400，但仍把完整 POST 转发给了后端——前端报错不等于后端没收到，判断是否可利用应以后端日志/实际效果为准。
- 关联：[[web-generic-http-smuggling-cl-te-basic-chunk-prefix]]、[[web-generic-http-smuggling-te-cl-basic-chunk-prefix]]、[[web-generic-http-smuggling-te-te-obfuscated-transfer-encoding]]（CL/TE 边界分歧家族）、[[web-generic-http-smuggling-jetty-http09-double-cl-chunk-size-truncation]]（Jetty 双 CL，CVE-2017-7657）、[[web-generic-http-smuggling-haproxy-cve-2021-40346-content-length-overflow]]（CL 长度整数溢出导致的同类边界错位）。
- 边界：任一端按 RFC 拒绝重复且冲突的 CL（400 并关闭连接）时该变体不成立；两端取同一个值（含两个相同值）时不产生分歧。

## 检测与防御

- 检测：同一请求出现多个 `Content-Length` 头；前端与后端日志中同一连接上的请求数/路径不一致；响应出现 `aGET` 类方法错乱；Burp 中单连接序列发送时第二个响应异常。
- 防御：按 RFC 7230/9112 拒绝重复且冲突的 CL（返回 400 并关闭连接）；前端转发前重新序列化/规范化请求头；前后端使用一致的 HTTP 解析实现；禁用不必要的后端连接复用。
