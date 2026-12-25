---
id: web-generic-http-smuggling-tomcat-http10-te-ignored-differential
title: Tomcat CVE-2021-33037：HTTP/1.0 请求忽略 Transfer-Encoding，与前端代理形成 TE-CL 请求走私
type: scenario
domain: web
path: web/generic/http-smuggling
technique: tomcat-http10-transfer-encoding-ignored-smuggling
tags:
- http
- smuggling
- request-smuggling
- tomcat
- transfer-encoding
- content-length
- te-cl
- proxy
cve:
- CVE-2021-33037
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
affected_versions: Apache Tomcat 10.0.0-M1-10.0.6；9.0.0.M1-9.0.46；8.5.0-8.5.66（文中标注，修复于 9.0.48）
verification:
  verified_by: verifier-V895
  verified_at: '2026-11-17T08:14:46+08:00'
  notes: 已对照原文与 13 张图核对：图01 Tomcat 公告确认影响因素（HTTP/1.0 忽略 TE、尊重 identity、未保证 chunked 为最终编码）与三区间 10.0.0-M1-10.0.6/9.0.0.M1-9.0.46/8.5.0-8.5.66，且明确 Fixed in 9.0.48、9.0.47 发布投票未通过不列入修复版本，affected_versions 写法准确；图06/09 prepareRequest 中 if(http11==true) 门控、图07 identity 跳过/chunked 加 CHUNKED_FILTER/其他 501、图10 HTTP/1.0 下 CL>=0 走 IDENTITY_FILTER 均与卡一致；图03/04 复现 a=b 与 a=b\r\n0\r\n 一致；图12 tcpdump 证实 nginx 解析 TE 后以 Content-Length:4、&a=b 转发。机制描述（前端代理按 TE、Tomcat 按 CL 的定界差异，特定配置下演变为 TE-CL）与原文一致。未复跑。
url: /docs/web/generic/http-smuggling/web-generic-http-smuggling-tomcat-http10-te-ignored-differential/
draft: false
kb_aliases:
- CVE-2021-33037
- Tomcat HTTP 请求走私
- HTTP/1.0 Transfer-Encoding
- Http11Processor prepareRequest http11
- TE-CL 走私
- Tomcat 忽略 TE
---

## 一句话结论

Tomcat 的 `Http11Processor.prepareRequest()` 只在请求协议为 HTTP/1.1 时解析 `Transfer-Encoding`，HTTP/1.0 请求会忽略 TE 转而按 `Content-Length`/identity 读取 body；当前端反向代理按 TE: chunked 解析同一请求时，两端 body 边界不一致，形成 TE-CL 型 HTTP 请求走私。

## 原理

- 漏洞公告给出的三个条件：客户端声明只接受 HTTP/1.0 响应时 Tomcat 错误忽略 `Transfer-Encoding`；Tomcat 尊重 `identity` 编码；Tomcat 不确保存在时 `chunked` 是最终编码。
- 源码层：`org.apache.coyote.http11.Http11Processor#prepareRequest` 中处理 TE 的代码被 `if (http11 == true)` 保护；HTTP/1.0 请求（`http11 == false`）直接跳过 TE 解析，随后进入 `Content-Length` 解析分支：若 CL >= 0 则 `inputBuffer.addActiveFilter(IDENTITY_FILTER)`，即按固定长度读 body，chunked 分块框架（`4\r\n...\r\n0\r\n\r\n`）被当作普通数据。
- HTTP/1.1 时同一请求会走 TE 分支：`addInputFilter` 对 `identity` 直接跳过，对 `chunked` 添加 `CHUNKED_FILTER` 并设置 `contentDelimitation=true`，因此 `request.getParameter("a")` 得到解码后的 `b`。
- HTTP/1.0 时 TE 被忽略，后端按 `Content-Length: 14` 读取原始 body `4\r\n&a=b\r\n0\r\n`，`a` 的取值为 `b\r\n0\r\n`——chunk 框架混入参数值，证明两端对 body 长度/语义理解不一致。
- 走私成立需要前端与后端解析差异：nginx 等代理会解析 HTTP/1.0 请求中的 `Transfer-Encoding: chunked`（文中 tcpdump 显示 nginx 解码后向 Tomcat 转发 `Content-Length: 4` 与 `&a=b`）；在代理保留 TE/原始 body 或转发方式不同的特定配置下，前端认为被 chunked 截断/丢弃的字节会被 Tomcat 按 CL 当作本请求数据甚至下一请求的开头，形成 TE-CL 走私。
- 根因是协议版本门控导致同一请求在前后端选择不同 body 定界器；RFC 7230 要求实现方正确处理带 TE 的请求，Tomcat 把“HTTP/1.0 不支持 TE”理解成了“HTTP/1.0 忽略 TE”。

## 触发条件

- Apache Tomcat 版本落在受影响区间（文中：10.0.0-M1-10.0.6、9.0.0.M1-9.0.46、8.5.0-8.5.66；修复于 9.0.48）。
- 前端存在会解析 HTTP/1.0 `Transfer-Encoding` 的反向代理/CDN/WAF，且与 Tomcat 对 body 定界理解不同。
- 攻击者可发送自定义 HTTP/1.0 请求并同时控制 `Transfer-Encoding` 与 `Content-Length`。
- 后端有可被走私请求触发的敏感行为（绕过前端 ACL、缓存投毒、劫持他人请求等），否则仅是解析差异。

## 利用步骤

1. 探测：对目标发送 HTTP/1.1 与 HTTP/1.0 两个版本的同一 chunked 请求，对比参数回显/响应长度，确认 HTTP/1.0 下 TE 被忽略（参数值中出现 chunk 框架字节）。
2. 确认前端代理行为：抓包或对比直连与经代理的响应，判断代理是否解析 TE、是否保留 TE 头/原始 body。
3. 构造走私请求：在 HTTP/1.0 请求中同时给出 `Transfer-Encoding: chunked` 与 `Content-Length`，把希望被后端当作下一请求/额外参数的字节放入 body 的 chunk 框架之后或前缀中，使代理与 Tomcat 对边界判断分离。
4. 发送后观察后续请求是否被污染（前端 ACL 绕过、命中他人会话/缓存），或用差异响应确认走私生效。
5. 按实际代理实现调整 CL 与 chunk 大小，使 Tomcat 读取的字节恰好包含完整恶意前缀。

## PoC

直连 Tomcat 的解析差异验证（Tomcat 9.0.35，后端 `request.getParameter("a")`）：

```http
POST /http10.jsp HTTP/1.1
Host: localhost:8080
Content-Type: application/x-www-form-urlencoded
Content-Length: 14
Transfer-Encoding: chunked

4
&a=b
0

```

HTTP/1.1 响应参数 `a=b`；把请求行改为 `POST /http10.jsp HTTP/1.0` 后，参数 `a` 变为 `b\r\n0\r\n`，证明 TE 被忽略、按 CL 读取。

经 nginx 反代时，nginx 会解析该 HTTP/1.0 请求的 TE 并以 `Content-Length: 4`、body `&a=b` 转发给 Tomcat（文中 tcpdump 验证）；在代理不重新定界/保留 TE 的配置下即演变为 TE-CL 走私。

## 变体与关联

- 变体：`Transfer-Encoding: identity` 被 Tomcat 直接跳过，或 `chunked, identity`（chunked 非最终编码）被接受，都可能放大前后端差异。
- 变体：前端为 CDN/WAF 时，走私可用于绕过其对 body 的检查或投毒缓存。
- 关联：[[web-generic-http-smuggling-unknown-te-cl-differential]]（未知 TE 导致代理 chunked、后端回退 CL 的同类差异）、[[web-generic-http-smuggling-cl-te-basic-chunk-prefix]]（CL-TE 基础构造）。

## 检测与防御

- 检测：HTTP/1.0 请求同时带 `Transfer-Encoding` 与 `Content-Length`；参数值中出现 `\r\n0\r\n` 等 chunk 框架；同一连接前后请求响应错位、出现非预期 400/501。
- 防御：升级 Tomcat 到修复版本（文中标注 9.0.48；9.0.47 因发布投票未通过不包含修复）。
- 防御：在反向代理/WAF 层拒绝 HTTP/1.0 请求携带 `Transfer-Encoding`，或统一重写为 HTTP/1.1 并重新序列化请求；遇到 TE 与 CL 同时存在直接拒绝。
- 加固：代理与后端保持一致的请求规范化策略；监控请求走私特征流量。
