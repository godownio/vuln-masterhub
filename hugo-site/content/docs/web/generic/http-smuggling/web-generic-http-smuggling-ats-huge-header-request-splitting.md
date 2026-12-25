---
id: web-generic-http-smuggling-ats-huge-header-request-splitting
title: Apache Traffic Server 超长 header 请求拆分（CVE-2018-8004）：65535 字节 X 头让 ATS 7 把内嵌请求当作独立请求
type: scenario
domain: web
path: web/generic/http-smuggling
technique: ats-huge-header-request-splitting
tags:
- web
- http-smuggling
- ats
- traffic-server
- request-splitting
- header-length
- cache-poisoning
- cve
cve:
- CVE-2018-8004
affected_versions: Apache Traffic Server 6.0.0–6.2.2、7.0.0–7.1.3（原文通告标记；原文注明 7.1.3 已修复大部分漏洞）
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1239
  verified_at: '2026-12-14T09:49:14+08:00'
  notes: '已对照原文核对：ATS 7.1.1 + nginx 拓扑（8007→8080、8002→80）下，printf 构造约 65534 字符 X 头后接内嵌 GET 请求行，同一连接返回 ATS 400 Invalid HTTP Request 与 X-Location-echo: /index.html?replaced=0&cache=8 的 200 双响应，nginx 直连返回 400，PoC 与原文逐字一致；受影响版本 6.0.0–6.2.2、7.0.0–7.1.3 为原文通告标记，原文并注明 7.1.3 已修复大部分。边界：原文仅证明请求拆分（两响应），未演示完整受害者劫持/缓存投毒链，卡内 confidence medium 且已注明。未验证点：未复跑 docker 实验环境。'
url: /docs/web/generic/http-smuggling/web-generic-http-smuggling-ats-huge-header-request-splitting/
draft: false
kb_aliases:
- CVE-2018-8004
- ATS 请求走私
- Traffic Server 超长 header
- 65535 字节 header 拆分
- ATS Request Splitting
- Huge Header smuggling
---

## 一句话结论

Apache Traffic Server 6.0.0–6.2.2、7.0.0–7.1.3 在处理接近 65535 字节的超长 header 时会把请求拆开：攻击者在一个 GET 的 `X` 头里塞入约 65534 个字符，随后再写一行内嵌的 `GET http://...` 请求行，ATS 7 会为同一个连接返回两个响应（第一个 400 + 内嵌请求的 200），即把内嵌请求当作独立请求处理，构成请求拆分/走私原语。

## 原理

- **CVE-2018-8004 家族**：ATS 的 HTTP 解析器在多个边界条件（超长 header、异常行等）下对请求边界的判断与规范不一致，官方用 4 个补丁修复；本卡是其中「超长 header 触发请求拆分」的变体。
- **触发方式**：第一个请求的 `X` 头值长度接近 65535 字节（原文用 `%65534s` 填充），紧随其后的一行 `GET http://dummy-host7.example.com/index.html?replaced=0&cache=8 HTTP/1.1` 本应属于 header 区/请求体，ATS 7 却把它当作新的请求行处理。
- **观察到的现象**：同一 TCP 连接返回两个响应——第一个是 ATS 的 `400 Invalid HTTP Request`，第二个是经 ATS 转发给 nginx 的 `200 OK`（响应头 `X-Location-echo: /index.html?replaced=0&cache=8` 证明内嵌请求被实际处理），而 nginx 直接收到该请求只返回 400。
- **为什么能成链**：请求拆分是请求走私的基础原语；当 ATS 处于前端/缓存位置且与后端复用连接时，拆分出的请求可绕过前端控制、命中缓存键或影响后续用户请求，形成走私或缓存中毒。
- **边界**：需要 ATS 版本在受影响区间且作为代理/缓存；后端/缓存的具体配置决定最终危害；原文只演示了拆分（两响应），未给出完整的受害者劫持链。

## 触发条件

- 目标链路中存在受影响版本的 ATS（作为反向代理/缓存），且 ATS 与后端复用连接。
- ATS 未限制单行 header 长度或未拒绝超长/畸形 header。
- 攻击者可发送原始 HTTP 字节并观察响应差异。
- 需要实际危害时，链路后方有缓存或存在下一个用户请求。

## 利用步骤

1. 搭建/定位拓扑：ATS 7（如 8007→8080）在前、nginx 在后（8002→80），确认 ATS 版本在受影响区间。
2. 构造请求：GET 一个正常路径，`X` 头填约 65534 个字符，随后直接写一行内嵌的 `GET http://...` 请求行，最后空行结束。
3. 发送后观察响应：ATS 返回 400，同时内嵌请求被处理并返回 200（响应头带 `X-Location-echo` 等回显）。
4. 将内嵌请求换成敏感路径/恶意 Host，结合缓存或 ACL 形成实际危害；测试后恢复正常请求。

## PoC

```bash
printf 'GET_/something.html?zorg2=5_HTTP/1.1\r\n'\
'Host:_dummy-host7.example.com\r\n'\
'X:_"%65534s"\r\n'\
'GET_http://dummy-host7.example.com/index.html?replaced=0&cache=8_HTTP/1.1\r\n'\
'\r\n'\
|tr " " "1"\
|tr "_" " "\
|nc -q 1 127.0.0.1 8007
```

响应（节选）：

```text
HTTP/1.1 400 Invalid HTTP Request
Server: ATS/7.1.1
...
HTTP/1.1 200 OK
Server: ATS/7.1.1
X-Location-echo: /index.html?replaced=0&cache=8
...
```

说明：原文实测 ATS 7 + nginx 组合得到 400 + 200 两个响应，证明请求被拆分；nginx 直连该请求返回 400。未演示完整走私利用链，confidence: medium。

## 变体与关联

- 关联：[[web-generic-http-smuggling-jetty-http09-double-cl-chunk-size-truncation]]——同为中间件解析边界缺陷（长度/截断类）导致请求拆分。
- 关联：[[web-generic-http-smuggling-custom-h111-uint16-length-truncation-pipeline]]——长度字段截断把残余字节当作新请求帧的同类思路。
- 关联：[[web-generic-http-smuggling-front-end-acl-bypass-smuggled-request]]——拆分出的请求绕过前端控制的利用方式。
- 变体：超长 header 可换成其他触发 ATS 边界处理的畸形行；结合 Host 改写可做缓存投毒或开放重定向。
- 边界：ATS 升级到修复版本、限制 header 长度、前后端不复用连接时失效。

## 检测与防御

- 检测：单行 header 长度接近 64KB 的请求；同一连接出现 ATS 400 + 后端 200 的双响应；`X-Location-echo` 等异常回显。
- 检测：代理日志中同一连接被解析出多个请求、内嵌请求的 Host/路径与首请求不一致。
- 防御：升级 Apache Traffic Server 到修复版本（6.2.3+/7.1.4+，以官方通告为准）；限制 header 行长度并拒绝超长头；前端统一规范化畸形请求；禁用前后端连接复用或改用 HTTP/2。
