---
id: web-generic-http-smuggling-host-header-internal-vhost-api-takeover
title: 请求走私改 Host 头跨虚拟主机直达内部 API：补 X-Forwarded-Proto 修正重定向、缺外网标记头即被当内网请求，伪造服务网关身份头拿下内部接口
type: scenario
domain: web
path: web/generic/http-smuggling
technique: request-smuggling-host-header-internal-vhost-api-takeover
tags:
- http-smuggling
- host-header
- virtual-host
- internal-api
- header-spoofing
- access-control-bypass
- x-forwarded-proto
- te-te
- http1
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1285
  verified_at: '2026-12-15T04:32:08+08:00'
  notes: 已对照原文及图片核对：Host 头跨虚拟主机、X-Forwarded-Proto 修正、外网标记头与网关身份头报文与原文一致；未复现
url: /docs/web/generic/http-smuggling/web-generic-http-smuggling-host-header-internal-vhost-api-takeover/
draft: false
kb_aliases:
- 走私跨虚拟主机访问内部 API
- Host header smashing into internal vhost
- 走私改 Host 打内部服务
- 内部网关身份头伪造
- Service-Gateway-Is-Newrelic-Admin
- 前端反代按 Host 路由走私绕过
---

## 一句话结论

前端反向代理按 `Host` 头把请求分发到多个内部系统、后端又信任"流量只能来自前端"时，用 CL.TE/TE.CL 请求走私把带内部 `Host` 的请求送进后端连接，即可绕过前端路由与访问控制直达内部 vhost；再按头反射结果补上前端才会注入的内部头（`X-Forwarded-Proto: https` 修正 301、保持缺失 `x-nr-external-service` 让后端误判为内网来源、伪造 `Service-Gateway-*` 管理员身份头），就能以管理员身份调用内部 API。

## 原理

- 统一入口前端（案例为 `login.newrelic.com`）是反向代理：按 `Host` 头把请求转发给不同的内部系统/vhost（如 `staging-alerts.newrelic.com`、`alerts.newrelic.com`）。外网正常请求只能到达公网域名对应的应用。
- 请求走私的第二个请求由后端在已建立的连接上解析，前端看不到它的 `Host`；因此攻击者可在走私请求里写任意内部 `Host`，借后端的解析层把请求"路由"到前端本不会放行的内部虚拟主机。
- 内部服务把"到达我的请求必来自前端/内网"当作安全边界：前端为来自互联网的请求附加标记头（案例中为 `x-nr-external-service: external`），走私请求不经过前端头重写、自然没有该头，后端据此认为请求来自内网。攻击者若自己补 `x-nr-external-service: 1` 反而得到 403——说明该头只能由前端设置。
- 走私请求缺少前端通常会加的协议/TLS 头，内部服务会认为是 HTTP 请求并 301 到 https；用之前头反射探测观察到的 `X-Forwarded-Proto: https` 补上即可抵消。
- 内部 API 用网关头做授权：带上 `Service-Gateway-Account-Id` 与 `Service-Gateway-Is-Newrelic-Admin: true`（头名来自此前侦察/泄漏）即可返回管理员身份 JSON。
- 为什么成立：HTTP 请求边界由后端 chunked 解析决定，走私请求对前端不可见；挡在前面的前端路由、Host 校验、来源标记与 ACL 全部只基于"它看到的那一个请求"，对走私出来的第二个请求无效。

## 触发条件

- 存在 CL.TE / TE.CL（含重复 TE 等 TE.TE 混淆）走私原语，前后端复用连接或后端会把同一连接上的后续请求当作新请求处理。
- 前端是反向代理且按 `Host` 头路由到多个内部 vhost / 内部 API。
- 内部服务只信任前端的网络位置与注入头（来源标记、`X-Forwarded-*`、网关身份头），不校验请求是否真的经过前端。
- 能得知前端注入的内部头名称（通过"走私 + 反射参数"的头泄漏，或公开文档/历史资料）。
- 内部端点对 HTTP→HTTPS 做 301 重定向，需要用 `X-Forwarded-Proto` 修正。

## 利用步骤

1. 先做"走私 + POST 参数反射"探测前端重写：让后端把下一个正常请求的请求行与头回显成参数值，收集前端追加的头（如 `X-Forwarded-Proto`、`X-Forwarded-For`、`x-nr-external-service: external`）。
2. 把走私请求的 Host 换成内部 vhost 主机名（如 `GET / HTTP/1.1` + `Host: staging-alerts.newrelic.com`）；若返回 301 到 `https://...`，说明后端以为请求走 HTTP，加上 `X-Forwarded-Proto: https` 重发，拿到正常响应。
3. 访问内部端点（案例为 `/revision_check`）：响应 `Not authorized with header:` 提示需要某个授权头；尝试自己补 `x-nr-external-service: 1` 得到 403，确认该头由前端为外网请求设置、而走私请求缺它已被当作内网请求。
4. 依据此前掌握的内部网关头名，构造内部 API 请求：`POST /internal_api/<account_id>/session HTTP/1.1`、`Host: alerts.newrelic.com`、`X-Forwarded-Proto: https`、`Service-Gateway-Account-Id: <account_id>`、`Service-Gateway-Is-Newrelic-Admin: true`。
5. 响应 JSON 出现 `"is_newrelic_admin": true` 与 `"current_account_id"` 即拿到内部 API 管理员身份，继续调用内部其他接口。

## PoC

```http
POST /login HTTP/1.1
Host: login.newrelic.com
Content-Length: 564
Transfer-Encoding: chunked
Transfer-encoding: cow

0

POST /internal_api/934454/session HTTP/1.1
Host: alerts.newrelic.com
X-Forwarded-Proto: https
Service-Gateway-Account-Id: 934454
Service-Gateway-Is-Newrelic-Admin: true
Content-Length: 6

x=123
```

预期响应：

```http
HTTP/1.1 200 OK

{
  "user": { "account_id": 934454, "is_newrelic_admin": true },
  "current_account_id": 934454
}
```

说明：外层用重复 `Transfer-Encoding`（`chunked` + 未知值 `cow`）制造 TE.TE 级别的解析差异，前端仍按 Content-Length 放行整包、后端按 chunked 在 `0` 块结束并把后面的 `POST /internal_api/...` 当作下一请求；`Content-Length: 564` 与内层 `Content-Length: 6` 需按目标实际字节数校准。账号 ID 与头名为案例值，测试时以目标实际值替换；后续请求（如 `x=123GET ...`）用于接住响应。PoC 为案例报文的结构化整理，未在本机执行，仅用于授权测试。

## 变体与关联

- 关联：[[web-generic-http-smuggling-front-end-rewrite-probe-header-spoof]]（如何先用反射泄漏前端注入的头）、[[web-generic-http-smuggling-front-end-acl-bypass-smuggled-request]]（同为走私绕过前端 ACL 访问管理接口，但本卡靠改 Host 跨虚拟主机 + 内部网关身份头）、[[web-generic-http-smuggling-client-cert-cn-header-spoof]]（伪造 mTLS 身份头）、[[web-generic-http-smuggling-h2-request-tunnelling-access-control-bypass]]（HTTP/2 隧道变体）。
- 变体：若前端的路由依据不止 Host（还看方法/路径/头），走私请求要与受害者请求尽量相似，或由攻击者自己在同一连接上发"攻击 + 受害者"两个请求来观察响应，无需等其他用户。
- 变体：若内部服务只做 Host 白名单而不校验来源头，直接用内部 Host 走私访问即可；若前端按 `X-Forwarded-Host` 路由，则伪造该头。
- 边界：前端拒绝 CL+TE 并存/畸形 TE、禁用后端连接复用、或内部服务校验请求确实来自前端签名/双向认证时，本链不成立。

## 检测与防御

- 检测：同一客户端连接上出现多个 HTTP 请求或响应错位；后端日志中出现 `Host` 与入口域名不一致的请求；内部服务收到缺少前端标记头（如 `x-nr-external-service`）却带高效权限/网关身份头的请求，应作为异常告警；网关身份头来自非网关连接。
- 防御：前后端统一 HTTP 解析、严格拒绝 CL+TE 并存与畸形 TE 头，对模糊请求直接断连；前端到后端禁用连接复用（每请求新连接）；内部服务不信任前端注入的明文身份头，改为签名 token/mTLS；后端校验 Host 白名单；内部 API 置于独立网络边界并要求凭证。
- 加固：内部 vhost 不与公网入口共享后端连接池；网关身份头由网关在可信链路内签名；对内部 API 的来源与身份做审计。
