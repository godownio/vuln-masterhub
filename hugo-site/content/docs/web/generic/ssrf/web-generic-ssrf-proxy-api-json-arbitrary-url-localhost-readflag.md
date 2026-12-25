---
id: web-generic-ssrf-proxy-api-json-arbitrary-url-localhost-readflag
title: 通用代理 API 接收 url/method/body/headers 全可控：SSRF 打仅监听 127.0.0.1 的内部 /v1/api/flag 路由执行 /readflag 取回 flag
type: scenario
domain: web
path: web/generic/ssrf
technique: proxy-api-arbitrary-url-localhost-internal-command-endpoint
tags:
- web
- ssrf
- golang
- gin
- localhost
- internal
- command
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1131
  verified_at: '2026-12-13T07:53:15+08:00'
  notes: 已对照原文全文与23张图片核对：原文Go/Gin代理/v2/api/proxy将JSON中url/method/body/headers原样http.NewRequest+client.Do，/v1/api/flag执行/readflag且服务绑定127.0.0.1:8769；img13请求127.0.0.1:8769/v1/api/flag返回flag字段，与卡片PoC一致；卡片未保留目标外网地址与flag值；标题/别名/正文无比赛名
url: /docs/web/generic/ssrf/web-generic-ssrf-proxy-api-json-arbitrary-url-localhost-readflag/
draft: false
kb_aliases:
- Go 代理接口 SSRF
- Gin proxy SSRF
- url 字段任意请求
- 127.0.0.1 内部接口
- /v1/api/flag readflag
- follow_redirects 代理
---

## 一句话结论

Go/Gin 服务把 `POST /v2/api/proxy` 做成"任意请求转发"接口：JSON 里的 `url`、`method`、`body`、`headers`、`follow_redirects` 全部由客户端控制，服务端用 `http.NewRequest` + `client.Do` 原样请求目标；而同一进程里 `POST /v1/api/flag` 是执行 `/readflag` 的内部路由，仅因服务绑定 `127.0.0.1` 而不对外开放。攻击者通过代理接口请求 `http://127.0.0.1:<port>/v1/api/flag` 即由服务端自身完成"本机回环"访问，取回命令输出。

## 原理

- **代理接口**：结构体 `ProxyRequest{URL, Method, Body, Headers map[string]string, FollowRedirects bool}`，`ShouldBindJSON` 后直接 `http.NewRequest(proxyRequest.Method, proxyRequest.URL, body)` 并用 `http.Client` 发送，响应状态、头与 body 原样回写。
- **内部路由**：`v1.POST("/api/flag")` 执行 `exec.Command("/readflag").CombinedOutput()` 并返回 JSON；该路由没有任何鉴权，安全性完全依赖"服务监听 127.0.0.1，外部访问不到"。
- **SSRF 闭合**：代理功能使攻击者可以把"请求 127.0.0.1 内部路由"这件事交给服务端完成——网络层限制（只监听 loopback）无法区分"服务端自己的代理代码"与"本机其他进程"，于是内部路由被当作正常回环请求处理，`/readflag` 输出被代理回显。
- **为什么成立**：把"网络位置/绑定地址"当作访问控制；代理接口的 URL 未做目标白名单/私网地址拒绝；`headers` 可控还能补充内部鉴权头（本例 Authorization 为空），`method` 可控可匹配内部路由要求的 POST。
- **边界**：Go `net/http` 仅支持 http/https 等注册协议（无 gopher/dict），但配合 `follow_redirects` 可由攻击者控制的 302 把请求带到内网目标（若目标代理跟随跳转），或利用 `Host`/IPv6/十进制 IP 变体绕过简单黑名单。

## 触发条件

- 服务端存在"用户提交 URL 由服务端发起请求"的接口（代理、预览、webhook 测试、图片抓取等），且未限制目标地址。
- 目标内部存在仅靠 127.0.0.1/内网可达、自身无强鉴权的敏感路由（命令执行、管理、诊断、flag 接口）。
- 代理接口允许指定请求方法/body/headers，可满足内部路由的请求格式。
- 服务能解析回环地址（`127.0.0.1`、`localhost`、`[::1]`、十进制 IP 等）。

## 利用步骤

1. **枚举代理接口**：确认 `POST /v2/api/proxy` 接受 JSON，字段 `url/method/body/headers/follow_redirects`。
2. **定位内部路由**：从源码/附件知 `v1.POST("/api/flag")` 执行 `/readflag`，服务监听 `127.0.0.1:8769`。
3. **发起回环 SSRF**：请求代理接口，`url=http://127.0.0.1:8769/v1/api/flag`，`method=POST`，`follow_redirects=true`。
4. **取回结果**：代理把内部路由的响应体原样返回，得到 `/readflag` 的输出（JSON 中的 flag 字段）。

## PoC

```http
POST /v2/api/proxy HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded
Content-Length: 162

{
  "url": "http://127.0.0.1:8769/v1/api/flag",
  "method": "POST",
  "body": "",
  "headers": {
    "Authorization": ""
  },
  "follow_redirects": true
}
```

```text
HTTP/1.1 200 OK
Content-Type: application/json; charset=utf-8

{"flag":"<readflag 输出>"}
```

说明：原题服务在 127.0.0.1:8769 监听，代理与 flag 路由同进程；原文截图显示代理请求直接拿到了 flag 字段（内容已隐去），未复跑。

## 变体与关联

- **同族：内部接口仅靠回环地址保护**——`[[web-generic-ssrf-preview-panel-target-url-localhost]]`（后台预览抓取 127.0.0.1 诊断路由回显 flag）、`[[web-generic-ssrf-private-ip-check-302-redirect-localhost-trust]]`（只校验初始 host + 302 跟随）、`[[web-generic-ssrf-apache-cgi-content-type-proxy-localhost-bypass-cmd-injection]]`（服务端自身发本机请求打本地 CGI）。
- **同族：通用请求转发被滥用**——凡是"url+method+body+headers"全可控的代理/调试接口都可作为 SSRF 原语；`follow_redirects` 为真时可由攻击者控制的 302 把请求引向内网。
- **变体**：目标过滤回环时用 `localhost`、`127.1`、`0.0.0.0`、`[::1]`、十进制/八进制 IP、DNS 域名解析到 127.0.0.1（DNS 重绑定/短 TTL）绕过；需要非 HTTP 协议时寻找支持 gopher 的客户端。
- **关联**：`[[web-generic-ssrf-dns-rebinding-double-resolution-bypass]]`、`[[web-generic-ssrf-redirect-chain-meta-refresh-error-body]]`。

## 检测与防御

- **目标校验**：代理目标使用白名单（域名/端口精确匹配），解析后校验 IP 不在回环/私网/链路本地/元数据段，并防止 DNS 重绑定（校验与实际连接使用同一解析结果）。
- **最小暴露**：内部敏感路由（执行命令/管理/诊断）不能只靠 127.0.0.1 保护，必须具备独立鉴权（服务间 token/证书）并绑定最小权限。
- **代理设计**：不允许客户端控制任意 method/headers；限制允许的响应头回写；`follow_redirects` 默认关闭并校验每一跳目标。
- **检测信号**：代理接口 URL 指向 127.0.0.1/localhost/私网或十进制 IP；代理请求的响应含命令输出/flag 形态；内部路由的访问来源全部来自本机但 User-Agent/请求体与正常内部调用不一致。
