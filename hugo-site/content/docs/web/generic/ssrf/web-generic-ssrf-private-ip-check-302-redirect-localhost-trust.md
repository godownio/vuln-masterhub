---
id: web-generic-ssrf-private-ip-check-302-redirect-localhost-trust
title: SSRF 绕过私有 IP 校验：InetAddress 只校验初始 host，攻击机 302 由 HttpURLConnection 自动跟随到 127.0.0.1，命中仅本机可访问的管理路由
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-private-ip-check-302-redirect-localhost-trust
tags:
- ssrf
- redirect
- 302
- java
- httpurlconnection
- private-ip
- bypass
- localhost-trust
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1047
  verified_at: '2026-12-10T16:54:52+08:00'
  notes: 已对照原文与全部13张图片核对：/curl先校验http前缀与../、InetAddress.getByName+isPrivateIp（site-local/loopback/any-local+100.64/10）只校验初始host；直连127.0.0.1返回Illegal ip address（图3/5）；Flask在VPS返回302到http://127.0.0.1:8888/getsites?hostname=any，HttpURLConnection默认跟随，Flask日志收到来自目标171.x的GET /redirect 302（图6/7），/getsites以本机身份被访问；PoC与原文一致；无source泄漏，未提受影响版本未填正确
url: /docs/web/generic/ssrf/web-generic-ssrf-private-ip-check-302-redirect-localhost-trust/
draft: false
kb_aliases:
- 302 重定向绕过 SSRF 校验
- isPrivateIp 绕过
- HttpURLConnection 自动跟随重定向
- RemoteAddr 127.0.0.1 信任绕过
- SSRF 访问本地管理接口
---

## 一句话结论

目标 SSRF 端点只对用户原始 URL 的 hostname 解析出的 IP 做私有地址拦截（site-local/loopback/any-local + 100.64/10），而 `HttpURLConnection` 默认自动跟随 302；攻击者把自己的公网服务器作为初始 URL，由它返回 `Location: http://127.0.0.1:<port>/<内部路由>?...`，SSRF 请求就以服务端本机身份落到内部路由上，同时也绕过了"管理接口仅 `request.getRemoteAddr()==127.0.0.1` 可访问"的第二道来源校验。

## 原理

- **校验只覆盖初始 host**：代码先用 `InetAddress.getByName(urlObject.getHost())` 解析初始 URL 的主机名，再用 `isPrivateIp` 判断（`isSiteLocalAddress()`/`isLoopbackAddress()`/`isAnyLocalAddress()`，并额外拦截 `100.64.0.0/10` CGNAT）。攻击机公网地址不属于这些范围，校验通过。
- **自动跟随重定向**：Java `HttpURLConnection` 默认 `setInstanceFollowRedirects(true)`（`HttpClient`、Python requests、Go http.Client 默认同样跟随），收到 302 后会直接请求 `Location` 指定的新地址，且应用层的私有 IP 检查不会重新执行——重定向目标可以是 `127.0.0.1`。
- **内部来源信任被天然满足**：内部管理路由以 `request.getRemoteAddr()` 是否等于 `127.0.0.1` 判断"本机调用"；SSRF 的请求由目标服务器进程自己发出，`remoteAddr` 就是本机地址，来源校验被直接满足。
- **危害升级**：SSRF 从"可访问外网"变成"可访问本机（及可路由内网）任意 HTTP 接口"，并可携带任意查询参数，把内部漏洞（如模板注入）暴露给攻击者。

## 触发条件

- SSRF 端点只校验协议（http/https）与初始 host 解析出的 IP，禁止内网/回环；底层客户端会自动跟随重定向。
- 攻击者拥有一台可被目标访问的公网 HTTP 服务，能返回 302/301/303/307 且 `Location` 指向 `127.0.0.1` 或内网地址。
- 重定向后的协议仍被允许（本例 http→http，不受 http/https 前缀校验影响）。
- 存在信任 `127.0.0.1` 来源的内部接口（管理路由、内部健康检查、服务间调用等）。

## 利用步骤

1. 探测 SSRF 参数（如 `/curl?url=`）：确认可访问外网，且直连 `http://127.0.0.1:<port>/...` 返回 `Illegal ip address`（被 `isPrivateIp` 拦截）。
2. 在公网 VPS 上起一个返回 302 的服务，`Location` 指向 `http://127.0.0.1:<port>/<内部路由>?<参数>`。
3. 向目标提交 `?url=http://<vps>/redirect`：目标先解析 VPS 域名（公网，通过校验），随后自动跟随 302 到本机内部路由。
4. 在 VPS 日志或通过内部路由响应确认请求已由服务端发出（本例服务端收到 `/getsites` 请求，说明成功）。
5. 把内部路由需要的参数编码进 `Location` 查询串，配合后续漏洞（如模板注入、命令注入）完成利用；需要 POST 时改测 307/308。

## PoC

```python
# 攻击机 VPS：/redirect 返回 302，指向目标本机的内部路由
from flask import Flask, redirect

app = Flask(__name__)

@app.route('/redirect')
def redirect_to_target():
    return redirect("http://127.0.0.1:8888/getsites?hostname=any", code=302)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
```

```bash
# 触发 SSRF：目标先访问 VPS，再被 302 引到 127.0.0.1
curl 'http://target:8888/curl?url=http://vps:5000/redirect'
```

## 变体与关联

- **与短写 IP + 302 卡的差异**：短写 IP（127.1）绕过的是字面量黑名单；本卡的绕过点在于"校验在初始 host、重定向后不校验"，且第二目标是仅本机可访问的路由。
- **与 Refresh/Meta/X-Next 重定向链卡的差异**：本卡用最普通的 302 + 自动跟随；若客户端不跟随 Location 或手动跟随并逐跳校验，可改用非标准重定向语义或 DNS rebinding。
- **同族绕过**：DNS rebinding（首次解析公网、连接时解析内网）、301/303/307/308、URL 后缀白名单 + 重定向到任意域、`http://vps@127.0.0.1` 类 userinfo 混淆。
- **关联**：若内部路由本身有模板注入/命令注入，与本卡组成完整利用链（见 SSTI 相关卡）。

## 检测与防御

- SSRF 校验应针对**实际发起连接的 IP**（解析与连接使用同一地址，禁用或手动跟随重定向并逐跳重新校验），而不是只校验初始 URL。
- 在 HTTP 客户端层封禁私有/回环/CGNAT/链路本地地址段（连接时校验，防 DNS rebinding），禁止跨协议重定向。
- 内部接口不要仅凭 `RemoteAddr==127.0.0.1` 鉴权；服务间调用应使用内部鉴权（token/mTLS）。
- 检测：SSRF 端点访问外部主机后紧跟本机/内网地址请求链、出网请求返回 302 到内网、同一 URL 参数行为异常等。
