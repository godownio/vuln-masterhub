---
id: web-generic-auth-forward-proxy-loopback-xff-whitelist-bypass
title: XFF 白名单伪造被前置反代覆盖时，改把该入口当正向代理访问 http://127.0.0.1:5000：由目标本机发起的回环请求通过 127.0.0.0/8 白名单
type: scenario
domain: web
path: web/generic/auth
technique: forward-proxy-loopback-bypass-xff-whitelist
tags:
- xff
- ip-whitelist
- forward-proxy
- nginx
- loopback
- auth-bypass
- access-control
- flask
- debug
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:46:48+08:00'
  notes: 已对照原文全文与关键图（07 浏览器代理设置、08 masscan 开放端口、09 debug 横幅）核对：XFF 白名单（私网四段+1 个公网 IP）、伪造 XFF 失败（前置 Nginx 覆盖）、把 8080 入口当 HTTP 正向代理访问 http://127.0.0.1:5000 绕过、扫描白名单公网 IP 5000 端口开放均与原文一致；真实 IP 已以 target/<白名单IP> 占位，无比赛/题名/团队名。dedup 候选（直接伪造 XFF 头等）非同链。未本地复跑。
url: /docs/web/generic/auth/web-generic-auth-forward-proxy-loopback-xff-whitelist-bypass/
draft: false
kb_aliases:
- 正向代理访问 127.0.0.1 绕过白名单
- 挂 HTTP 代理 请求本机 5000
- nginx 覆盖 XFF 伪造失败
- XFF 白名单 代理 回环 绕过
- 把白名单网关当正向代理
---

## 一句话结论

应用按 `X-Forwarded-For` 做来源 IP 白名单（私网段 + 一个白名单公网 IP），直接伪造 XFF 会因前置 Nginx 覆盖/剥离该头而失败；但该入口本身还能当 HTTP 正向代理用：把浏览器或 `curl -x` 的代理指向它、请求 `http://127.0.0.1:5000/`，由目标本机发起的回环请求让后端看到的来源落在 `127.0.0.0/8` 白名单内，从而绕过限制访问只在本机可达的后端服务；随后扫描白名单里那个公网 IP，其 5000 端口（Flask 默认端口、带 debug 模式提示）也可直连。

## 原理

- **XFF 白名单**：源码里的访问判断取 `X-Forwarded-For` 与白名单比对，白名单为 `10.0.0.0/8`、`127.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16` 以及一个外网 IP。HTTP 头由客户端完全可控，直接把 XFF 改成 `127.0.0.1` 本应通过。
- **为什么伪造不生效**：原文实测改 XFF 不通过，推测后端前面还有一层 Nginx 反向代理，对客户端传入的 `X-Forwarded-For` 做了覆盖或剥离（`proxy_set_header X-Forwarded-For ...` 用真实对端地址重写），应用看到的是攻击者的真实 IP。
- **正向代理语义**：HTTP 正向代理接受带绝对 URI 的请求（`GET http://host:port/path HTTP/1.1`），或由浏览器/`curl -x` 的代理设置发起；由代理自己解析目标并建立连接。也就是说 `127.0.0.1` 在代理端指「代理所在主机的回环」。原文发现该入口（`<target>:8080`）本质是一个 http 代理：用浏览器 HTTP 代理指向它、访问 `http://127.0.0.1:5000/` 即可绕过白名单；并且经它访问任意域名、任意页面都返回同一个后端页面。
- **为什么能过白名单**：这条请求由代理（与后端同机/同网段）发起并打到 127.0.0.1:5000 的回环服务，后端看到的来源地址（或代理补写的 XFF）落在 `127.0.0.0/8` 白名单内，因此放行。
- **旁路发现**：白名单里除私网段外还写着一个公网 IP。原文用 masscan 扫该 IP 的 1–10000 端口，发现 `5000/tcp` 与 `22/tcp` 开放，直接访问 `http://<白名单IP>:5000/` 就是同一应用（页面出现 debug 模式提示横幅），说明白名单本身泄露了内部资产地址。

## 触发条件

- 应用/网关用 `X-Forwarded-For` 做 IP 白名单，且白名单包含回环或私网段；
- 客户端直接伪造 XFF 不生效（前置反代覆盖/剥离该头）；
- 前置入口端口（原文 8080）同时接受 HTTP 正向代理请求（绝对 URI / 浏览器代理配置），或同主机存在可用的开放代理；
- 后端服务只监听 127.0.0.1 或经该代理回环可达，且白名单放行回环来源。

## 利用步骤

1. 从源码、报错或响应里拿到白名单内容（原文：私网四段 + 一个外网 IP）。
2. 直接加 `X-Forwarded-For: 127.0.0.1` 重放——不通过；判断前置有反代覆盖了 XFF。
3. 把该入口（原文 `<target>:8080`）配成浏览器 HTTP 代理（或 `curl -x`），请求 `http://127.0.0.1:5000/`；由代理在本机发起的回环请求通过白名单，返回后端页面。注意经此代理访问任何域名都返回同一页面。
4. 扫描白名单中公网 IP 的常用端口（原文 `masscan <ip> -p 1-10000`），发现 5000/tcp 开放，直连即同一应用（页面有 debug 模式提示横幅）。
5. 进入应用层利用（源码泄露、会话/Redis Lua 注入、反序列化等）。

## PoC

```bash
# 1) 直接伪造 XFF：被前置反代覆盖，不生效
curl -H 'X-Forwarded-For: 127.0.0.1' http://target:8080/

# 2) 把该入口当 HTTP 代理，请求它自己的回环（原文做法）
curl -x http://target:8080 http://127.0.0.1:5000/
# 或浏览器代理设置：HTTP 代理 target / 8080，然后访问 http://127.0.0.1:5000/
```

## 变体与关联

- 关联：[[web-generic-auth-xforwarded-for-ip-whitelist-bypass]]（前置代理没有覆盖 XFF 时，直接伪造请求头即可）。
- 关联：[[pentest-lateral-movement-authenticated-squid-proxy-localhost-port-scan]]（认证 Squid 代理访问 127.0.0.1 的跳板用法）。
- 关联：[[web-generic-apache-open-forward-proxy-proxyrequests-abuse-relay]]（开放正向代理的滥用方式与日志特征）。
- 变体：同主机若有未被 ACL 限制的 Squid/nginx 正向代理，或应用自带任意 URL 抓取的代理接口，可达到同样的「从目标本机访问回环」效果；白名单里的公网 IP 若直接暴露 Flask 5000 debug 端口，也可跳过代理直连。
- 边界：前置反代不接受绝对 URI 代理请求、代理 ACL 禁止 localhost/内网目标、或应用只认可信代理注入的来源地址时，此绕过不成立。

## 检测与防御

- 白名单判断只用 TCP 对端地址（`REMOTE_ADDR`）或可信代理链上固定跳数的值；前置代理对客户端传入的 `X-Forwarded-For`/`X_Forwarded_For` 等头部统一覆盖剥离。
- 业务入口不要同时开放为正向代理：只做反向代理、关闭 ProxyRequests、禁 CONNECT、对代理目标做 ACL。
- 后端只监听 127.0.0.1 并加认证；白名单里不要写公网 IP（会泄露资产）；生产关闭 debug 模式，不把 Flask 默认 5000 端口暴露出去。
- 检测：代理端口的请求目标出现 `127.0.0.1`/私网地址，或请求行中出现大量不同 Host 的绝对 URI；白名单公网 IP 的敏感端口被扫描。
