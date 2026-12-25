---
id: web-generic-apache-open-forward-proxy-proxyrequests-abuse-relay
title: Apache 正向代理开关未关（ProxyRequests On）成开放代理被滥用：access.log 出现绝对 URI 的第三方域名请求（多为 200，内网源 IP 是反向代理 WAF），修复 ProxyRequests Off + .htaccess Host 白名单 + 禁 CONNECT
type: scenario
domain: web
path: web/generic
technique: open-forward-proxy-apache-proxyrequests-abuse-relay
tags:
- apache
- proxy
- mod-proxy
- open-proxy
- misconfiguration
- access-log
- waf
- http
- relay
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T01:12:07+08:00'
  notes: 已对照原文与图01-03核对：access.log 绝对 URI 第三方域名请求（多为200，不可达404）、正常日志仅记录 URL 路径（图02）、源IP为内网=DMZ 反向代理 WAF 改写源地址（图03 攻击者→WAF→Apache→外部站点，引流箭头）、WAF 部署方式、CC 代理池滥用（快代理/花刺/西刺）、修复 ProxyRequests Off + .htaccess HTTP_HOST 白名单与 [F] 403 + mod_rewrite/AllowOverride All + 禁 CONNECT + WAF/F5 兜底均与原文一致；已把原文“通讯不透明”被误读成的“反向代理（透明）”改为“客户端与服务器端通讯不透明”；未复现。
url: /docs/web/generic/web-generic-apache-open-forward-proxy-proxyrequests-abuse-relay/
draft: false
kb_aliases:
- Apache 开放代理
- ProxyRequests On
- 开放正向代理滥用
- mod_proxy 正向代理
- access.log 代理日志
- 绝对 URI 代理请求
- 开放代理 引流 CC
---

## 一句话结论

Web 服务器/中间件（如 Apache 的 `mod_proxy`）若开启了正向代理（httpd.conf 中 `ProxyRequests On`）且对外可达，它就成了一台开放代理：任何人只要在请求行里发绝对 URI（`GET http://第三方域名/... HTTP/1.1`）就能让这台服务器替自己访问任意站点。攻击者常用它批量刷第三方页面做引流，或把它加进 CC 攻击的代理池；从日志上看是 access.log 里出现大量 `http://域名` 形式的绝对 URI 请求（响应多为 200，目标不通时 404），若源 IP 是内网地址，通常是前置反向代理（WAF）把源地址改写成了自己的 IP。修复要点：`ProxyRequests Off` 关闭正向代理、用 `.htaccess` 按 `HTTP_HOST` 做白名单重写并对其余 Host 返回 403、禁用 CONNECT 等不安全 HTTP 方法，最终以 WAF/F5 等前置设备兜底。

## 原理

- **开放正向代理**：Apache 的 `mod_proxy` 在 `ProxyRequests On` 时提供 HTTP 正向代理能力——客户端发来带绝对 URI 的请求（请求行 `GET http://host/path HTTP/1.1`），服务器会代客户端访问该目标并回传响应；HTTPS 或任意 TCP 可走 `CONNECT host:port` 通道。开关没关、又没有认证/来源限制时，公网任何人都能借它出网，即"开放代理"。
- **日志特征**：正常访问日志的 Request 只有 URL 路径（如 `GET /phpinfo.php HTTP/1.1`）；被当代理用后，请求行记录完整绝对 URI（`GET http://.../ HTTP/1.1`），因此 access.log 会出现许多不在本地合法域名集里的第三方域名，状态多为 200（目标不可达时 404）。这些"奇怪日志"就是排查开放代理的入口。
- **源 IP 为何是内网**：案例中发起代理请求的源 IP 是内网地址，排查确认是 DMZ 里的反向代理 WAF——反向代理部署（客户端与服务器端通讯不透明）时对外 IP 是 WAF 的公网 IP，WAF 收到请求后把源地址换成自身 IP 再向内网转发；攻击路径为 攻击者 → WAF → Apache → 外部站点。正向代理、反向代理、透明代理与 CONNECT 通道是常见的几种代理形态。
- **滥用动机**：
  - 引流/黑产流量：让代理去访问博彩、直播等第三方站点刷访问量（案例日志里均为第三方娱乐/博彩类域名，响应多为 200）。
  - CC 攻击代理池：CC 攻击用多台代理多线程向目标发大量真实 HTTP 请求耗并发资源；实际操作常从代理平台（如"快代理"、"花刺代理"、"西刺代理"等）批量拖下代理 IP:端口列表，直接导入 CC 攻击器 List 模块一键攻击，而不必逐台入侵主机。代理服务器自身同样承受内存/性能消耗（案例中服务器性能下降、内存占用高）。
- **修复**：
  1. 关闭正向代理：在 httpd.conf 的虚拟主机配置中把 `ProxyRequests` 设为 `Off`；
  2. 关闭后仍有漏网请求，再在 `.htaccess` 里用重写规则做 `HTTP_HOST` 白名单：白名单域名 `RewriteCond %{HTTP_HOST} example.com [NC]` + `RewriteRule ^(.*)$ http://www.example.com/$1 [NC] [L,R=301]`，最后 `RewriteRule ^(.*)$ - [F]` 对非白名单 Host 一律 403；需启用 `mod_rewrite`（`LoadModule rewrite_module`）、`AllowOverride All` 并配好 vhost Options；
  3. 禁用不安全的 HTTP 方法（只开 GET/POST，特别禁 CONNECT）；
  4. 终极办法是前置 WAF（或 F5）；`.htaccess` 的 403 只算临时修补——请求仍会打到服务器，负载高的问题还在。

## 触发条件

- 目标 Web 服务器/中间件开启了正向代理（Apache `ProxyRequests On`）且监听端口对外可达、无认证或来源限制；
- 攻击者可直接向该端口发绝对 URI 请求，或从代理平台/在线列表拿到开放代理 IP:端口；
- 攻击者有借他人服务器出网的需求（引流刷量、隐藏自己、CC 代理池）；
- 前置反向代理 WAF 时日志源 IP 为内网地址，排查时需顺着反向代理链找真实攻击者。

## 利用步骤

1. 探测目标端口是否为开放代理：经该端口发绝对 URI 的 GET/HEAD 请求或 CONNECT，看是否代访成功（详见 [[pentest-recon-open-http-proxy-detection-nmap-msf-open-proxy]]）；也可用 `curl -x http://host:port http://example.com/` 验证。
2. 以 HTTP 绝对 URI 请求行或 CONNECT 隧道，让服务器代访任意第三方/目标 URL。
3. 攻击者侧用途：批量访问第三方站点刷流量（引流/黑产）；或把该代理加入 CC 攻击器的代理列表，多线程向目标发真实 HTTP 请求。
4. 防守方排查路径：access.log 中发现 `GET http://域名/...` 绝对 URI 记录（第三方域名、多为 200）→ 检查 Apache 是否 `ProxyRequests On`/启用了 mod_proxy → 源 IP 为内网时再查前置反向代理/WAF 的转发链。

## PoC

```http
# 用绝对 URI 请求行借服务器代访第三方站点（HTTP）
GET http://example.com/ HTTP/1.1
Host: example.com

# curl 经开放代理访问
curl -x http://代理IP:端口 http://example.com/

# HTTPS / 任意 TCP：CONNECT 通道
CONNECT example.com:443 HTTP/1.1
Host: example.com:443
```

```
# .htaccess 修复示例（Host 白名单 + 其余 403；需 mod_rewrite / AllowOverride All）
RewriteEngine on
RewriteBase /
RewriteCond %{HTTP_HOST} example.com [NC]
RewriteRule ^(.*)$ http://www.example.com/$1 [NC] [L,R=301]
RewriteCond %{HTTP_HOST} www.example.com [NC]
RewriteRule ^(.*)$ http://www.example.com/$1 [NC] [L,R=301]
RewriteRule ^(.*)$ - [F]
```

## 变体与关联

- 代理形态：正向代理（本卡）、反向代理（WAF 部署形态，会改写源 IP）、透明代理、CONNECT 通道。
- 开放代理探测：[[pentest-recon-open-http-proxy-detection-nmap-msf-open-proxy]]（nmap http-open-proxy/socks-open-proxy、MSF open_proxy 模块等）。
- 认证 Squid 代理做回环/内网跳板：[[pentest-lateral-movement-authenticated-squid-proxy-localhost-port-scan]]。
- 边界：`ProxyRequests Off` + 禁 CONNECT + Host 白名单/前置 WAF 后不可借；`.htaccess` 403 方案只是止血，不能降低服务器负载。

## 检测与防御

- 检测：access.log 里出现 `http://...` 绝对 URI 请求行、第三方域名、200 居多；服务器出站 HTTP 异常、内存/性能下降；白盒核查 httpd.conf 是否 `ProxyRequests On`、是否启用 mod_proxy、是否禁用 CONNECT。
- 防御/修复：`ProxyRequests Off`；`.htaccess` 的 `HTTP_HOST` 白名单重写 + `[F]` 403；启用 mod_rewrite、AllowOverride All；禁 CONNECT 等不安全方法（只留 GET/POST）；前置 WAF/F5；上线前做 httpd.conf 基线审核。
