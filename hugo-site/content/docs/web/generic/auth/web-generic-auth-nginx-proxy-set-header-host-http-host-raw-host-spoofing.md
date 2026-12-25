---
id: web-generic-auth-nginx-proxy-set-header-host-http-host-raw-host-spoofing
title: Nginx 反代 proxy_set_header Host 写成 $http_host：原样透传客户端 Host 头（而非按请求行→Host 头→server_name 取值并规范化的 $host），后端 URL 生成被投毒（钓鱼链接/密码重置/SSRF 前置）
type: scenario
domain: web
path: web/generic/auth
technique: nginx-proxy-set-header-host-http-host-raw-host-spoofing
tags:
- web
- nginx
- host-header
- misconfiguration
- reverse-proxy
- proxy-set-header
- spoofing
- phishing
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:07:54+08:00'
  notes: 已对照原文核对：$host 取值优先级（请求行→Host 头→server_name）与 $http_host 原样 Host 头的差异、proxy_set_header Host $http_host 错误配置与 server_name+$host 修法均与原文一致；后端危害为按 Host 拼 URL 的一般性归纳；未实测
url: /docs/web/generic/auth/web-generic-auth-nginx-proxy-set-header-host-http-host-raw-host-spoofing/
draft: false
kb_aliases:
- $http_host 代替 $host
- host_spoofing
- nginx Host 头伪造
- proxy_set_header Host $http_host
- Nginx 主机头透传
- Host header spoofing
- nginx $host $http_host 区别
---

## 一句话结论

Nginx 反向代理转发请求时，若写 `proxy_set_header Host $http_host;` 而不是 `$host`，客户端发来的原始 `Host` 头会被原样透传给后端。二者完全不同：`$host` 按「请求行中的主机名 → `Host` 请求头 → 与请求匹配的 `server_name`」的优先级取值（规范化主机名），而 `$http_host` 就是 `Host` 请求头的原样值。位于 nginx 之后、依赖正确 `Host` 生成绝对 URL（重定向、资源地址、邮件里的链接等）的应用，会被攻击者自定的 Host 投毒，可导致钓鱼、密码重置链接劫持，乃至 SSRF 等各类问题。

## 原理

- **后端为什么依赖 Host**：位于 nginx 后面的应用常需要正确的 `Host` 来生成 URL（重定向 Location、静态资源绝对地址、邮件/重置链接等）；欺骗这个协议头，就可能把链接指向攻击者域名（钓鱼、token 外带），或让后端按攻击者主机发起下一跳请求（SSRF 类问题）。
- **`$host` 的取值优先级**（原文）：
  1. 请求行（request line）中的 host 名；
  2. 否则取 `Host` 请求头字段中的 host 名；
  3. 否则取与请求匹配的 `server_name`。
  它是规范化后的主机名（小写、不含端口）；HTTP/1.0 请求不带 `Host` 时由 `server_name` 兜底。
- **`$http_host` 是什么**：原始 `Host` 请求头的值，客户端发什么就是什么，可带端口、保留大小写、可为任意字符串；后端看到的就是攻击者完全可控的内容。
- **典型错误配置**：代理到后端时写 `proxy_set_header Host $http_host;`——本意是"把 Host 传给后端"，实际把原始可控值原样透传。正确做法是配置正确的 `server_name` 并用 `$host` 版本（把 `$http_host` 改为 `$host`），让后端只看到合法主机名。
- **X-Forwarded-Host 注意点**（原文）：应用也可能改用 `X-Forwarded-Host` 实现同样目的，此时必须确保该头由 nginx 正确设置/覆盖，不能透传客户端自带的同名头。
- **空间边界**：同一根因（客户端可控 Host 抵达后端）的下游危害多种多样——密码重置链接劫持、基于 Host 的认证/路由绕过、缓存投毒、按 Host 拼 URL 的 SSRF 等；具体能打到什么取决于后端如何使用 Host。

## 触发条件

- Nginx 作为反向代理，配置中出现 `proxy_set_header Host $http_host;`（或把 `$http_host` 写入 `X-Forwarded-Host` 等后端信任的变量）。
- 后端应用使用请求的 Host/X-Forwarded-Host 生成绝对 URL、邮件链接、重定向、回调地址，或按 Host 做信任判断。
- 攻击者能直接访问 nginx 入口并自定义请求头 `Host`（默认即可）。

## 利用步骤

1. 配置审计/信息泄露中查找 `proxy_set_header Host $http_host`；或黑盒对比：同一请求分别带 `Host: <真实域名>` 与 `Host: attacker.example` 发送，观察响应中的绝对 URL、Location、静态资源域名、邮件链接是否随 Host 变化。
2. 选一个后端会用 Host 拼链接的功能（找回密码、注册确认、邀请、OAuth 回调、绝对重定向等）。
3. 把请求的 `Host` 头改为攻击者控制/监听的主机名（若后端用 `X-Forwarded-Host`，则改该头）再提交。
4. 观察发给受害者的链接/重定向是否指向攻击者主机；若指向，等受害者点击即可在攻击者侧拿到 token 或完成钓鱼。
5. 若后端按 Host 决定请求目标（拼出内部地址等），可进一步把它推向 SSRF 方向验证（按目标功能实测）。

原文只给出错误配置与 `$host`/`$http_host` 的语义差异，未附实测抓包；以上步骤为按配置语义展开的验证路线，是否成立取决于后端是否消费 Host。

## PoC

错误配置（原文样例）：

```nginx
location @app {
    proxy_set_header Host $http_host;   # 原样转发客户端 Host 头；应改用 $host
    # Other proxy params
    proxy_pass http://backend;
}
```

修正写法：

```nginx
server {
    listen 80;
    server_name www.victim.example victim.example;   # 用 server_name 列出正确服务器名
    location @app {
        proxy_set_header Host $host;                  # 规范化主机名（请求行 → Host 头 → server_name）
        proxy_pass http://backend;
    }
}
```

验证请求示意（后端若用 Host 拼重置链接，会得到攻击者域名）：

```http
POST /password/forgot HTTP/1.1
Host: attacker.example
Content-Type: application/x-www-form-urlencoded

email=victim@example.com
```

## 变体与关联

- 关联：[[web-generic-auth-password-reset-host-header-poisoning]]——后端用 Host/X-Forwarded-Host 拼重置链接的具体利用。
- 关联：[[web-generic-auth-host-header-localhost-auth-bypass]]——后端按 Host 判断 localhost 直接给管理员权限。
- 关联：[[web-generic-cache-poisoning-host-header-ambiguous-request]]——Host 头歧义造成的缓存投毒。
- 变体：`proxy_set_header X-Forwarded-Host $http_host;` 透传原始 Host；或 nginx 未覆盖、后端直接信任客户端自带的 `X-Forwarded-Host`。
- 变体：请求行中的绝对 URI 也可携带主机名（`$host` 优先取请求行），探测时两种载体都试。
- 边界：后端只使用固定 `server_name`/配置中的站点地址、或对 Host 做白名单拒绝时，投毒不成立。

## 检测与防御

- 配置审计：全局检索 nginx 配置中的 `proxy_set_header Host $http_host`（以及 `X-Forwarded-Host $http_host`），改为 `$host`，并确保 `server` 块用 `server_name` 列出合法主机名以提供兜底。
- 后端不要信任请求头生成绝对链接：站点根地址写入配置/环境变量；必须用 Host 时做白名单校验。
- 检测：访问日志中出现非预期 Host；重置邮件/重定向链接域名异常；带任意 Host 的探测请求。
- 加固：首个 server 块做 default_server 拒绝未知 Host；应用层校验 Host 是否在白名单内。
