---
id: web-generic-cache-poisoning-hidden-route-xfh-ghost-custom-domain-302-mixed-content-bypass
title: 隐蔽路由投毒：X-Forwarded-Host 触发 Ghost 自定义域 302 把目标页重定向到攻击者自建博客，被缓存后劫持页面资源；HTTPS 下的混合内容限制用 HSTS 缓存或再发 302 到 HTTPS 的 Edge 绕过解决
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: cache-poisoning-hidden-route-xfh-ghost-custom-domain-302-mixed-content-bypass
tags:
- web
- cache-poisoning
- x-forwarded-host
- route-poisoning
- open-redirect
- ghost
- mixed-content
- hsts
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-21T00:01:54+08:00'
  notes: 已对照原文核对：X-Forwarded-Host 决定 Ghost 站点（canary→ghost.org/fail 302）、*.ghost.io 子域→自定义域 302 可按 XFH 触发、混合内容限制与 Safari HSTS/Edge HTTPS 302 绕过、Safari/Edge 可全控而 Chrome/Firefox 仅劫持图片均与原文一致；已删去原文未支持的“数据目录站同一批账号/域名”一句；目标域用占位。未实测。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-hidden-route-xfh-ghost-custom-domain-302-mixed-content-bypass/
draft: false
kb_aliases:
- 隐蔽路由投毒
- hidden route poisoning
- Ghost 自定义域 302 投毒
- X-Forwarded-Host 重定向劫持
- 混合内容 HSTS 升级绕过
- 缓存投毒 hijack 图片加载
- ghost.io 子域重定向
---

## 一句话结论

目标博客托管在 Ghost 建站平台，`X-Forwarded-Host` 被用来决定“这是谁的站点”：带 `X-Forwarded-Host: <任意可识别的主机名>` 会得到意外 302（不存在的名字跳到 ghost.org/fail/，存在的自定义域则被重定向到该域）。攻击者在 Ghost 注册自己的博客并绑定自定义域名，再向目标域发 `X-Forwarded-Host: <攻击者>.ghost.io`，Ghost 就 302 到攻击者站点；缓存后所有访客的资源请求被导向攻击者。若目标走 HTTPS 而重定向是 HTTP，混合内容保护会挡住 script/stylesheet，但对 Safari 可用 HSTS 缓存让重定向升级到 HTTPS，对 Edge 可用再发一个指向 HTTPS URL 的 302 绕过；Chrome/Firefox 下仍可劫持图片加载。

## 原理

- **Ghost 的 X-Forwarded-Host 依赖**：`Host: blog.<target>` + `X-Forwarded-Host: canary` → `302 Location: https://ghost.org/fail/`；换成另一个 Ghost 可识别的主机名则延迟 10 秒后返回正常的 blog.<target> 响应——说明平台用 `X-Forwarded-Host` 查找站点。
- **自定义域的重定向行为**：Ghost 给每个新博客一个唯一的 `*.ghost.io` 子域；用户自定义域后，访问其 `*.ghost.io` 子域会 `302` 到自定义域（且该重定向也可由 `X-Forwarded-Host` 触发）：
  `Host: <attacker>.ghost.io` → `302 Location: http://<attacker-custom-domain>/`；
  `Host: blog.<target>` + `X-Forwarded-Host: <attacker>.ghost.io` → 同一个 302。
- **攻击者只需注册**：在 Ghost 注册账号、绑定自己的域名，向目标域发一次带 `X-Forwarded-Host: <attacker>.ghost.io` 的请求，目标页的响应就是 302 到攻击者域；CDN 缓存该 302 后，任何访客请求该页面都跳到攻击者站点——至少能劫持 `<img>` 等子资源加载（替换成攻击者图片）。
- **混合内容障碍**：Ghost 给的是 `http://` 重定向，而博客页面是 HTTPS；浏览器混合内容保护会阻止 script/stylesheet 链路上的 HTTP 重定向（Chrome/Firefox 下 JS/CSS 劫持失败）。
- **绕过思路**：
  - Safari：如果攻击者域名已在浏览器的 HSTS 缓存中，重定向会被自动升级为 HTTPS 而不是被拦截；
  - Edge：再发布一个指向 **HTTPS URL** 的 302，可完全绕过 Edge 的混合内容保护（原文引述）。
- **最终效果**：Safari/Edge 用户可被完全控制目标站每个页面的脚本/样式（XSS 级）；Chrome/Firefox 用户至少可被劫持图片加载。

## 触发条件

- 目标站点托管在类似 Ghost 的平台，平台按 `X-Forwarded-Host` 选择“站点/主机名”。
- 平台存在“ghost.io 子域 → 自定义域”的 302 逻辑。
- 目标页可被缓存（302 可缓存或页面缓存）。
- 攻击者能注册同平台账号并配置自定义域名。

## 利用步骤

1. 探测：`GET /` + `X-Forwarded-Host: canary`，观察是否出现 `ghost.org/fail/` 之类的 302，确认平台用该头路由。
2. 了解平台：注册账号，得到 `<me>.ghost.io` 子域；绑定自定义域，观察 `Host: <me>.ghost.io` 是否 302 到自定义域。
3. 对目标发 `Host: blog.<target>` + `X-Forwarded-Host: <me>.ghost.io`，得到 302 到攻击者自定义域。
4. 投毒缓存：复验无特殊头的请求是否仍返回该 302（或页面被缓存）。
5. 评估 HTTPS 混合内容：按浏览器决定 payload（Safari 用 HSTS 预加载/缓存让跳转升级；Edge 再返回 302 到 HTTPS；Chrome/Firefox 只能劫持图片等非脚本资源）。
6. 在攻击者站点放置窃取脚本/伪造登录页等（按授权范围）。

## PoC

```http
# 1) 探测 X-Forwarded-Host 路由
GET / HTTP/1.1
Host: blog.victim.example
X-Forwarded-Host: canary

HTTP/1.1 302 Found
Location: https://ghost.org/fail/
```

```http
# 2) 触发自定义域重定向（Host 或 X-Forwarded-Host 均可）
GET / HTTP/1.1
Host: blog.victim.example
X-Forwarded-Host: attacker-ghost.ghost.io

HTTP/1.1 302 Found
Location: http://attacker.example/
```

## 变体与关联

- 同族路由投毒：[[web-generic-cache-poisoning-multitenant-saas-x-forwarded-server-host-route-poisoning]]、[[web-generic-cache-poisoning-xfh-og-image-meta-attribute-breakout-xss]]。
- 方法论：[[web-generic-cache-poisoning-methodology-param-miner-unkeyed-input-cache-buster-inject-verify]]。
- 相关开放重定向/重定向缓存：[[web-generic-cache-poisoning-multi-header-scheme-host-redirect-js]]、[[web-generic-open-redirect-url-parser-confusion-bypass]]。
- 变体：任何“托管平台按代理头选择站点并做自定义域 302”的 SaaS 都可能复现；混合内容限制的绕过思路可迁移到其它 HTTP 重定向场景。

## 检测与防御

- 平台侧：不要按 `X-Forwarded-Host` 选择站点（用 CDN 注入的签名/受信 Host）；自定义域跳转统一用 HTTPS；阻止把用户自定义域配置成任意外部域。
- 缓存层：把 `X-Forwarded-Host` 纳入缓存键或剥离；不缓存带 `Location` 且域外跳转的响应。
- 检测：目标域名出现指向非官方域的 302；`X-Forwarded-Host` 值不属于已知代理链；混合内容告警。
