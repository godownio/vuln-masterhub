---
id: web-generic-cache-poisoning-multitenant-saas-x-forwarded-server-host-route-poisoning
title: 多租户 SaaS 路由投毒：平台用 X-Forwarded-Server / X-Forwarded-Host 而非 Host 选租户，攻击者注册自有租户页放 payload 后带 X-Forwarded-Host 以受害域名的 Host 取回并缓存该页，形成受害域 XSS
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: cache-poisoning-multitenant-saas-x-forwarded-server-route-poisoning
tags:
- web
- cache-poisoning
- route-poisoning
- x-forwarded-server
- x-forwarded-host
- multitenant
- saas
- cdn
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-21T00:01:57+08:00'
  notes: 已对照原文核对：X-Forwarded-Server 优先于 Host 路由（The domain canary does not exist in our system 404）、反射被 HTML 编码不能直接 XSS、攻击者在同平台注册租户放 <script>alert(document.domain)</script> 并以受害 Host + X-Forwarded-Host 取回缓存均与原文一致；厂商与站点已匿名化为泛称与占位域。未实测。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-multitenant-saas-x-forwarded-server-host-route-poisoning/
draft: false
kb_aliases:
- 路由投毒
- route poisoning
- 多租户路由缓存投毒
- X-Forwarded-Server 路由优先级
- X-Forwarded-Host 租户覆盖
- SaaS 建站平台缓存投毒
---

## 一句话结论

当目标站点托管在多租户建站 SaaS 上时，平台可能用 `X-Forwarded-Server`（甚至优先于 Host）来决定“当前请求属于哪个租户/站点”，而把另一个头 `X-Forwarded-Host` 当作对外主机名：先发 `X-Forwarded-Server: canary` 观察到“domain canary does not exist”确认头被用于路由；由于反射被 HTML 编码不能直接 XSS，攻击者反向利用——在同一个 SaaS 平台注册自己的租户站点、在其页面放 `<script>alert(document.domain)</script>`，再向受害域名发 `Host: www.<victim>` + `X-Forwarded-Host: <攻击者租户主机>`，平台就把攻击者租户的页面当成“受害域的内容”返回，被 CDN 缓存后形成受害域上的存储型 XSS。

## 原理

- **路由依据不是 Host**：`Host: www.<victim>` 且 `X-Forwarded-Server: canary` 时返回 404：“The domain canary does not exist in our system.”——说明平台优先按 `X-Forwarded-Server` 值查找租户，而非按 Host 头；`X-Forwarded-Host` 则控制“该租户的对外主机名/站点”渲染。
- **为什么直接 XSS 不行**：canary 回显在错误页中但被 HTML 编码，不能闭合注入。
- **借壳同平台租户**：SaaS 同一套系统服务许多客户。攻击者能以正常用户身份在平台注册试用站点，在自己页面里放任意脚本/内容（对自己租户当然合法）；
- **欺骗路由到攻击者租户**：请求受害域的 Host，但把 `X-Forwarded-Server` 或 `X-Forwarded-Host` 指向攻击者租户的主机（如 `<trial>.<saas-sites-domain>`），平台按其路由规则返回攻击者租户页面的 HTML（HTTP 200，含 `<script>alert(document.domain)</script>`）。
- **缓存放大**：前面的 CDN（如 Cloudflare）把这份响应按 `www.<victim>/` 缓存，后续所有访问受害域名的用户都拿到攻击者内容；脚本在受害域 Origin 下执行（`document.domain` 是受害域），可窃取 Cookie/会话。
- **为什么常见于 SaaS**：单个系统处理许多客户的请求，代理头成了租户选择依据，而 CDN 不一定把 `X-Forwarded-*` 计入缓存键。

## 触发条件

- 目标站点托管在多租户 SaaS/建站平台上，平台按 `X-Forwarded-Server`/`X-Forwarded-Host` 等代理头选择租户或渲染站点。
- 受害域名下的 Host + 伪造头组合能返回另一个租户（攻击者可控）的完整响应。
- 响应可被 CDN/缓存保存并回放给其他访客。
- 攻击者能在同一平台注册租户并发布含脚本的页面。

## 利用步骤

1. 探测：`GET /` + `Host: www.<victim>` + `X-Forwarded-Server: canary`，看到类似“该域名不存在于系统”的 404，确认 `X-Forwarded-Server` 参与路由。
2. 确认反射被编码、不能直接 XSS。
3. 在托管平台注册自己的租户，在页面中放置 payload（如 `<script>alert(document.domain)</script>`），得到自己的租户主机名。
4. 投毒：`GET /` + `Host: www.<victim>` + `X-Forwarded-Host: <攻击者租户主机>`（或 `X-Forwarded-Server` 指向该租户），得到 200 且响应体为攻击者页面。
5. 复验：不带伪造头再次请求同一 URL，若 CDN 已缓存则仍返回攻击者页面；随后受害访客中招。

## PoC

```http
# 1) 路由探测
GET / HTTP/1.1
Host: www.victim.example
X-Forwarded-Server: canary

HTTP/1.1 404 Not Found
CF-Cache-Status: MISS
...
<title>Page not found</title>
<p>The domain canary does not exist in our system.</p>
```

```http
# 2) 用攻击者租户内容投毒受害域
GET / HTTP/1.1
Host: www.victim.example
X-Forwarded-Host: attacker-trial.saas-sites.example

HTTP/1.1 200 OK
...
<script>alert(document.domain)</script>
```

## 变体与关联

- 方法论与 cache buster：[[web-generic-cache-poisoning-methodology-param-miner-unkeyed-input-cache-buster-inject-verify]]。
- 同族路由类：[[web-generic-cache-poisoning-hidden-route-xfh-ghost-custom-domain-302-mixed-content-bypass]]（X-Forwarded-Host 触发平台 302 路由）、[[web-generic-cache-poisoning-x-original-url-x-rewrite-url-path-override-waf-bypass-content-swap]]（路径路由覆盖）。
- 其它未键头投毒：[[web-generic-cache-poisoning-unkeyed-header-cookie-xss]]、[[web-generic-cache-poisoning-xfh-og-image-meta-attribute-breakout-xss]]。
- 变体：不同平台可能用 `X-Forwarded-Server`、`X-Forwarded-Host`、`X-Original-Host`、`Forwarded` 等选择租户；先 whois/错误页/指纹识别托管平台，再按平台特性借租户。

## 检测与防御

- 平台侧：路由只信 Host（或用签名/白名单校验代理头）；对 CDN 边缘传入的 `X-Forwarded-*` 重写而不是透传；租户页面内容做域隔离（用户内容使用独立域）。
- 缓存层：把参与路由的头纳入缓存键，或剥离。
- 检测：Host 与 `X-Forwarded-*` 不一致的请求；缓存中出现非本站应加载的脚本或外部租户内容。
