---
id: web-generic-cache-poisoning-nginx-proxy-cache-location-dotdot-semicolon-tomcat-wcd
title: Nginx proxy_cache location /images + Tomcat ..; 归一化：/images/..;/index.jsp 让受害者带凭证的任意页面被缓存，匿名读取（Web 缓存欺骗）
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: nginx-proxy-cache-location-dotdot-semicolon-tomcat-wcd
tags:
- cache-deception
- nginx
- proxy-cache
- tomcat
- path-normalization
- semicolon
- reverse-proxy
- cache-poisoning
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1340
  verified_at: '2026-12-17T01:17:30+08:00'
  notes: V1340 已对照原文全文核对：location /images 的 proxy_cache/proxy_cache_valid 200 302 60m/proxy_ignore_headers Cache-Control Expires 配置、img src=/images/..;/index.jsp 与 Tomcat 归一化、受害者带凭证访问后缓存被匿名读的链均与原文一致；dedup new（与 url-normalization-mismatch 卡机制不同）复核成立；原文未给受影响版本。未实机复现。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-nginx-proxy-cache-location-dotdot-semicolon-tomcat-wcd/
draft: false
kb_aliases:
- Nginx proxy_cache 缓存欺骗
- /images/..;/index.jsp
- proxy_ignore_headers 缓存欺骗
- Tomcat 分号 ..; 缓存欺骗
---

## 一句话结论

Nginx 在 `location /images` 开启 `proxy_cache` 并 `proxy_ignore_headers Cache-Control Expires`（无视源站禁缓存）时，请求 `/images/..;/index.jsp` 既命中缓存 location，又被 Tomcat 用路径参数归一化到 `/index.jsp`；受害者浏览器带 Cookie 访问该 URL（`<img>` 即可）后，其私有响应被 Nginx 按该 URL 缓存，攻击者随后匿名请求同一 URL 即拿到受害者页面（含 token 等）。

## 原理

- Nginx 缓存规则按 location/URI 前缀生效：`location /images` 下 `proxy_cache_valid 200 302 60m` 表示 200/302 响应缓存 60 分钟，`proxy_ignore_headers Cache-Control Expires` 则忽略源站（Tomcat）为禁止缓存而设的 Cache-Control/Expires 头。
- 浏览器不规范化 `..;`，原样发出 `/images/..;/index.jsp`；Nginx 看到路径以 `/images` 开头 → 命中缓存 location 并转发；Tomcat 剥离路径参数后把 `..;` 当作 `..` 归约，实际服务 `/index.jsp`。
- 缓存键是请求 URL `/images/..;/index.jsp`，与真实资源 `/index.jsp` 不是同一键；受害者登录态的响应被写进这个键的缓存条目后，攻击者匿名请求同一 URL 直接命中缓存，源站不再收到第二次请求。
- 危害：窃取受害者私有页面（含 CSRF token、个人信息），可进一步构造 CSRF 或账户操作。
- 顺序关键：受害者先访问（`<img>` 自动加载即可、无需点击），攻击者随后以同一 URL 取缓存。

## 触发条件

- Nginx 在某个路径前缀 location 配置 `proxy_cache`、`proxy_cache_valid`（200/302）并忽略源站缓存头（`proxy_ignore_headers Cache-Control Expires`）。
- 后端为 Tomcat（或同类支持分号路径参数 + `..` 归一化的容器）。
- 目标页面在登录态下返回敏感内容，且响应会被写入缓存（响应不含 Set-Cookie 等导致不缓存的头，或被配置忽略）。
- 受害者会被诱导访问构造出的 URL。

## 利用步骤

1. 找到带 `proxy_cache` 的前缀 location（如 /images）和会被同前缀缓存规则匹配的受限页面。
2. 用受害者 Cookie 的请求 `/images/..;/index.jsp`，确认 Tomcat 返回的是 /index.jsp 内容且状态 200。
3. 让受害者访问该 URL（`<img>` 等），使其响应进入缓存。
4. 匿名请求同一 URL，确认响应与受害者相同（含私有字段）。
5. 从缓存响应中提取 token 等敏感信息。

## PoC

```nginx
location /images {
    proxy_cache my_cache;
    proxy_pass http://tomcat_server;
    proxy_cache_valid 200 302 60m;
    proxy_ignore_headers Cache-Control Expires;
}
```

```html
<img src="http://nginx_with_tomcat.com/images/..;/index.jsp">
```

```bash
# 受害者访问后，攻击者匿名取同一 URL
curl -s http://nginx_with_tomcat.com/images/..;/index.jsp
```

说明：仅用于授权测试；未对真实站点执行。

## 变体与关联

- 关联：[[web-generic-cache-poisoning-web-cache-deception-url-normalization-mismatch]]（Web 缓存欺骗：CDN 静态判定与源站归一化错位的一般化场景）。
- 关联：[[web-java-component-tomcat-semicolon-path-param-access-bypass]]（Tomcat 分号路径参数归一化）。
- 变体：分号位置可换 `..;/`、`;%2f`、`%2e%2e%2f` 等；location 前缀可换成任何带缓存规则的前缀。
- 边界：若 Nginx 缓存键做规范化、响应含 Set-Cookie（默认不缓存）、或后端不按分号/`..` 归一化，则此链不成立。

## 检测与防御

- 检测：缓存存储中出现含 `..;` 的键；同一 URL 先出现带 Cookie 的请求、随后匿名请求命中缓存并返回他人页面。
- 防御：带缓存的 location 使用精确路径而非前缀匹配；在 Nginx 拒绝含 `;`/`..` 的 URL；私有响应返回 `Cache-Control: private, no-store` 且不 ignore 该头；缓存键规范化并随 Cookie 区分；对带 Set-Cookie 的响应不缓存。
