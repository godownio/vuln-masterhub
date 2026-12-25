---
id: defense-hardening-csp-script-src-whitelist-block-operator-injection
title: Nginx 用 add_header 下发 CSP script-src 白名单防运营商注入劫持：script-src 'self' 'unsafe-inline' 'unsafe-eval' *.example.com 拦截非白名单域外链注入 JS，report-uri 审核误拦，彻底方案是 HTTPS
type: scenario
domain: defense
path: defense/hardening
technique: csp-script-src-whitelist-anti-operator-script-injection-hijack
tags:
- defense
- hardening
- csp
- nginx
- hijack
- script-src
- browser-security
- http-header-injection
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1482
  verified_at: '2026-12-21T17:13:27+08:00'
  notes: 已对照原文核对：原文 CSP 的用途（防运营商注入 JS 劫持、HTTPS 为彻底方案、全站 HTTPS 有难度时用 CSP 过渡、部署前开抓包走一遍网站功能、可用 report-uri 记录拦截审核误拦）与原文一致；原文 nginx 片段为 add_header Content-Security-Policy 的 script-src 白名单（保留 unsafe-inline/unsafe-eval 与自域通配），卡内已注明原文冒号引号为排版笔误并给出标准语法与 *.example.com 占位；unsafe-inline 使内联注入不受来源限制的边界说明属准确推断；dedup 复核 related 均为 CSP 绕过攻击侧卡，非同链；domain 与 path 首段一致、cve 为 []、无 sources 字段、无赛事名；原文无受影响版本，affected_versions 留空正确。未验证点：未在实机浏览器/Nginx 验证 CSP 头与误拦。
url: /docs/defense/hardening/defense-hardening-csp-script-src-whitelist-block-operator-injection/
draft: false
kb_aliases:
- CSP 防劫持
- CSP 防运营商注入
- Content-Security-Policy 防网页劫持
- script-src 白名单 运营商
- CSP report-uri 误拦审核
- nginx add_header CSP
---

## 一句话结论

在 Nginx 里用 `add_header Content-Security-Policy` 下发 `script-src` 白名单（如 `'self' 'unsafe-inline' 'unsafe-eval' *.example.com`），让浏览器只执行白名单来源的脚本：运营商等中间人在明文 HTTP 响应里注入的外链 `<script src="http://注入域名/...">` 不在白名单中，会被浏览器拦下；在无法立刻全站 HTTPS 时用作防网页被注入 JS 劫持的过渡手段。

## 原理

- CSP 的 `script-src` 指令限制页面能执行哪些来源的脚本；浏览器加载脚本前检查其源是否匹配指令，不匹配就阻止执行。
- 运营商劫持的常见做法是在明文 HTTP 响应中注入 JS（通常是 `<script src="http://运营商域名/...">` 外链脚本）；这些脚本的源不在白名单中，于是被浏览器拦截，而本站脚本（`'self'` 与自域通配子域）照常加载。
- 原文策略保留了 `'unsafe-inline'`（允许内联脚本）与 `'unsafe-eval'`（允许 eval），是为兼容既有业务；代价是**内联注入的 `<script>...</script>` 不会被按来源拦截**。因此该配置只挡「来源不在白名单的外链脚本」，不能当通用 XSS 防护。
- HTTPS 是彻底方案（TLS 上运营商无法注入明文内容）；原文明确说在全站上 HTTPS 有难度时先用 CSP 过渡。
- Nginx 层下发比改业务代码快捷，但 `add_header` 有继承规则：子 `location` 里只要再写任意 `add_header`，上层 server 的 `add_header` 全部不继承，需要确认最终响应确实带上了 CSP 头。

## 触发条件

- 站点经明文 HTTP 提供、存在运营商/中间人注入 JS 的链路；有 Nginx 配置权限。
- 站点的所有合法脚本来源能在白名单内列全（本站域、必要的第三方域），且业务允许加 CSP 头。
- 上线前要按原文提示开抓包把网站功能都走一遍，确认不误拦正常资源；建议同时配 `report-uri` 收集拦截记录来审核误拦。

## 部署步骤

1. 用抓包/代理梳理站点的全部脚本来源（本站、CDN、统计等第三方），确定白名单范围。
2. 在 Nginx server（或对应 location）加 `add_header Content-Security-Policy "script-src 'self' 'unsafe-inline' 'unsafe-eval' *.example.com; report-uri /csp-report"`。
3. 全站回归功能，查看浏览器 Console 的 CSP 报错与 report-uri 上报，调整白名单直到无误拦。
4. 稳定后逐步收紧：评估去掉 `'unsafe-inline'`/`'unsafe-eval'`、把 `*.example.com` 收窄为具体域名；能上 HTTPS 时优先 HTTPS。

## PoC

```nginx
# 原文写法中的冒号与引号为排版笔误，实际需使用标准 nginx 语法
add_header Content-Security-Policy "script-src 'self' 'unsafe-inline' 'unsafe-eval' *.example.com; report-uri /csp-report";
```

验证：响应头出现 `Content-Security-Policy`；页面里插入一条白名单外的外链脚本（如 `<script src="http://evil.example.net/x.js"></script>`）时被 CSP 拦截并在 Console 报错。

## 变体与关联

- 收紧变体：去掉 `'unsafe-inline' 'unsafe-eval'`，改用 hash/nonce 放行内联脚本，才是对 XSS 有实质意义的 CSP；可同时加 `default-src`、`object-src 'none'`、`base-uri 'self'`。
- Nginx `add_header` 继承坑见 [[web-generic-xss-nginx-add-header-location-override-security-headers-lost]]：子 location 里再写 add_header 会让上层 CSP 头丢失。
- 白名单过宽会被绕过：通配子域被接管、同源 JSONP 回调等都可在白名单内执行攻击者 JS，见 [[web-generic-xss-csp-whitelist-hijacked-subdomain-script]]、[[web-generic-xss-csp-self-jsonp-callback-bypass]]。
- 彻底方案：全站 HTTPS（配合 HSTS），从传输层消除明文注入面。

## 检测与防御

- 检测：用 `curl -I` 或浏览器开发者工具确认响应带 CSP 头；用 report-uri/report-to 收集违规报告，观察被拦来源与误拦。
- 防御：HTTPS 优先；白名单最小化，不把可能被接管的域写进去；在边缘/WAF 侧监控响应被篡改（异常追加的 `<script>`、注入内容等）。
