---
id: web-java-component-jolokia-mimetype-content-type-override-reflected-xss
title: Jolokia mimeType 参数把响应 Content-Type 从 application/json 改成 text/html：路径段中的 <svg onload> 原样回显成可执行 HTML → 反射型 XSS（CVE-2018-1000129）
type: scenario
domain: web
path: web/java/component
technique: jolokia-mimetype-content-type-override-reflected-xss
tags:
- web
- java
- jolokia
- xss
- reflected-xss
- content-type
- mime-type
- cve-2018-1000129
cve:
- CVE-2018-1000129
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
affected_versions: 1.4.0 及以下（原文：1.5.0 已修复）
verification:
  verified_by: verifier-V1464
  verified_at: '2026-12-21T08:58:51+08:00'
  notes: 已对照原文与图 04 核对：Jolokia 默认 application/json、GET 参数 mimeType=text/html 覆盖响应的 Content-Type(原文示例 :8161/api/jolokia/read?mimeType=text/html)、路径段中的 <svg onload=alert(document.cookie)> 原样回显进错误响应(图 04 响应体 IllegalArgument 文本)并在 text/html 下执行、弹窗显示 JSESSIONID(图 04)均与原文一致；受影响版本 1.4.0 及以下/1.5.0 修复有原文明确表述，frontmatter affected_versions 与原文一致待保留。无厂商名/作者名入卡。dedup 唯一 duplicate 为卡片自身，related 均非同链。未在本机复现。
url: /docs/web/java/component/web-java-component-jolokia-mimetype-content-type-override-reflected-xss/
draft: false
kb_aliases:
- CVE-2018-1000129
- Jolokia XSS
- mimeType=text/html
- Jolokia 反射型 XSS
- Content-Type 覆盖导致的 XSS
- Jolokia 路径段回显 XSS
---

## 一句话结论

Jolokia 默认响应 `Content-Type: application/json`，浏览器不会把回显内容当 HTML 解析；但 1.4.0 及以下把 GET 参数 `mimeType`（如 `mimeType=text/html`）用于决定响应的 Content-Type，而请求路径段又被原样回显在响应体里（错误信息中）。于是访问 `/<prefix>/<任意含 HTML 的路径段>?mimeType=text/html`，路径段中的 `<svg onload=alert(document.cookie)>` 就以 text/html 呈现并被浏览器执行 —— 反射型 XSS（CVE-2018-1000129）。

## 原理

- Jolokia Web 应用默认以 `application/json` 输出；即使把用户输入原样插进响应，JSON 的 Content-Type 会让浏览器只当数据展示，不解析 HTML。
- 阅读源码可见 Jolokia 允许通过 GET 参数 `mimeType` 覆盖响应的 Content-Type（原文：`http://host:8161/api/jolokia/read?mimeType=text/html`）。
- Jolokia 在处理 `/read<path>` 一类请求时会把不合法的路径/参数回显进错误响应（原文示例 `java.lang.IllegalArgumentException : No type with na...`，响应体为 HTML 文本）；攻击者把 `<svg onload=alert(document.cookie)>` 直接放在 `read` 之后的路径段，回显即为 HTML 片段。
- 两者组合：`mimeType=text/html` 让浏览器把响应按 HTML 解析，路径段回显的 `<svg onload=...>` 无交互触发脚本 —— 反射型 XSS。原文 Browser 截图验证弹窗显示了当前 Cookie：`JSESSIONID=bok09zff660a3ggz4sxbmnum`。
- 影响：在该域下窃取 Cookie/会话、以受害者身份操作、篡改页面或攻击浏览器；原文指出可未经授权访问用户认证会话。

## 触发条件

- Jolokia 1.4.0 及以下（原文：1.5.0 修复；同时修复 CVE-2018-1000130）。
- Jolokia 端点对外可达（原文示例走 `:8161/api/jolokia/`，即内嵌 Jolokia 的管理端路径），请求路径/错误回显未做 HTML 编码。
- 响应 Content-Type 可由 `mimeType` 参数控制为 `text/html`（原文实测可行）。
- 诱导受害者访问构造好的同域 URL（或端点本身被 HTML 包裹加载）。

## 利用步骤

1. 确认目标 Jolokia 端点可达（如 `http://host:8161/api/jolokia/`），响应默认 `application/json`。
2. 验证 Content-Type 覆盖：请求 `.../api/jolokia/read?mimeType=text/html`，观察响应头 `Content-Type` 变为 text/html。
3. 验证路径段回显：在 `read` 后接非法路径段，观察错误响应中是否原样回显该串。
4. 构造 XSS URL：把 `<svg onload=alert(document.cookie)>` 放在 `read` 之后作为路径段，并带 `mimeType=text/html`：
   `http://<target>:8161/api/jolokia/read<svg onload=alert(document.cookie)>/?mimeType=text/html`
5. 浏览器打开，脚本执行（原文截图弹窗显示 `JSESSIONID=...`）；实际利用可换为外带 Cookie 或 CSRF 操作。

## PoC

```text
# Content-Type 覆盖验证
GET /api/jolokia/read?mimeType=text/html HTTP/1.1

# 完整 XSS URL（原文截图地址栏）
http://<target>:8161/api/jolokia/read<svg onload=alert(document.cookie)>/?mimeType=text/html

# 原文截图结果：页面为 text/html 渲染，弹窗
#   JSESSIONID=bok09zff660a3ggz4sxbmnum
```

## 变体与关联

- 通用路径段反射 XSS 原语：[[web-generic-xss-path-segment-reflected-svg]]（不含 Content-Type 覆盖这一环）。
- 同组件另一漏洞（同批披露、同版本受影响）：[[web-java-component-jolokia-proxy-target-url-jndi-injection-rce]]（CVE-2018-1000130，代理模式 JNDI 注入 RCE）。
- 变体：`mimeType` 可试 `text/html`、`application/xhtml+xml` 等；回显点也可尝试 query 值、`mbean` 参数等（原文仅演示路径段）。
- 关联：组件的 Content-Type 覆盖参数是 JSON 端点变 XSS 的常见模式（类似 `?format=html` 类参数）。

## 检测与防御

- 检测：访问日志中 Jolokia 路径出现 `<svg`/`%3Csvg` 等 HTML 标签与 `mimeType=text/html`（或 `mimeType` 出现在 JSON 接口上）；响应头 Content-Type 非预期变为 text/html；WAF 规则匹配路径/查询中的 `<` 标签与 mimeType 组合。
- 防御：升级 Jolokia 至 1.5.0+；限制 Jolokia 端点的网络可达性/加认证；在反代层对 `mimeType` 参数做白名单（如只允许 application/json）；对错误响应做 HTML 实体编码；设置 `X-Content-Type-Options: nosniff` 与合适的 CSP；Cookie 设 HttpOnly（降低会话窃取影响）。
