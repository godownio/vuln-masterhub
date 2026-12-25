---
id: web-generic-xss-nginx-proxy-pass-trailing-slash-uri-reencode-xss
title: Nginx proxy_pass 带尾斜杠重编码不全：路径中 URL 编码的 XSS Payload 被还原为尖括号/引号直抵后端反射
type: scenario
domain: web
path: web/generic/xss
technique: nginx-proxy-pass-uri-reencode-incomplete-xss
tags:
- xss
- nginx
- reverse-proxy
- proxy_pass
- url-encoding
- parser-differential
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1339
  verified_at: '2026-12-17T01:51:17+08:00'
  notes: 已对照原文核对：location / { proxy_pass http://backend_server/; } 带尾斜杠时 Nginx 先解码用于匹配再重编码转发，' " < > 等字符不再编码；浏览器发送的 /path/%3C%22xss_here%22%3E/ 被还原为 /path/<"xss_here">/ 抵达后端反射点，与原文示例一致；无尾斜杠时原样转发不成立；dedup 复核非同链；原文未标注受影响版本（卡内已注明依赖版本需目标验证）。
url: /docs/web/generic/xss/web-generic-xss-nginx-proxy-pass-trailing-slash-uri-reencode-xss/
draft: false
kb_aliases:
- Nginx 反向代理 XSS
- proxy_pass 尾斜杠 XSS
- Nginx 重编码不全
- 路径 URL 编码 XSS 绕过
- 浏览器 URL 编码被代理还原
---

## 一句话结论

当后端 Web 应用把请求路径直接反射进页面时，现代浏览器会把路径里的 `< " > '` 做 URL 编码，本来难以 XSS；但若前面是 Nginx `location / { proxy_pass http://backend/; }`（带尾斜杠），Nginx 解码路径做匹配后再编码转发时不会对 `' " < >` 等字符编码，Payload 会以原始 `<"xss_here">` 形态到达后端被反射，造成 XSS。

## 原理

- 反向代理通用流程：解析请求 → URL 解码 → 规范化路径 → 按规则调整 → 转发后端。
- Nginx 的 `proxy_pass` 以 `/` 结尾（带 URI）时，会先把请求 URI 解码、规范化用于 location 匹配，再把处理后的路径重新编码后转发给后端。
- Nginx 的重编码不覆盖所有字符：例如 `' " < >` 不会被编码（与浏览器行为不同），于是 `%3C%22xss_here%22%3E` 解码后以 `<"xss_here">` 原文出现在发给后端的 URI 中。
- 若后端应用存在「从请求路径/路径参数直接读取内容并输出到 HTML」的反射点，Nginx 就替攻击者完成了「解码并保留危险字符」这一步，绕过浏览器侧的编码限制，构成 XSS。
- 原文对比：`proxy_pass http://backend;`（无尾斜杠）时 Nginx 原样转发原始请求，不做上述解码/重编码，此路径不成立。
- 该行为依赖 Nginx 版本与具体配置（原文未标注版本），且仍要求后端存在把路径内容反射进响应的接收点。

## 触发条件

- 前端 Nginx 反向代理配置 `location / { proxy_pass http://backend_server/; }`（proxy_pass 地址以 `/` 结尾）。
- 后端 Web 应用把请求路径（或其一部分）未转义地输出到 HTML（反射型接收点）。
- 攻击者能诱导受害者访问构造的 URL（或先用 curl 验证后端收到了解码后的危险字符）。
- 目标 Nginx 版本的重编码不覆盖 `' " < >`（原文所述特性，需在目标上验证）。

## 利用步骤

1. 确认目标是 Nginx 反向代理且 `proxy_pass` 以 `/` 结尾（由已知配置、响应头或行为差异判断）。
2. 找到把请求路径/URL 内容反射进响应 HTML 的后端页面。
3. 构造 Payload 放进路径并整体 URL 编码：`/path/%3C%22xss_here%22%3E/`（浏览器访问地址栏时发送的就是编码形态）。
4. Nginx 解码用于匹配、重编码不全，后端收到 `path/<"xss_here">/` 并反射；浏览器把响应里的 `<"xss_here">` 作为标签/属性解析执行。
5. 若浏览器地址栏仍对字符编码，可用 curl/Burp 直接发编码后的请求，观察后端回显是否已是解码后的危险字符。

## PoC

```text
# 浏览器请求（地址栏原样发送的编码路径）
http://victim.com/path/%3C%22xss_here%22%3E/

# Nginx 转发给后端的请求
http://backend_server/path/<"xss_here">/

# 后端把路径反射回 HTML 时，尖括号与引号已是原始字符
```

说明：仅用于授权测试；未对真实站点执行。

## 变体与关联

- 同族（同一 proxy_pass 配置与解析差异）：[[web-generic-auth-nginx-proxy-pass-no-slash-weblogic-fragment-path-bypass]]、[[web-generic-auth-nginx-proxy-pass-no-slash-weblogic-semicolon-path-param-bypass]]（无尾斜杠时 Nginx 原样转发原始请求的绕过对比），以及 [[web-generic-auth-nginx-prefix-location-proxy-pass-dotdot-traversal]]。
- 相关：[[web-generic-xss-eval-location-pathname-nginx-percent2f-js-syntax]]（location.pathname 读取 + Nginx `%2f` 解码的 XSS 场景）。
- 变体：带尾斜杠且后端为 Tomcat/WebLogic 时，可继续尝试 `#`、`;` 等路径字符测试解析差异。

## 检测与防御

- 后端对所有从请求路径/URL 读取并输出到 HTML 的内容做 HTML 实体编码，不依赖浏览器侧编码。
- Nginx 升级到对转发 URI 正确编码的版本；审计 `proxy_pass` 尾斜杠配置带来的 URI 重编码行为差异。
- 检测：WAF 对路径中解码后出现 `<`、`>`、引号与脚本片段的请求告警；关注响应中反射的路径内容是否含未转义危险字符。
