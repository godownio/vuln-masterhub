---
id: web-generic-cache-poisoning-origin-crlf-ie-edge-utf7-xss
title: Origin 头 CRLF 注入 + 服务端缓存投毒：IE/Edge 以 \r 作头终止符，缓存响应改 UTF-7 字符集形成存储型 XSS
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: origin-crlf-cache-poisoning-ie-edge-utf7-xss
tags:
- cache-poisoning
- crlf
- cors
- origin
- ie
- edge
- utf-7
- xss
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1269
  verified_at: '2026-12-14T20:13:13+08:00'
  notes: 已对照原文核对：Origin 回显不过滤 \r、IE/Edge 以单独 \r 作头终止符、Burp 构造请求后服务端缓存回放、UTF-7 charset 改写，与原文 Server-side cache poisoning 一节一致；原文未明确写出 UTF-7 payload 的反射载体，卡内该步为按链条补全的推断。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-origin-crlf-ie-edge-utf7-xss/
draft: false
kb_aliases:
- Origin 头注入
- CORS 头 CRLF 缓存投毒
- IE/Edge \r 头终止符
- UTF-7 charset 缓存投毒 XSS
---

## 一句话结论

应用把 `Origin` 头原样回显进 `Access-Control-Allow-Origin` 且不校验 `\r`/`\n` 时，可用 Burp 构造 `Origin: z\rContent-Type: text/html; charset=UTF-7`；IE/Edge 把单独的 `\r`（0x0d）也当作响应头终止符，响应被拆成 `Access-Control-Allow-Origin: z` 与 `Content-Type: text/html; charset=UTF-7`，若服务端缓存保存该响应并回放给其他用户，IE/Edge 用户访问时页面按 UTF-7 解析，配合页面中反射的 UTF-7 编码 payload 触发存储型 XSS。

## 原理

- **Origin 反射无校验**：服务端动态回显 `Origin` 到 ACAO 响应头时，如果只做业务校验、不过滤 CR/LF，就获得响应头注入能力。
- **IE/Edge 的解析差异**：HTTP 规范要求头以 `\r\n` 结束，但 IE/Edge 把单独的 `\r` 也视为合法终止符；因此 `Origin: z\rContent-Type: text/html; charset=UTF-7` 在 IE/Edge 眼里等价于两个头：ACAO 为 `z`、Content-Type 被改写为 UTF-7。
- **缓存放大**：攻击者无法让受害者浏览器主动发送这种畸形头，但可以用 Burp 直接构造请求；若响应进入服务端共享缓存（缓存键不含 Origin），其他用户请求同一 URL 时会拿到被投毒的响应。
- **UTF-7 到 XSS**：页面字符集被改为 UTF-7 后，UTF-7 编码的 `+ADw-script+AD4-...` 会被解码为 `<script>...`；攻击者需要页面存在可反射 UTF-7 编码 payload 的参数（或响应体中已包含可控内容），即可让 IE/Edge 用户执行脚本。
- **成立前提**：Origin 回显无 CR/LF 过滤；响应可被服务端缓存且缓存键不含 Origin/畸形头；受害者使用 IE/Edge。

## 触发条件

- 应用回显 Origin 到 ACAO 且不校验控制字符；
- 存在共享缓存（CDN/反向代理/应用缓存）且缓存键未包含 Origin；
- 页面有可反射内容的参数，可承载 UTF-7 编码 payload；
- 目标用户使用 IE/Edge（对单独 `\r` 容忍）。

## 利用步骤

1. 探测 Origin 回显：发送 `Origin: https://test.example`，观察 ACAO 是否原样回显。
2. 用 Burp 发送带 `\r` 的畸形 Origin，确认响应头被拆分（`Content-Type` 等被注入）。
3. 确认响应进入缓存：重复请求/换客户端观察是否返回被投毒的头。
4. 构造含 UTF-7 编码 payload 的 URL（如参数值 `+ADw-script+AD4-alert(1)+ADw-/script+AD4-`）。
5. 用 IE/Edge 访问被投毒 URL，字符集按 UTF-7 解析，脚本执行。

## PoC

```http
GET / HTTP/1.1
Host: victim.example
Origin: z\rContent-Type: text/html; charset=UTF-7
```

IE/Edge 解析结果：

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: z
Content-Type: text/html; charset=UTF-7
```

## 变体与关联

- 变体：其他回显头（`Access-Control-Allow-Headers`、自定义头）同样可注入；charset 可换成其他可构造 XSS 的编码；缓存键包含 Origin 时攻击失败。
- 关联：CORS 缺 Vary 的客户端缓存投毒 [[web-generic-cors-missing-vary-client-cache-poisoning-header-xss]]；通用 CRLF 注入 [[web-generic-crlf-location-302-body-xss-ws-scheme]]；服务端缓存投毒链 [[web-generic-cache-poisoning-original-url-backslash-combined-json-lang-xss]]。
- 边界：仅 IE/Edge 对单独 `\r` 容忍；现代 Chromium/Firefox 不受影响；需要共享缓存且缓存策略允许存储。

## 检测与防御

- 检测：审计 ACAO 动态回显是否过滤 `\r`/`\n`；缓存键是否包含 Origin；响应中出现异常 `Content-Type` 变更。
- 防御：严格校验 Origin（`^https?://[A-Za-z0-9.-]+(:\d+)?$`，拒绝控制字符）；动态 ACAO 加 `Vary: Origin`；缓存键包含 Origin；禁止响应头注入；现代浏览器已修复单独 `\r` 解析问题。
