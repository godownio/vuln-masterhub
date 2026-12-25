---
id: web-generic-xss-nginx-add-header-location-override-security-headers-lost
title: Nginx add_header 继承被 location 内任意 add_header 覆盖清空：父块 X-Frame-Options/CSP 安全头在子块静默丢失，XSS 防护失效直接执行
type: scenario
domain: web
path: web/generic/xss
technique: nginx-add-header-inheritance-shadow-security-headers-xss
tags:
- web
- nginx
- add_header
- security-headers
- csp
- x-frame-options
- misconfiguration
- xss
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1333
  verified_at: '2026-12-16T21:13:12+08:00'
  notes: '已对照原文与截图 08-11 逐项核对：/safe 响应带 Content-Security-Policy: default-src ''self'' 与 X-Frame-Options: DENY，页面 <img src=x onerror="alert(1)"> 被 CSP 拦截不弹窗（截图 09 仅破图）；/dangerous 因 location 内 add_header X-Content-Type-Options nosniff 导致父块安全头全部丢失，仅剩 nosniff，Content-Length 30 与截图一致，页面弹窗 alert 1（截图 11）。配置片段、继承规则说明与原文一致；无来源 URL/文章 ID/比赛名，domain 与 path 首段一致（web/generic/xss），affected_versions 未设正确（nginx/1.12.2 为截图中的测试环境版本）。dedup 自命中 1 条、related 仅 proxy_set_header 提权卡（不同指令/不同目标，非同链），判 new 成立。'
url: /docs/web/generic/xss/web-generic-xss-nginx-add-header-location-override-security-headers-lost/
draft: false
kb_aliases:
- nginx add_header 继承覆盖
- add_header 安全头丢失
- nginx CSP 失效
- X-Frame-Options 被子块覆盖
- add_header 不继承父块
- nginx 子块覆盖父块 add_header
---

## 一句话结论

Nginx 的 `add_header` 只有在当前层级（server/location/if）没有定义任何 `add_header` 时才继承上一级；若 server 级配置了 `add_header X-Frame-Options DENY;` 与 `add_header Content-Security-Policy "default-src 'self'";`，而某个 location 里又写了任意一条自己的 `add_header`（例如 `X-Content-Type-Options nosniff`），该 location 的响应就只剩子块这条头，父块的 CSP 与 X-Frame-Options 全部静默丢失，导致该路径下的 XSS 在没有 CSP 拦截的情况下直接执行（同理失去防点击劫持保护）。

## 原理

- Nginx `add_header` 官方继承规则：仅当当前配置层级没有任何 `add_header` 指令时，才继承上一层级的 `add_header`；一旦当前层级（location 块）出现任意一条 `add_header`，继承被完全打断，响应中只带当前层级定义的这几条头。
- 原文示例配置：`server` 块写 `add_header X-Frame-Options DENY; add_header Content-Security-Policy "default-src 'self'";`；`location = /safe { return /xss.html; }` 不写 add_header，响应继承到 `Content-Security-Policy: default-src 'self'` 和 `X-Frame-Options: DENY`，页面中的 `<img src=x onerror="alert(1)">` 被 CSP 拦下、不弹窗；`location = /dangerous { add_header X-Content-Type-Options nosniff; return /xss.html; }` 写了 add_header，响应只剩 `X-Content-Type-Options: nosniff`，CSP 与 X-Frame-Options 都不见了，同一个页面 `alert(1)` 直接执行。
- 危害成立的原因：安全响应头常被集中写在 server 层当作“全局默认防护”，但运维在某个 location 为静态资源/特定路由补一条缓存或 nosniff 类 add_header 时，会把这层防护在该 location 静默清零；攻击者只需找存在 own add_header 的 location 下的反射/存储 XSS 或可控 HTML 即可绕过 CSP，或用 iframe 嵌入绕过 X-Frame-Options。

## 触发条件

- Nginx 在 server/全局层级通过 `add_header` 配置了 CSP、X-Frame-Options 等安全响应头；
- 目标 location 内定义了任意一条自己的 `add_header`（即便与安全头无关，如 `X-Content-Type-Options`、缓存头）；
- 该 location 可返回攻击者可控的 HTML/存在 XSS 反射点，或可被 iframe 嵌入；
- 浏览器按响应头执行 CSP/X-Frame-Options 策略。

## 利用步骤

1. 对目标各路径发请求看响应头：若某路径缺少 server 层应有的 CSP / X-Frame-Options，只返回某条子块 add_header（如 `X-Content-Type-Options: nosniff`），即命中。
2. 定位该 location 的页面/接口，寻找反射或存储 XSS 输入点。
3. 在该路径下注入 XSS 载荷（原文示例页面 `/xss.html` 即 `<img src=x onerror="alert(1)">`），浏览器因无 CSP 正常执行脚本。
4. 同路径下若原本靠 X-Frame-Options 防点击劫持，也可构造 iframe 嵌入作变体利用。

## PoC

危险配置（原文）：

```nginx
server {
    ...
    add_header X-Frame-Options DENY;
    add_header Content-Security-Policy "default-src 'self'";

    location = /safe {
        return /xss.html;
    }
    location = /dangerous {
        add_header X-Content-Type-Options nosniff;
        return /xss.html;
    }
}
```

`/xss.html` 内容：`<img src=x onerror="alert(1)">`

对比响应（原文抓包）：

```http
GET /safe HTTP/1.1
Host: target
```

```http
HTTP/1.1 200 OK
Server: nginx/1.12.2
Content-Security-Policy: default-src 'self'
X-Frame-Options: DENY
...
<img src=x onerror="alert(1)">
```

（被 CSP 拦截，不弹窗）

```http
GET /dangerous HTTP/1.1
Host: target
```

```http
HTTP/1.1 200 OK
Server: nginx/1.12.2
Content-Type: text/html
Content-Length: 30
X-Content-Type-Options: nosniff

<img src=x onerror="alert(1)">
```

（无 CSP/X-Frame-Options，弹窗 `1`）

## 变体与关联

- 变体：任何在当前层级新增 `add_header` 的场景都会触发同类覆盖——补 CORS 头、缓存头、`X-Content-Type-Options`、`Access-Control-Allow-Origin` 等的 location；嵌套 `if` 块里的 add_header 也会形成新的继承层级。
- 变体：若安全头写在 `location /` 里，其他更具体的 location 同样因自带 add_header 而丢失安全头。
- 关联：CSP 缺失/绕过类 XSS 利用卡见 `web/generic/xss`；X-Frame-Options 缺失导致的点击劫持见 `web/generic/clickjacking`。
- 边界：若某 location 未定义任何 add_header（或使用能合并/追加头部的第三方模块），则继承正常；CSP 无效还取决于浏览器支持与页面是否被缓存旧响应。

## 检测与防御

- 修复原则：在使用 add_header 的每个 location 中重新声明全部安全头（可抽成 snippet 用 `include` 引入），避免只写子块头；或改用支持继承/追加语义的头部模块（如 headers-more）统一管理。
- 配置审计/自动化测试：对每个 location 发请求检查 CSP、X-Frame-Options、X-Content-Type-Options 等是否齐全；CI 中 grep 所有 `add_header` 所在层级并要求安全头在同一层级重复出现。
- 检测：响应头在不同路径间缺少 CSP/X-Frame-Options；页面 XSS 在应被 CSP 拦截的站点上仍触发 `alert`/外带请求。
- 加固：CSP 使用更严格策略并配合服务端输出编码，不把安全头当作唯一 XSS 防线。
