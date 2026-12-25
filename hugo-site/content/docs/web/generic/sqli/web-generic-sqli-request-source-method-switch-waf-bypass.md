---
id: web-generic-sqli-request-source-method-switch-waf-bypass
title: WAF 只查一种请求方法或参数来源：换 method（任意方法名按 GET 取参）与换来源（Cookie / $_REQUEST / Request() 合并取值）绕过 SQLi 过滤
type: scenario
domain: web
path: web/generic/sqli
technique: request-source-method-switch-waf-bypass
tags:
- web
- sqli
- waf-bypass
- http-method
- parameter-source
- cookie
- content-type
- parser-differential
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1456
  verified_at: '2026-12-21T05:02:38+08:00'
  notes: 已对照原文核对：Request('id') GET/POST 混淆（METHOD 为 GET 带 urlencoded body）、PHP $_REQUEST 含 COOKIE、Apache 任意 method（DOTA）按 GET 取参、GET→POST→multipart 切换顺序与 Burp change request method/body encoding 均出自原文；PoC 为依原文机制构造的示意请求。无真实目标域名。
url: /docs/web/generic/sqli/web-generic-sqli-request-source-method-switch-waf-bypass/
draft: false
kb_aliases:
- 参数来源混淆
- $_REQUEST 含 COOKIE
- Request() GET POST 混淆
- 变换请求方式
- 任意 method 绕过 WAF
- 畸形 method
- GET 不如 POST POST 不如 multipart
---

## 一句话结论

WAF 常只对某一种请求方法（如 GET 查询串）或某一种参数来源（GET/POST 表单）做注入检测，而后端取参接口会合并多种来源或忽略方法名：ASP/ASP.NET 的 `Request('id')` 同时收 GET/POST/Cookie，GET 请求带 form-urlencoded 请求体照样取到值；PHP `$_REQUEST` 默认含 COOKIE；一些 Apache 版本无论 method 叫什么（如 `DOTA`）都按 GET 取查询串；表单提交还有 URL 编码 → multipart 的优先级。把 payload 换到 WAF 不检查的方法/来源里发送即可绕过。

## 原理

- **WAF 的检查维度与实际取参不一致**：WAF 按"方法 + 参数来源"设定检查范围（例如只查 GET 的 query、只查 POST 的 body），只要 payload 落在它没覆盖的来源里，就完全不进入 SQLi 检测；后端却按统一接口从所有来源取值，语义不变。
- **ASP/ASP.NET `Request('id')` 的合并行为**：`Request('id')` 依次汇总 QueryString、Form、Cookies、ServerVariables 等来源；原文指出构造一个 METHOD 为 GET、但带有 POST 内容和 `Content-Type: application/x-www-form-urlencoded` 的请求包，`Request('id')` 仍会取到 POST 内容。WAF 若只按"GET 方法 → 只看 query"处理，就看不到 body 里的 payload。
- **PHP `$_REQUEST` 含 COOKIE**：默认变量顺序下 `$_REQUEST` 合并 GET/POST/Cookie；WAF 过滤了 GET/POST 但没有过滤 Cookie 时，把参数改从 Cookie 提交即可。
- **任意 method 当 GET**：原文称某些 Apache 版本处理请求时不论 method 是什么都会返回 GET 的查询参数，把 `GET` 换成 `DOTA` 之类的自造方法名仍能工作；而严格按 method 为 GET 才检查的 WAF 就取不到任何参数。
- **请求方式的尝试顺序**：原文经验是 GET 不如 POST，POST 不如 multipart/form-data（各脚本/框架对 form 解析的支持不同），常规手段被拦时应逐级切换方法、编码（urlencoded ↔ form-data ↔ multipart）与来源（query ↔ body ↔ cookie）再试。
- **边界**：依赖具体框架的取参实现（`Request()` 合并 / `$_REQUEST` 变量顺序 / Apache 对任意 method 的处理）与 WAF 的检查范围；后端只从固定来源取参或 WAF 做全来源+全方法检测时失效。原文未附逐项复现截图（该节为经验汇总），confidence 记为 medium。

## 触发条件

- 存在注入点，且 WAF 对请求方法/参数来源的覆盖不完整（只查 GET query 或只查 POST body 等）；
- 后端用会合并多来源的取参接口（ASP/ASP.NET `Request()`、PHP `$_REQUEST`），或服务器对任意 method 都填充查询参数（旧 Apache + PHP 等）；
- 攻击者可自由构造请求（Burp 的 Change request method / Change body encoding）。

## 利用步骤

1. 先确认注入与拦截：基线 payload 在 GET query 被拦时，依次换 POST body（urlencoded）、multipart/form-data、Cookie 再发，观察是否放行。
2. ASP/ASP.NET 目标：构造 `GET` 请求但在 body 放 `Content-Type: application/x-www-form-urlencoded` 与 `id=<payload>`，利用 `Request('id')` 仍取 body 值的特点避开"只查 GET query"的规则。
3. PHP 目标：把同名参数放进 `Cookie: id=<payload>`，走 `$_REQUEST`。
4. Apache 目标：把 `GET` 换成自造方法名（如 `DOTA`），query 里的参数仍会被后端取到，而只认 `GET` 的 WAF 规则不生效。
5. 命中后按常规注入步骤取数。

## PoC

```http
# ASP/ASP.NET：method 为 GET，但参数放在 urlencoded body，Request('id') 仍取到
GET /detail.aspx HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 16

id=1%20and%201=1

# PHP $_REQUEST：参数改由 Cookie 提交
GET /news.php HTTP/1.1
Host: target
Cookie: id=1%20and%201=1

# Apache：自造 method 名，query 参数仍按 GET 取用
DOTA /news.php?id=1%20and%201=1 HTTP/1.1
Host: target

# POST 表单编码切换（urlencoded → multipart）
POST /news.php HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="id"

1 and 1=1
------x--
```

## 变体与关联

- 变体：同篇的"双重 URL 编码"（应用层再次 URL 解码）与"$_REQUEST 只过滤 get/post 漏 cookie"属同族来源/解码层差异。
- 关联：[[web-generic-sqli-waf-multipart-parser-differential-bypass]]（Content-Type 切 multipart 与 boundary 混淆）；
- 关联：[[web-generic-sqli-json-content-type-downgrade-waf-bypass]]（改 Content-Type 让 WAF 不解析 body）；
- 关联：[[web-generic-sqli-content-type-dual-header-waf-bypass]]（Content-Type 双头混淆）；
- 关联：[[web-generic-sqli-iis-unicode-percent-decoding-waf-bypass]]（同篇另一族：IIS/ASP 解码特性）；
- 关联：[[web-generic-sqli-mssql-hpp-comma-swallow-waf-bypass]]（同名参数 HPP 拆分，另一类来源差异）。
- 边界：WAF 覆盖全部方法与来源、后端只从单一来源取参时失效。

## 检测与防御

- WAF：对所有请求方法、所有参数来源（query、body、Cookie、header）统一解码与检测；对未知/非常规 HTTP method 直接拒绝或按 GET 处理。
- 服务端：明确取参来源（不要用 `Request()`/`$_REQUEST` 一把抓）；参数化查询；统一 `variables_order` 配置。
- 检测特征：非常规 method（非 GET/POST/PUT 等标准方法）、GET 请求携带 form body、Cookie 中出现 SQL 关键字特征。
