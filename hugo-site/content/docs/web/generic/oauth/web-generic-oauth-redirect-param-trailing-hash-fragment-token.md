---
id: web-generic-oauth-redirect-param-trailing-hash-fragment-token
title: 'OAuth 回跳参数 s_url 尾部追加 %23/%3f/%20 绕过校验：token 被拼到 # 之后落入 fragment，登录失败且 token 留在 location.href'
type: scenario
domain: web
path: web/generic/oauth
technique: oauth-callback-url-trailing-hash-token-fragment-leak
tags:
- oauth
- redirect-validation
- fragment
- token-leak
- bypass
- url-parsing
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1390
  verified_at: '2026-12-19T18:10:08+08:00'
  notes: 已对照原文与截图核对：/login/thirdpartyJump?s_url=... 校验严格、尾部 fuzz 仅 3f/20/23 通过（截图 Intruder 长度 585/582/577 vs 505）、%23 追加后 302 Location .../Index/Login#?token=...（token 落 fragment、服务端收不到而登录失败、token 留在 location.href）均与原文及截图一致；无来源URL/文章ID/社区名泄漏。原文无受影响版本，未设 affected_versions。dedup 复查：唯一 related 为前缀白名单 host 解析绕过/授权码泄露到攻击者域的另一机制，非同链，保留。
url: /docs/web/generic/oauth/web-generic-oauth-redirect-param-trailing-hash-fragment-token/
draft: false
kb_aliases:
- s_url 校验绕过
- '回跳地址尾部 # 绕过'
- unsafe URL redirect
- OAuth token 落 fragment
- thirdpartyJump s_url
---

# 一句话结论

第三方登录回跳参数 `s_url` 的白名单校验很严格（改路径、追加普通字符都不会生成带 token 的跳转），但在合法 URL 末尾追加 `%23`（`#`）能通过校验并照常生成 token，最终 302 落到 `https://<A 站>/Index/Login#?token=<token>`：token 被 `#` 切进 fragment，A 站服务端收不到 token 而认证失败，浏览器停在登录页，但 token 完整留在 `location.href` 中，可被同源 JS 读取外带。

# 原理

- **两层跳转的登录流程**：用户 QQ OAuth 登录后先到中转站（B 站）回调，B 站签发一次性登录 token 并 302 回 A 站：`Location: https://<A>/Index/Login?token=<token>`；A 站校验 token 合法后种下登录 Cookie。
- **校验缺陷**：B 站对 `s_url` 做白名单式校验（域名/路径不符或附加普通字符时不生成 token），但未对 URL 尾部做规范化：在合法 URL 后追加 `%23`（`#`）、`%3f`（`?`）、`%20`（空格）仍被接受并照常生成 token（原文 Burp Intruder 按字节 fuzz 出这 3 个值，其余字节均不生成）。
- **为什么 `#` 有用**：B 站把 `?token=...` 拼在末尾，得到 `.../Index/Login#?token=<token>`。按 URL 规范 `#` 之后是 fragment，**浏览器不会把 fragment 发给服务器**：A 站收到的是不带 token 的 `/Index/Login`，认证失败并停留在 Login 页；而浏览器的 `location.href` 完整包含 token，可被同源脚本读取（配合 DOM-XSS 即可窃取）。
- **为何是安全影响**：token 是一次性登录凭证；正常流程下 A 站在服务端消费它并跳转，攻击者看不到；`#` 使它绕过服务端消费、原样暴露在客户端 URL 中，且未被消耗。

# 触发条件

- 第三方登录回跳参数（如 `s_url`）使用严格白名单校验，但未拒绝尾部追加的 `#`/`?`/空格等字符，且校验通过后直接拼接 token 跳转。
- token 以 query 形式拼在回跳 URL 末尾。
- 站内存在能从 `location.href`/`location.hash` 读取并外带数据的同源脚本（如 DOM-XSS），或攻击者能以其它方式读到受害者地址栏 URL。

# 利用步骤

1. 抓正常回调：`GET /login/thirdpartyJump?s_url=https%3A%2F%2F<A>%2FIndex%2FLogin` → `302 Location: https://<A>/Index/Login?token=<token>`。
2. 用 Burp Intruder 在 `s_url` 尾部 fuzz 单字节（0x00-0xff）；观察到 `3f`、`20`、`23` 三个值追加后仍返回带 token 的 302（响应长度 585/582/577，其余 505），即 `%3f`→`?`、`%20`→空格、`%23`→`#`。
3. 选 `%23`：请求 `GET /login/thirdpartyJump?s_url=https%3A%2F%2F<A>%2FIndex%2FLogin%23`，响应 `Location: https://<A>/Index/Login#?token=<token>`。
4. 浏览器跟随：A 站只收到 `/Index/Login`（没有 token）→ 认证失败，停在 Login 页；地址栏 URL 为 `https://<A>/Login#?token=<token>`，token 位于 fragment。
5. 同源 JS 读取 `location.href` 并外带 token（原文与 DOM-XSS 组合，详见关联卡）；攻击者再用该 token 正常访问 `https://<A>/Index/Login?token=<token>` 登录。

# PoC

```http
GET /login/thirdpartyJump?s_url=https%3A%2F%2F<A>%2FIndex%2FLogin%23 HTTP/1.1
Host: <B>

HTTP/1.1 302 Found
Location: https://<A>/Index/Login#?token=<TOKEN>
```

随后的跳转落点：

```text
https://<A>/Login#?token=<TOKEN>
```

# 变体与关联

- 变体：不同实现对尾部字符的处理不同，可在回跳参数校验点做 0x00-0xff 字节 fuzz 找「追加后仍生成 token」的字符；`?` 与空格同样通过校验，可用于干扰后续参数拼接。
- 变体：同类「先校验完整 URL、再在其后拼接凭据」的缺陷也适用于 `redirect_uri`、`next_url` 等参数。
- 关联：[[web-generic-oauth-token-theft-open-redirect-fragment]]（token 落 fragment 后经开放重定向外带）、[[web-generic-xss-url-fragment-whitelist-server-client-differential]]（fragment 不发给服务器的客户端/服务端解析差异）、[[web-generic-oauth-login-csrf-dom-xss-fragment-token-ato]]（本绕过 + DOM-XSS + 登录 CSRF 的完整账号接管链）。

# 检测与防御

- 修复：回跳参数必须用 URL 解析后的 scheme+host+path 做精确白名单匹配，拒绝含 fragment、多余 query 或尾部未识别字符的输入；需要参数时用服务端白名单映射，不要直接透传 URL。
- 修复：token 绑定发起登录的会话且一次性、短有效期；消费失败即作废。
- 检测：`s_url`/回跳参数尾部出现 `%23`、`#`、`%3f`、`%20`；响应 `Location` 中出现 `#?token=`。
- 检测：同一 token 在登录失败后又被另一客户端成功使用（被窃取重放）。
