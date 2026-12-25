---
id: web-generic-csrf-login-token-get-url-referer-unchecked-iframe
title: 登录 CSRF：GET 登录端点凭未使用的登录 token 直接登录且不校验 Referer，攻击者用自己 token 的链接把受害者登进攻击者账号
type: scenario
domain: web
path: web/generic/csrf
technique: login-csrf-unused-login-token-get-no-referer-check
tags:
- csrf
- login-csrf
- token
- referer
- session-fixation
- iframe
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1390
  verified_at: '2026-12-19T18:10:12+08:00'
  notes: 已对照原文与截图核对：GET /Index/Login?token= 携带未使用 token 即可登录、不检查 Referer（原文：这个请求不会检查referer，携带未使用过的token请求这个链接就能登陆成功）、302 后 Set-Cookie 建立会话（截图 03，token 前缀 e330e041 与原文截图一致）、攻击者用自己的未使用 token 让受害者 iframe/链接登录均与原文一致；无来源URL/文章ID/社区名泄漏。原文无受影响版本，未设 affected_versions。dedup 复查：related 含 CSRF token 未绑定会话、referer 回调主机等其它机制，非同链，保留。
url: /docs/web/generic/csrf/web-generic-csrf-login-token-get-url-referer-unchecked-iframe/
draft: false
kb_aliases:
- Login CSRF
- 登录 CSRF
- 登录 token 未绑定会话
- token 登录链接 CSRF
- iframe 登录 CSRF
---

# 一句话结论

登录端点 `GET /Index/Login?token=<token>` 只要 token 未被使用就能登录成功，且不校验 Referer/Origin、token 也不与发起登录的浏览器会话绑定；攻击者先在自己账号的第三方登录回调中拿到一个未使用的 token，再让受害者浏览器请求/嵌入 `https://<A 站>/Index/Login?token=<攻击者 token>`，受害者就被登进攻击者账号（Login CSRF）。

# 原理

- **端点来源**：该端点是第三方登录（如 QQ OAuth）流程的最后一步——中转站回调签发一次性登录 token 后 302 到 `A/Index/Login?token=...`，A 站校验 token 合法即种下登录 Cookie。
- **缺陷 1（无跨站防护）**：端点接受 GET URL 中的 token 直接完成登录，不校验 Referer/Origin，也没有 CSRF token——任何第三方页面可用 iframe、链接或顶层跳转让受害者浏览器访问该 URL。
- **缺陷 2（token 未绑定发起会话）**：token 一次性签发并可用，但与「发起登录的浏览器会话」无绑定。攻击者可以截获一个自己账号的未使用 token，把它交给受害者浏览器使用。
- **为什么成立**：服务端把「持有有效未使用 token」等同于「该浏览器用户就是 token 的所有者」，而 token 出现在 URL 中可被第三方页面引用，且没有 Referer 校验或会话绑定，于是受害者会话被建立为攻击者账号。
- **影响与放大**：受害者之后在站内的操作都发生在攻击者账号里；更关键的是，它能把「仅登录后才触发的 DOM-XSS」变成可打任意用户——先让受害者进入攻击者会话，再触发该 XSS，并借同源条件窃取受害者的第三方登录 token（完整链见关联卡）。

# 触发条件

- 登录端点（如 `/Index/Login?token=`）接受 URL/query 中的一次性登录 token，未使用即可登录。
- 端点不校验 Referer/Origin/CSRF token，token 不绑定发起登录的会话。
- 攻击者可先用自己的账号拿到一个未使用 token（在第三方登录回调跳转 URL 中截获，不把它用掉）。
- 受害者浏览器能发起跨站请求（iframe/顶级导航）；若 Cookie 设为 SameSite=Lax/Strict 或浏览器限制第三方 Cookie，需改用顶级导航/新窗口打开该 URL。

# 利用步骤

1. 攻击者用自己的账号走一遍第三方登录，在回调跳转处抓到一个未使用的 token（例如 `https://<A>/Index/Login?token=e330e041...`，截获后不让自己的浏览器完成这一步）。
2. 构造攻击页面，内嵌 iframe 或引导访问：`https://<A>/Index/Login?token=<My_token>`。
3. 受害者访问攻击页面后，浏览器跨站请求该登录 URL；服务端凭未使用 token 种下会话 Cookie，受害者会话变成攻击者账号。
4. 验证：受害者刷新站内页面显示为攻击者账号；如该账号有「仅登录后可触发」的 DOM-XSS，攻击者随即构造该 XSS 页面继续利用（见关联卡的完整链）。

# PoC

```html
<iframe src="https://<target>/Index/Login?token=<ATTACKER_UNUSED_TOKEN>"
        sandbox="allow-popups allow-scripts allow-same-origin"
        width="500" height="500"></iframe>
```

关键请求：

```http
GET /Index/Login?token=<ATTACKER_UNUSED_TOKEN> HTTP/1.1
Host: <target>
# 无 Referer/Origin 校验；token 未使用即登录成功并 Set-Cookie
```

# 变体与关联

- 变体：若 iframe 被第三方 Cookie 策略限制，改用窗口顶层跳转或 `window.open`；若登录要求 POST，可用自动提交表单。
- 变体：token 即使绑定了账号（token 内含用户身份），只要未使用即可登录、且不与会话绑定，同样可做登录 CSRF。
- 关联：[[web-generic-csrf-token-not-bound-to-session-cross-account-reuse]]（CSRF token 未绑定会话：用攻击者账户的合法 token 为受害者构造 CSRF，机制相近但对象是 CSRF token 而非登录凭证）、[[web-generic-oauth-missing-state-account-link-csrf-takeover]]（缺失 state 的账号绑定 CSRF）、[[web-generic-oauth-login-csrf-dom-xss-fragment-token-ato]]（本原语 + DOM-XSS + fragment token 窃取的完整账号接管链）。
- 边界：登录端点校验 Referer/Origin、token 一次性使用且与发起会话绑定（state/CSRF token）时失效；Cookie 的 SameSite 与第三方 Cookie 策略会限制 iframe 触发方式。

# 检测与防御

- 修复：登录消费 token 时校验 Referer/Origin；把 token 与发起登录的浏览器会话绑定（Cookie/state）；登录动作改用 POST + CSRF token。
- 修复：token 一次性且短时效，使用后立即作废。
- 检测：登录请求的 Referer 为站外或指向攻击页；新签发的 token 在签发时的 IP/UA 与消费时不一致。
- 加固：登录后提示当前账号，敏感操作二次确认；会话 Cookie 设置 SameSite=Lax。
