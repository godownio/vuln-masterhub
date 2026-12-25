---
id: web-generic-xss-csp-img-src-block-idp-redirect-onerror-step-flow
title: 用页面内 CSP img-src 白名单定向拦截请求：阻断 logout 302 到 IdP 保留 SSO 会话，并把 CSP 违规触发的 img onerror 当作 OAuth 跨步流程的 step 回调
type: scenario
domain: web
path: web/generic/xss
technique: csp-img-src-allowlist-block-redirect-onerror-flow-control
tags:
- csp
- img-src
- onerror
- oauth
- sso
- csrf
- meta
- flow-control
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1323
  verified_at: '2026-12-16T15:00:10+08:00'
  notes: 已对照原文与 5 张图核对：图04 Console 报错 Refused to load the image 'https://login.uber.com/logout?next=partners' ... img-src https://partners.uber.com 证实 CSP 拦截 302 到 IdP 的请求；图03 Network 流 partners/profile/ → login/ → login.uber.com/oauth/authorize?...&client_Id → partners/oauth/callback?code=... → partners/profile/ 证实跨步流程；卡内 meta CSP + img onerror 步进 PoC 与原文代码逐行一致。与站点既有 csp-navigation-location-meta-refresh-exfil / dangling markup 等卡用途不同，dedup 仅自匹配，非重复。
url: /docs/web/generic/xss/web-generic-xss-csp-img-src-block-idp-redirect-onerror-step-flow/
draft: false
kb_aliases:
- CSP img-src 阻断重定向
- CSP 违规 onerror 流程控制
- CSP 保留 IdP 会话
- meta CSP img-src 白名单技巧
- img-src 只放行目标域
---

## 一句话结论

在攻击者自己的 HTML 页面里放 `<meta http-equiv="Content-Security-Policy" content="img-src https://target.example">`（只允许向目标域加载图片）：请求目标域后发生的那次 302 跳转（如 `target/logout/` → `idp/logout`、`target/login/` → `idp/oauth/authorize`）因目标域不在白名单而被浏览器拦截，可达到「只登出 target、保留 idp 的 SSO 会话」；同时被 CSP 拦掉的 `img` 会立即触发 `onerror`，可以当作「该步请求已完成」的流程信号，靠它把 OAuth 的登录→回调→跳转一步步串起来（同一页面还能放行同源 `/oauth/callback?code=` 直接完成登录 CSRF）。

## 原理

- **CSP `img-src` 的作用面**：`img-src` 控制页面能加载图片的源；向不在白名单的源发起的 `<img>` 请求被拦（请求不发出、图片视为加载失败 → 立即触发 `onerror`）。若放行 `https://target.example`、不含 `idp.example`，则整个 `target` 同源请求能发出，而它们 302 后的 `idp` 目标被拦截。
- **「只登一半」**：目标站登出接口常把用户 302 到 IdP 的登出（跨域 SSO 登出）。落在 `partners.domain/logout/` 的 img 请求发出（带 target Cookie，Cookie 按当时浏览器默认跨站发送）→ 响应 302 到 `login.domain/logout` 被 CSP 拦下 → target 的会话被清掉，IdP 的 SSO 会话还在。于是后续 `target/login/` 时 IdP 可直接静默授权。
- **`onerror` 当流程信号**：无法读取跨域响应/跳转是否完成时，让每一步都用一个 img：CSP 拦掉（或因返回 HTML 不是图片）→ `onerror` → 调下一段 JS（`login()`/`redir()`），从而无需定时器就能按序推进。
- **OAuth 里怎么串**：
  1. `<img src="https://partners…/logout/" onerror="login();">` —— 只登出 target（onerror 由 302 → idp 被 CSP 拦触发）。
  2. `login()` 再 img `https://partners…/login/`（登录接口需要先被调起）；其 302 到 `idp/oauth/authorize` 被拦 → `onerror = redir`。
  3. `redir()` 取 `window.location.hash` 里的 code，img `https://partners…/oauth/callback?code=<code>`（同源，放行）→ 在受害者浏览器里完成一次登录；得到 HTML 响应的 img 也会 error → `onerror` 里 `window.location = 'https://partners…/profile/'`。
- **为什么能成**：CSP 本是防 XSS 的机制，这里被当作“选择性防火墙 + 失败即信号”用在攻击者自己的页面里（攻击页面自己给自己加 CSP，浏览器照常执行），把跨域 redirect 链拆成可控步骤。

## 触发条件

- 攻击者可控制一段在受害者浏览器里执行的 HTML/JS（自有站点、XSS、注入等），并能在其中放置 `<meta http-equiv="Content-Security-Policy">`。
- 目标站与 IdP 属不同源，且 SSO/登出/登录通过 302 在两者间跳转；受害者此时对 IdP 有活动会话（或需保留该会话）。
- 浏览器支持 `meta` CSP（现代浏览器均支持），且跨站 img 请求会携带目标站的会话 Cookie（旧浏览器默认/SameSite=None）。
- 需要把目标站同源域放进白名单里（例：`img-src https://partners.uber.com`）。

## 利用步骤

1. 找出要串联的三段：target 的登出（级联到 IdP）、target 的登录发起（302 到 IdP authorize）、target 的回调（同源 callback?code=）。
2. 攻击页面放 Caps：`<meta http-equiv="Content-Security-Policy" content="img-src https://target">`。
3. 用 `<img src="https://target/logout/" onerror="login();">` 触发“只登出 target”（302 到 IdP 的登出被 CSP 拦）。
4. `login()` 内 img `https://target/login/`，`onerror=redir`；`redir()` 用 hash 里攻击者的 code 请求同源 `/oauth/callback?code=`，在 onerror 里跳 `window.location=target/profile/`。
5. 在 profile（已登入攻击者账号）执行存好的 payload；该 payload 里再用同样手法的攻击者页 / iframe：`<img src="https://target/logout/" onerror="redir();">` + `redir(): window.location='https://target/login/'`（通过 idp 的 SSO 把受害者切回自己账号）。
6. 等待后用同源 iframe 读受害者 profile 内容。

## PoC

```html
<!-- 攻击页：CSP 只放行 target 域，把 logout 的 302 拦在 IdP 前 -->
<meta http-equiv="Content-Security-Policy" content="img-src https://partners.uber.com">
<!-- CSP 违规触发 onerror -->
<img src="https://partners.uber.com/logout/" onerror="login();">
<script>
  function login() {
    var img = document.createElement('img');
    img.src = 'https://partners.uber.com/login/';
    img.onerror = redir;
  }
  function redir() {
    var code = window.location.hash.slice(1);        // #<attackers oauth code>
    var img2 = document.createElement('img');
    img2.src = 'https://partners.uber.com/oauth/callback?code=' + code;
    img2.onerror = function () { window.location = 'https://partners.uber.com/profile/'; };
  }
</script>
```

```text
# DevTools Console 可见被拦截的报错
Refused to load the image 'https://login.uber.com/logout?next=partners' because it
violates the following Content Security Policy directive: "img-src https://partners.uber.com".
```

```html
<!-- 切回受害者账号用（放在攻击者 iframe 页）：同样 CSP 把 logout 的 302 拦掉后走 login SSO -->
<meta http-equiv="Content-Security-Policy" content="img-src partners.uber.com">
<img src="https://partners.uber.com/logout/" onerror="redir();">
<script>
  function redir() { window.location = 'https://partners.uber.com/login/'; }
</script>
```

## 变体与关联

- 变体：白名单可换成 `img-src 'self' https://target`、加 `data:` 等；被拦的请求也可能是 form/link/script（对应 CSP 指令不同，onerror 事件不同）。
- 变体：不只是登出链，任何「请求 target → 302 到另一域」的流程都可被该手法截断/保留会话（SSO 登录、OAuth authorize、断言端点等）。
- 关联：[[web-generic-xss-self-xss-oauth-login-csrf-iframe-sso-escalation]]（本技巧服务的主链：self-XSS → 登录 CSRF → iframe/SSO 切回）、[[web-generic-xss-csp-img-src-star-dangling-img-exfil]]（img-src 作为外带通道的另一用法）、[[web-generic-xss-csp-navigation-location-meta-refresh-exfil]]。
- 边界：浏览器若对跨站 img 不发 Cookie（SameSite=Lax/Strict 默认）则请求虽发出但不带会话，登出/登录无效；CSP 无法阻止顶层导航（`window.location` 跳转不受 img-src 限制，故 code 回调需用 img 触发）；IdP 侧无会话时 login 也无法静默完成。

## 检测与防御

- 防御在服务端不在浏览器：登出/登录/OAuth 回调接口做 CSRF token 与 Origin/Referer 校验，回调校验 state；IdP 登出级联需要确认页面，不能仅靠 302 静默完成。
- 会话 Cookie 设 `SameSite=Lax/Strict`（跨站 img 不带 Cookie，本技巧失效）。
- 敏感页面设置 `X-Frame-Options`/CSP `frame-ancestors`。
- 检测：短时间内同一会话出现 target 登出→登录→切换账号的异常序列；代码审计注意攻击页面自定义 CSP（安全监控处少见）；OAuth 回调 code 与 initiator 会话不一致等。
