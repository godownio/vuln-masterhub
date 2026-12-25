---
id: web-generic-csrf-same-origin-dialog-url-csrf-token-autoadd
title: CSRF 保护绕过：同源 dialog 端点按 url 参数代发 POST 并自动附上 CSRF 令牌 fb_dtsg，一条链接触发任意同域状态变更
type: scenario
domain: web
path: web/generic/csrf
technique: same-origin-url-proxy-dialog-auto-csrf-token-bypass
tags:
- csrf
- csrf-bypass
- token
- same-origin
- url-parameter
- facebook
- post
- one-click
- account-takeover
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1359
  verified_at: '2026-12-17T12:25:04+08:00'
  notes: 已对照原文全文核对（文章无图片）：dialog_DONOTUSE?url= 端点自动附加 fb_dtsg 后向 url 指定端点 POST 的机制、三个 PoC（graphql doc_id=1740513229408093 发帖、remove_picture 删头像、delete_account dialog+locale=fr_FR）与原文逐字一致；原文为漏洞赏金报告译稿，未给完整请求包，卡内 confidence medium 合理；dedup 近邻为 OAuth token 泄露与 XSS token 绕过类，机制不同。
url: /docs/web/generic/csrf/web-generic-csrf-same-origin-dialog-url-csrf-token-autoadd/
draft: false
kb_aliases:
- Facebook CSRF 绕过
- fb_dtsg 绕过
- dialog_DONOTUSE
- comet dialog url 参数
- CSRF 令牌自动附带
- 同源 url 代理 CSRF
- dialog 代理端点 CSRF
---

## 一句话结论

Facebook 的同源端点 `/comet/dialog_DONOTUSE/?url=XXXX` 会解析 `url` 参数（另一个同域端点的路径与参数），在请求体自动补上 CSRF 令牌 `fb_dtsg` 后向该端点发 POST；攻击者把任意状态变更端点塞进 `url` 做成 www.facebook.com 上的链接发给受害者，受害者一点击就以自己的会话完成带合法 CSRF 令牌的请求——绕过 fb_dtsg 防护（原文示例：发时间线帖、删头像、弹出删号对话框）。

## 原理

- Facebook 的状态变更请求依赖 `fb_dtsg` CSRF 令牌（存在于页面源中），跨站攻击者拿不到令牌，常规 CSRF 因此失败。
- `dialog_DONOTUSE` 是 Facebook 前端 dialog 体系的通用端点：为了"按 url 参数打开任意 dialog"，它把 `url` 指定的端点和参数当作 POST 目标，并自动把当前会话的 `fb_dtsg` 附加进请求体——它相当于一个"同源令牌附加代理"。
- 攻击者构造的链接本身位于 `www.facebook.com` 域下，受害者点击后在同源页面里发起请求，浏览器自动带登录 Cookie；令牌由端点代加，攻击者全程不需要知道 `fb_dtsg`。
- `url` 值里目标端点的 `?`、`&` 需 URL 编码（`%3f`、`%26`）；`url` 可以是相对路径（如 `/api/graphql?...`、`/profile/picture/remove_picture/...`）。

## 触发条件

- 站点存在"同源通用 dialog/跳转端点，接受 url 参数并对该 url 发起带 CSRF 令牌的 POST"（或其它能自动附带 token 的同源代理）。
- 受害者为已登录状态并点击攻击者发来的链接。
- 该端点未把 url 限制在安全的展示型 dialog 白名单内，允许指向状态变更端点。

## 利用步骤

1. 选定想触发的同域 POST 端点及其参数（原文给出三个示例）。
2. 把端点+参数 URL 编码后填进 `url=`：`https://www.facebook.com/comet/dialog_DONOTUSE/?url=<endpoint%3fparams...>`。
3. 把链接发给受害者；点击后浏览器在 facebook.com 同源上下文发出带 `fb_dtsg` 的 POST。
4. 效果确认：时间线出现指定文本的帖子 / 头像被删 / 弹出删除账号对话框（可用 `locale` 参数顺带切换界面语言）。

## PoC

```text
# 1) 在时间线发帖（graphql mutate）
https://www.facebook.com/comet/dialog_DONOTUSE/?url=/api/graphql/%3fdoc_id=1740513229408093%26variables={"input":{"actor_id":{TARGET_ID},"client_mutation_id":"1","source":"WWW","audience":{"web_privacyx":"REDECATED"},"message":{"text":"TEXT","ranges":[]}}}

# 2) 删除头像
https://www.facebook.com/comet/dialog_DONOTUSE/?url=/profile/picture/remove_picture/%3fdelete_from_album=1%26profile_id={TARGET_ID}

# 3) 弹出“删除账号”对话框，并用 locale 改语言
https://www.facebook.com/comet/dialog_DONOTUSE/?url=/help/delete_account/dialog/%3f__asyncDialog=0%26locale=fr_FR
```

## 变体与关联

- 同文章将其作为投递器搭出完整账号接管链：[[web-generic-auth-facebook-add-contactpoint-email-oauth-token-ato]]。
- 其他 CSRF token 绕过思路：[[web-generic-csrf-token-not-bound-to-session-cross-account-reuse]]、[[web-generic-csrf-xss-same-origin-token-iframe-bypass]]、[[web-generic-csrf-jsonp-htmlcallback-page-source-token-extract-bypass]]、[[web-generic-csrf-token-non-session-cookie-set-cookie-injection]]。
- 变体：任何"同源 + 自动带 token + 用户可控 url"的端点（通用跳转、预览、分享 dialog、OAuth 弹窗等）都可套用同一思路；若 url 被限制为固定 dialog 路径，可看该路径的 query 参数能否继续注入。
- 边界：站点若把 url 参数限制为白名单、或 token 与动作/表单绑定，该绕法失效。

## 检测与防御

- 检测：访问 dialog_DONOTUSE?url= 且 url 指向状态变更端点（graphql、profile/picture/remove_picture、delete_account 等）；同源页发起的 POST 的 Referer/来源是通用 dialog 而非对应功能页。
- 防御：通用 dialog 的 url 只允许白名单内的展示型路径，剥离/拒绝 query；状态变更端点校验 CSRF token 与具体动作/表单绑定；改用 SameSite Cookie；敏感操作（删号、加联系方式）要求密码或二次确认。
