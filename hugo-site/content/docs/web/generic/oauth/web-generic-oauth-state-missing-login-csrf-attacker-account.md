---
id: web-generic-oauth-state-missing-login-csrf-attacker-account
title: OAuth2 授权回调 state 缺失/未校验：攻击者用自己账号授权拿到 code，删去 state 后把回调链接发给受害者，受害者被登录进攻击者账号（登录 CSRF）
type: scenario
domain: web
path: web/generic/oauth
technique: oauth2-state-missing-login-csrf
tags:
- oauth
- oauth2
- csrf
- login-csrf
- state
- session-confusion
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1465
  verified_at: '2026-12-21T09:07:29+08:00'
  notes: 已对照原文核对：state 未添加或未起作用引发登录 CSRF 的四步复现（第三方登录授权→302 回声回调 code+state→删 state→受害者点击登录攻击者账号）与原文一致；卡片中第三方登录平台名与回调路径已匿名化，无商业平台名残留；与既有账号绑定 CSRF 卡（绑定接口+管理员 bot 场景）在触发/过程/影响（登录 CSRF 账号混淆 vs 账号接管）上明显不同，--force 新增理由成立；dedup 复核 top related 同结论；原文未给受影响版本，affected_versions 留空恰当；原文未给实测截图，卡片已注明
url: /docs/web/generic/oauth/web-generic-oauth-state-missing-login-csrf-attacker-account/
draft: false
kb_aliases:
- OAuth 登录 CSRF
- state 参数缺失
- state 未校验
- 账号混淆 CSRF
- 受害者登录攻击者账号
- OAuth2 CSRF
---

## 一句话结论

OAuth2 授权码登录中 `state` 参数缺失或未起作用时，攻击者先用自己的 OAuth 账号完成授权、拿到带 `code` 的回调 URL，删去 `state` 参数后把该回调链接发给受害者；受害者点击后其浏览器用该 `code` 换取会话、被登录进攻击者的账号——即 OAuth 登录 CSRF（账号混淆）。

## 原理

- **state 的作用**：OAuth2 授权码流程里，应用在跳转授权时生成不可预测的 `state` 并与当前浏览器会话绑定，回调时校验，用于把「回调里的 code」与「发起授权的会话」绑在一起，防止 CSRF。`state` 未添加或回调不校验时，任何人的 code 回调都会被无条件接受。
- **攻击方式**：攻击者用自己的 OAuth 账号（如某第三方 OAuth 登录）在目标站正常走一遍授权，捕获 302 回调 `https://<target>/back/oauth?code=...&state=...`；删掉 `state` 参数后把回调链接发给受害者。
- **为什么受害者的点击会生效**：回调端点收到 `code` 后向 OAuth 提供方换取 token/身份并下发会话 Cookie；它无法分辨这个 code 是攻击者浏览器发起的。受害者浏览器访问该链接，会话就被绑定为攻击者的 OAuth 身份，受害者「被登录为攻击者」。
- **危害与放大**：受害者以为自己在用正常账号，可能在攻击者账号下留下敏感数据（收货地址、支付信息、搜索记录、上传内容），攻击者事后登录即可读取；也可作为「仅登录后可用」漏洞（如存储型 XSS）的触发前提。
- **为什么不是正常登录**：正常流程要求 state 与发起授权的会话匹配；回调缺 state/不校验时该绑定缺失，攻击者注入的 code 即可跨浏览器生效。

## 触发条件

- 站点使用 OAuth2 授权码模式作为第三方登录（如接入某第三方 OAuth 提供方）。
- 授权请求不带 `state`，或服务端下发的 `state` 只是摆设（回调不校验或校验永远通过）。
- 回调端点凭 `code` 即可完成登录并下发会话，不要求额外的会话绑定。
- 能诱导受害者点击链接（聊天、邮件、短链、页面跳转等）。

## 利用步骤

1. 攻击者访问目标站登录入口，用**自己的** OAuth 账号（如某第三方平台账号）完成第三方授权。
2. 抓取站点回调请求：`https://<target>/back/oauth?code=<攻击者的 code>&state=<state>`（原文示例）。
3. 删去 `state` 参数（服务端不校验 state 时保留或删除均可），得到 `https://<target>/back/oauth?code=<code>`，把该链接发给受害者。
4. 受害者点击后，浏览器访问回调，站点用攻击者的 code 换取身份并下发会话 → 受害者被登录进攻击者账号。
5. 视场景放大：诱导受害者在「攻击者账号」中填写/上传敏感信息后由攻击者读取；或结合仅登录后可见的存储型 XSS 等漏洞进一步利用。

## PoC

```text
# 第 1 步：攻击者完成第三方授权后抓到的回调（原文示例）
GET https://<target>/back/oauth?code=35072F11AEE413B87553B32F6168B5DA&state=TCHmIyWrvP

# 第 3 步：删去 state 后发给受害者
GET https://<target>/back/oauth?code=35072F11AEE413B87553B32F6168B5DA
```

```text
# 效果：受害者浏览器被回调端点用该 code 建立会话，登录进攻击者的 OAuth 账号
#（原文未给目标站点实测截图；该四步复现流程为本场景最小 PoC 结构）
```

## 变体与关联

- 关联：[[web-generic-oauth-missing-state-account-link-csrf-takeover]]（同样利用 state 缺失，但场景是把管理员账号**绑定**到攻击者 OAuth 账号并借 admin bot 投递，属账号绑定 CSRF；本卡是纯登录 CSRF，受害者被登入攻击者账号，无绑定接口与 bot 依赖）。
- 关联：[[web-generic-xss-self-xss-oauth-login-csrf-iframe-sso-escalation]]（以「无 state 的 OAuth 回调把受害者登进攻击者账号」为登录 CSRF 环节放大 self-XSS 的组合链）。
- 关联：[[web-generic-oauth-login-csrf-dom-xss-fragment-token-ato]]（登录 CSRF 登入攻击者账号 + DOM-XSS + fragment token 窃取的组合链）。
- 关联：[[web-generic-csrf-login-token-get-url-referer-unchecked-iframe]]（非 OAuth 的登录 CSRF：未使用登录 token 的 GET 登录链接）。
- 变体：`state` 存在但服务端不校验 → 保留原 state 或任意伪造 state 同样成立；把「登录」换成「绑定第三方账号」即成账号绑定 CSRF。
- 边界：提供方/回调强制校验一次性 state 并与会话绑定、启用 PKCE、回调要求当前会话内的 CSRF token 时该链失效。

## 检测与防御

- 防御：授权请求生成不可预测的 `state` 并与发起会话绑定，回调严格比对且一次性失效；为 OAuth 流程启用 PKCE；对绑定/解绑等敏感回调额外要求 CSRF token 与当前密码。
- 检测：回调请求缺少 `state` 或 `state` 与发起会话不匹配；同一 `code` 在不同于发起授权的浏览器/IP/UA 使用；登录后立刻出现异常敏感操作。
- 加固：第三方登录后对绑定手机/支付等敏感操作要求二次认证；监控登录会话与 OAuth 身份来源不一致的事件。
