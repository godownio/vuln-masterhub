---
id: web-generic-auth-page-token-sender-fbid-impersonate-admin-message
title: 页面访问令牌混用越权：用 Page Token 替换用户 OAuth 令牌并篡改 sender_fbid，冒充页面管理员向任意用户发媒体消息
type: scenario
domain: web
path: web/generic/auth
technique: page-token-sender-fbid-admin-impersonation-message
tags:
- web
- auth
- authorization-bypass
- token-confusion
- idor
- oauth
- graph-api
- messenger
- impersonation
- mobile-api
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1317
  verified_at: '2026-12-16T01:19:30+08:00'
  notes: 已对照原文全文与4张图片核对：Messenger 媒体消息接口 Authorization 头换 Page Token、Graph API GET /v3.2/<page_id>?fields=access_token 换令牌、sender_fbid 改受害者管理员 ID、修复后 err_code 1545003 均与原文及 img01-img04 一致；原文未写受影响版本，未设 affected_versions；token 均已占位；未执行 PoC。
url: /docs/web/generic/auth/web-generic-auth-page-token-sender-fbid-impersonate-admin-message/
draft: false
kb_aliases:
- Page Token 冒充管理员
- sender_fbid 篡改越权
- 页面令牌越权发消息
- Facebook Messenger 越权
- 页面访问令牌滥用
- Graph API page access_token
- 代表其他用户发送消息
---

## 一句话结论

当 Messenger 媒体消息接口把「页面访问令牌（Page Token）」当成发信人身份令牌、并信任客户端提交的 `sender_fbid` 时，攻击者可用自己的用户 OAuth 令牌经 Graph API `GET /v3.2/<page_id>?fields=access_token` 换出页面令牌，替换请求的 `Authorization` 头，再把 `sender_fbid` 改成该页面管理员/编辑/主持人的用户 ID，即可冒充其身份向任意用户发送图片/视频/语音消息。

## 原理

- **接口形态**：客户端发媒体消息时请求 `POST /messenger_image/<hash>`、`/messenger_video/<hash>`、`/messenger_audio/<hash>`，身份凭据是 `Authorization: OAuth <token>`，发送者与收件人由 `sender_fbid`、`to` 两个字段指定。
- **Page Token 的获取**：页面级访问令牌可用用户 OAuth token 调 Graph API `GET /v3.2/<page_id>?fields=access_token` 换出，返回 `{"access_token":"...", "id":"<page_id>"}`；它的语义是「代表这个页面」。
- **服务端校验缺陷**：消息接口只验证 token 属于该页面（页面作用域合法），没有验证 token 的颁发对象/操作者是否与 `sender_fbid` 一致，也没有校验发送者在该页面的角色与 token 主体的绑定——于是拿一个 page-scoped token 加一个页面管理员的用户 ID，就能以管理员名义发消息。
- **前置条件**：受害者须在攻击者可控的页面上拥有 admin/editor/moderator 角色（攻击者在自己的页面上把受害者设为管理员/编辑/主持人），这样 `sender_fbid=<受害ID>` 能通过页面角色校验。
- **为什么成立**：token 的作用域是「页面」，请求的身份字段却是「用户」；两端主体不一致，服务端把合法 token 当作对任意同页用户的代理授权，形成 confused-deputy 型越权。
- **修复**：平台修复后禁止用 page token 代表任何管理员（含本账号）发消息，页面令牌只能代表页面本身；越权请求返回 `err_code 1545003`（「您无法执行该操作」）。

## 触发条件

- 服务端消息接口接受 page-scoped token 作为用户消息的身份凭据，且信任客户端提交的 `sender_fbid`。
- 攻击者能取得某页面的 Page Token（自己拥有该页面权限即可用 Graph API 换）。
- 受害者在攻击者可控页面拥有 admin/editor/moderator 等角色。
- 可用代理抓包并重放移动端请求。

## 利用步骤

1. 准备攻击者与被冒充者两个账号，在攻击者控制的页面上把受害者设为管理员/编辑/主持人。
2. 手机抓包：攻击者用 Messenger 发送图片/视频/语音，拦截 `POST /messenger_image/...`（或 video/audio）请求，记录 `Authorization: OAuth <user token>`、`sender_fbid`、`to`。
3. 用该用户 token 在 Graph API Explorer（或 curl）请求 `GET /v3.2/<page_id>?fields=access_token`，拿到页面 `access_token`。
4. 把请求头替换为 `Authorization: OAuth <page_access_token>`，`sender_fbid` 改为受害者用户 ID，`to` 改为目标接收者 ID，重放请求。
5. 接收者收到来自受害者账号的媒体消息；改 `to` 可发给任意用户，完成冒充。

## PoC

```http
# 1) 用用户 OAuth token 换页面令牌
GET /v3.2/<page_id>?fields=access_token HTTP/1.1
Host: graph.facebook.com
Authorization: Bearer <user_access_token>
→ {"access_token":"<page_access_token>","id":"<page_id>"}
```

```http
# 2) 用页面令牌 + 受害者 sender_fbid 重放媒体消息
POST /messenger_image/<hash> HTTP/1.1
Host: <messenger-api-host>
Authorization: OAuth <page_access_token>
sender_fbid: <victim_admin_id>
to: <receiver_id>
original_timestamp: 1556554877552
Content-Type: application/octet-stream

<media bytes>
```

video/audio 请求同型（`/messenger_video/...`、`/messenger_audio/...`），同样只需替换 `Authorization`、`sender_fbid`、`to`。

## 变体与关联

- 变体：视频/语音走 `POST /messenger_video/<hash>`、`/messenger_audio/<hash>`，字段与图片接口一致。
- 变体：同类「页面/租户级 token + 客户端指定 actor ID」的接口（发帖、评论、私信、通知）都可能存在相同的主体不一致缺陷。
- 关联：与普通水平越权（IDOR，改 `to`/对象 ID 越权访问他人资源）同源；核心是 token 作用域与身份字段不一致且服务端不校验二者绑定（confused deputy）。
- 边界：服务端要求用户级 token、强制 `sender_fbid` 等于 token 主体、或禁止 page token 代表页面管理员时失效（平台修复后即返回 1545003）。

## 检测与防御

- 检测：媒体/消息接口出现 page token 用作发信身份；token 主体与 `sender_fbid` 归属不一致；同一 page token 频繁变换 `sender_fbid`/`to`；异常来源的媒体消息。
- 防御：严格区分用户级与页面级 token 的权限边界，page token 只能代表页面自身；`sender_fbid` 等服务端可推导的身份字段必须以 token 为准，忽略或校验客户端提交值；页面角色变更与异常发信审计。
- 加固：接口按 token scope 做细粒度授权；关键操作二次确认；对越权尝试返回统一错误并告警。
