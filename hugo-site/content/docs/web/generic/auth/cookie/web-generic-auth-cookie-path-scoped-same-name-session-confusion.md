---
id: web-generic-auth-cookie-path-scoped-same-name-session-confusion
title: 同名不同 path 的双会话 Cookie 混淆：浏览器先发路径更具体的同名 Cookie、PHP $_COOKIE 只取第一个，path=/my/ 的 Cookie 让 /my/ 走攻击者会话而其它路径仍用受害者会话
type: scenario
domain: web
path: web/generic/auth/cookie
technique: same-name-path-scoped-cookie-first-cookie-session-confusion
tags:
- web
- cookie
- php
- session
- cookie-path
- session-confusion
- cookie-tossing
- auth
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1334
  verified_at: '2026-12-16T21:56:53+08:00'
  notes: 已对照原文全文核对：PHP $_COOKIE 只保留第一个同名 Cookie、Chrome/Firefox 优先发送路径更具体的 Cookie、document.cookie 种 path=/my/ 的 MoodleSession 与 poisoned、logout 路径在 /my/ 之外不清 /my/ Cookie、PoC 片段均与原文一致；原文无 CVE/受影响版本，未设 affected_versions。
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-path-scoped-same-name-session-confusion/
draft: false
kb_aliases:
- 双会话 Cookie
- 同名 Cookie 不同 path
- Cookie 路径优先级
- cookie path 会话混淆
- PHP $_COOKIE 第一个 Cookie
- MoodleSession 双 cookie
- path=/my/ Cookie
---

## 一句话结论

当服务端（PHP）按 `$_COOKIE` 取**第一个**同名 Cookie 来确定会话，而浏览器对同一请求按“路径更具体的 Cookie 在前”的顺序发送同名 Cookie 时，只要能在目标源里执行 JS（如 self-XSS），就能用 `document.cookie` 种一个更具体的 path（如 `/my/`）的同名会话 Cookie：对 `/my/` 的请求浏览器先发该 Cookie，服务端按它把 `/my/` 解析成攻击者会话（页面渲染攻击者可控内容）；而其它路径仍只发送 path=/ 的受害者 Cookie —— 同一浏览器里“/my/ 走攻击者会话、其它请求走受害者会话”。

## 原理

- **PHP 侧**：请求同时带两个同名 Cookie（`MoodleSession=A; MoodleSession=B`）时，PHP 只把第一个写进 `$_COOKIE`，第二个被忽略。于是 Cookie 头的先后顺序直接决定用哪个会话标识。
- **浏览器侧**（Chrome/Firefox 实测）：同一域名可同时存在多个同名但 path 属性不同的 Cookie；对一个请求，浏览器发送所有路径匹配的 Cookie，且**路径更具体（更长）的排在前面**。于是：
  - `path=/` 的 Cookie：受害者（Alice）会话，所有路径都会发送；
  - `path=/my/` 的 Cookie：攻击者（Bob）会话，仅 `/my/` 及其子路径发送，且排在 `path=/` 之前。
  - 请求 `/my/` 时 Cookie 头为 `MoodleSession=<Bob>; MoodleSession=<Alice>` → PHP 取 Bob → 返回攻击者 Bob 的仪表板；
  - 请求 `/admin/...` 等其它路径时只发 `path=/` 的 Alice Cookie → 受害者会话。
- **如何种下 /my/ Cookie**：需要先在目标源有 JS 执行（本文是 self-XSS：仪表板 HTML 块）。脚本用 XHR 从攻击者服务器 `cookie.php` 取攻击者另一个会话 id，写 `document.cookie = "MoodleSession=<attackerCookie>; path=/my/; ..."` 和 `poisoned=1; path=/my/; ...`；再通过站内 logout 链接登出当前 `path=/` 会话——logout 请求路径不在 `/my/` 下，不会携带/清除这个 `/my/` Cookie，所以它留下来。
- **效果**：受害者之后以自己的账号登录（`path=/` Cookie 为受害者会话，如 admin），打开 `/my/` 时却加载攻击者的仪表板（脚本在此执行）；脚本随后发往其它路径的请求携带的是受害者会话 → 实现“页面来自攻击者、请求以受害者权限执行”。

## 触发条件

- 服务端按 Cookie 头顺序取第一个同名 Cookie 作为会话（PHP 默认行为）；
- 目标站会话 Cookie 非 HttpOnly，或至少允许 JS 写同名 Cookie（攻击者需要同源 JS 执行来种 Cookie，如 self-XSS / 存储型 XSS 等）；
- 浏览器发送路径更具体的同名 Cookie 在前（Chrome、Firefox 行为）；
- 应用按路径区分功能（如 `/my/` 个人仪表板），可以让被覆盖的会话只作用于特定页面。

## 利用步骤

1. 在目标源取得 JS 执行（本文：个人仪表板 HTML 块 → 攻击者账户仪表板放脚本）。
2. 攻击者服务器准备 `cookie.php` 返回攻击者的会话 id（attackerCookie）。
3. 第一段脚本：`document.cookie = "MoodleSession="+attackerCookie+"; path=/my/; expires=...;"`，并设 `poisoned=1; path=/my/`；再跳站内 logout 链接注销当前攻击者 `path=/` 会话（不携带 /my/ Cookie）。
4. 受害者用自己的账号登录（例如 admin）后访问 `/my/`：浏览器先发 `/my/` 的 Cookie → 服务端按攻击者会话渲染攻击者仪表板（含脚本）；脚本读到 poisoned 后执行第二阶段。
5. 第二阶段脚本的发往 `/admin/...` 等路径的 XHR/fetch 只带受害者 `path=/` 会话 → 以受害者权限执行任意操作（管理员场景见关联卡：上传插件 → RCE）。

## PoC

```javascript
// 攻击者仪表板脚本（第一段）：种 path=/my/ 的同名会话 Cookie，再登出当前攻击者主会话
let attackerCookie = /* 从攻击者服务器 cookie.php 取到的另一会话 id */;
document.cookie = "MoodleSession=" + attackerCookie + "; path=/my/; expires=Thu, 31 Dec 2020 01:00:00 UTC;";
document.cookie = "poisoned=1; path=/my/; expires=Thu, 31 Dec 2020 01:00:00 UTC;";
document.location.replace(document.querySelector("a[data-title='logout,moodle']").href);
```

```
GET /my/ HTTP/1.1
...
Cookie: MoodleSession=<attacker-session>; MoodleSession=<victim-session>
# 浏览器把 path=/my/ 的排在前面；PHP $_COOKIE['MoodleSession'] = 第一个 = attacker-session
# 其它路径（如 /admin/...）只发送 path=/ 的 victim-session
```

## 变体与关联

- 本文主链：[[web-generic-xss-self-xss-dashboard-login-csrf-path-cookie-admin-rce]]（self-XSS + 登录 CSRF/模拟 + 本 Cookie 技巧 → 管理员会话上传插件 RCE）。
- 概念相近：cookie tossing（子域写同名 Cookie 覆盖父域 Cookie）、session fixation——本卡是「同一域名不同 path 的同名 Cookie + 服务端取第一个」的版本。
- 变体：其它服务端同理（任何只取第一个同名 Cookie 的框架/语言）；path 可换成任意会渲染攻击者内容的前缀（如 `/profile`、`/api/my`）。

## 检测与防御

- 检测：请求的 Cookie 头中出现重复的同名会话 Cookie；出现非标准 path 的会话 Cookie；`/my/` 等页面的会话用户与其它请求不一致；登录后紧接 logout 且带异常 path Cookie。
- 防御：服务端拒绝含重复 Cookie 名的请求（或显式按固定规则取并校验）；会话 Cookie 加 `HttpOnly`（JS 不能写）与 `Secure`；Session 绑定 UA/IP 等指纹；不要把「路径前缀」当权限边界；对仪表板 HTML 块做白名单清洗。
