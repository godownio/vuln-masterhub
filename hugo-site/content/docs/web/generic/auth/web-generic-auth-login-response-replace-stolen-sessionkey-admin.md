---
id: web-generic-auth-login-response-replace-stolen-sessionkey-admin
title: Burp Match and Replace 替换登录响应体：把「username or password error」换成带盗取 sessionKey 的 success JSON，任意账密登录即成为管理员
type: scenario
domain: web
path: web/generic/auth
technique: login-response-replace-stolen-sessionkey-admin
tags:
- web
- auth
- response-tampering
- sessionkey
- burp
- match-and-replace
- login-bypass
- session-hijack
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1357
  verified_at: '2026-12-17T11:09:30+08:00'
  notes: 已对照原文全文与 7 张截图核对：POST /api/admin/user/login 成功响应（body.sessionKey+permission:*，code 200）与失败响应（message username or password error，code 306）、getLoginUser 带 nonce_str/appId/sessionKey/sign 返回 permission:*、请求有 sign 无法改参而改响应、Burp Match and Replace（Type=Response body，注释 fake）规则与截图一致、任意账密以 testaaa 登录后进入后台截图一致；原文未给受影响版本区间，affected_versions 保持省略；CVE 无；domain=web 与 path 首段一致；无比赛名/题目名/靶场名/来源 URL/文章 ID；未在本机复现。
url: /docs/web/generic/auth/web-generic-auth-login-response-replace-stolen-sessionkey-admin/
draft: false
kb_aliases:
- 登录响应替换 注入 sessionKey
- Match and Replace 响应体 登录
- 篡改登录响应 成为管理员
- sessionKey 登录绕过
- 响应包替换 admin sessionKey
---

## 一句话结论

JSPGOU 单店版登录接口 `POST /api/admin/user/login` 返回 JSON：密码正确时 `{"body":{"sessionKey":"…","permission":"*"},"message":"success","code":200}`，密码错误时 `{"body":"","message":"username or password error","code":306}`。拿到 XSS 窃得的管理员 sessionKey 后，用 Burp 的 Match and Replace（Type: Response body）把错误响应整段替换成带该 sessionKey 的 success JSON，再「放开代理随便输账号密码登录」：前端会保存响应里的 sessionKey 并在后续请求中回传，服务端认这个真实 sessionKey → 任意账号密码登录即成为管理员（permission 为 `*`）。

## 原理

- **登录流程**：前端 POST `/api/admin/user/login`（表单参数 userName、passWord、nonce_str、appId、sign）→ 成功响应 body 带 sessionKey 与 permission（`*` 为管理员）。
- **后续请求全靠 sessionKey**：登录后的第一个请求（截图 `POST /api/admin/user/getLoginUser`）带 `nonce_str=…&appId=…&sessionKey=<…>&sign=<…>`，响应 `{"body":{"permission":"*"},"message":"success","code":200}`。服务端按 sessionKey 认人。
- **请求被签名，改不了参数**：每个请求带 sign（数据包校验），无法直接改参数；但前端信任登录响应——响应里的 sessionKey 会被保存并在之后自动带进每个请求。于是攻击点从请求转到响应。
- **做法**：Burp → Options → Match and Replace，加一条规则：Type=Response body，Match=`{"body":"", "message":"username or password error", "code":306}`，Replace=`{"body":{"sessionKey":"<盗取的管理员 sessionKey>","permission":"*"}, "message":"success", "code":200}`（启用，注释 fake）。随后任意输入账号密码点登录，代理把错误响应换成 success JSON；前端存下 stolen sessionKey，后续请求（getLoginUser 等）返回 `permission:"*"` → 进入管理员后台。
- **为什么成立**：服务端校验的是真实的 sessionKey（从受害人处偷来，属管理员会话）；攻击者不需要知道任何口令，攻击的是「客户端根据登录响应决定当前会话」这一信任链。
- **在组合链中的位置**：前台存储型 XSS 偷 sessionKey（见关联）→ 本卡把 sessionKey 灌回自己浏览器 → 管理员后台 → 资源管理上传 JSP Getshell。

## 触发条件

- 登录流程的会话凭据（如 sessionKey）与权限（permission）由登录响应的 JSON 决定，前端保存后带进后续请求；请求参数有签名（sign）防篡改。
- 攻击者已窃得某管理员的有效 sessionKey（如通过存储型 XSS 读 localStorage）。
- 客户端只信任响应体；签名只保护请求。
- 攻击者能对登录流量做中间人响应修改（原文明用 Burp 代理 + Match and Replace）。

## 利用步骤

1. 先通过前台存储型 XSS 等取得管理员 sessionKey（形如 `c9a23148…`）。
2. 抓取登录请求 `POST /api/admin/user/login`，确认成功 / 失败两种响应 JSON 的结构（成功体含 sessionKey 与 permission）。
3. Burp → Options → Match and Replace 新增规则：Type=Response body，Match 填错误响应原文，Replace 填带偷来 sessionKey 与 `"permission":"*"` 的 success JSON，启用。
4. 退出登录（或开新会话），账号密码随便填提交登录；响应被代理替换成 success JSON。
5. 前端保存该 sessionKey，随后 `POST /api/admin/user/getLoginUser` 带 `sessionKey=…&sign=…` 返回 `{"body":{"permission":"*"},"message":"success","code":200}` → 已是管理员，进入后台。

## PoC

```http
POST /api/admin/user/login HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

userName=testaaa&passWord=xxxx&nonce_str=...&appId=...&sign=...

# 密码错误（原始响应）
{"body":"", "message":"username or password error", "code":306}

# Burp Match and Replace（Response body）：Match 上一行，Replace 为
{"body":{"sessionKey":"c9a23148eb0ef01d540d8e27d39bd07f695b51f0c6c0f00dba017fc2c6eeacd39e19033297f0a6702a49edd3d919d32f","permission":"*"}, "message":"success", "code":200}
```

登录后首个请求（截图）：

```http
POST /api/admin/user/getLoginUser HTTP/1.1
Content-Type: application/x-www-form-urlencoded

nonce_str=...&appId=...&sessionKey=c9a23148...&sign=...
→ {"body":{"permission":"*"},"message":"success","code":200}
```

## 变体与关联

- 前置窃取：[[web-generic-xss-jspgou-product-consultation-stored-localstorage-sessionkey-theft]]
- 后续利用：[[web-generic-file-upload-jspgou-admin-resource-manager-upload-webshell]]
- 同族响应篡改：[[web-generic-auth-login-response-usertype-tamper-missing-server-authz]]（客户端按响应 USERTYPE 渲染菜单）、[[web-generic-auth-response-poisoning-native-resign]]（响应替换让客户端原生签名）、[[web-generic-auth-response-js-client-check-tamper]]
- 变体：若前端把 sessionKey 存 localStorage，也可用 DevTools 直接在 localStorage 写入偷来的 sessionKey，再用刷新/接口调用生效（原文用响应替换演示）。

## 检测与防御

- 权限状态以服务端会话为准，不能仅凭客户端保存的登录响应字段决定；把 Cookie 真正校验起来，不要过度依赖 sessionKey（原文总结）。
- 会话凭据放 httpOnly cookie；登录成功/失败响应由 HTTPS 完整性保护，防中间人改响应。
- 检测：登录失败却随后出现成功会话；同一 sessionKey 在不同 IP/UA 使用；sessionKey 异常复用。
