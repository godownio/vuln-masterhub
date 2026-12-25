---
id: web-generic-auth-siteserver-captcha-check-api-separate-login-bypass
title: SiteServer CMS 登录验证码与账号分开验证：跳过 captcha check 接口直接 POST login 接口绕过验证码
type: scenario
domain: web
path: web/generic/auth
technique: siteserver-captcha-check-login-api-separate-bypass
tags:
- web
- auth
- siteserver
- aspnet
- captcha-bypass
- login
- brute-force
cve: []
affected_versions: SiteServer CMS 6.8.3（原文标题标注为最新 6.8.3 版本）
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1359
  verified_at: '2026-12-17T12:19:23+08:00'
  notes: 已对照原文与3张 Burp 截图核对：captcha check 与 login 两接口分离无绑定、login JSON 字段（account/password md5/isAutoLogin）、200 返回 SS-ADMIN-TOKEN 与管理员 JSON、验证码错误 400 均一致；affected_versions 按原文标题所称最新 6.8.3 版本保留并注明为原文标注；未在本库复现。
url: /docs/web/generic/auth/web-generic-auth-siteserver-captcha-check-api-separate-login-bypass/
draft: false
kb_aliases:
- SiteServer 后台登录验证码绕过
- SiteServer 验证码绕过
- LOGIN-CAPTCHA 校验分离
- /api/v1/administrators/actions/login
- 验证码校验接口分离绕过
---

## 一句话结论

SiteServer CMS 后台登录把验证码校验和账号口令校验拆成两个互不关联的 API：前端先 `POST /api/v1/captcha/LOGIN-CAPTCHA/actions/check` 校验图形验证码，再 `POST /api/v1/administrators/actions/login` 校验账号密码；两个请求之间没有绑定关系，攻击者跳过验证码接口直接发送登录包即可绕过验证码，随心所欲地爆破后台口令。

## 原理

- 登录流程被前端拆成两步：第一步向 `/api/v1/captcha/LOGIN-CAPTCHA/actions/check` 提交 `{"captcha":"..."}`（配 `SS-LOGIN-CAPTCHA` Cookie 中的验证码状态），第二步向 `/api/v1/administrators/actions/login` 提交 `{"account":"admin","password":"<md5>","isAutoLogin":true}`。
- 服务端只在第一个接口里比对验证码，登录接口本身既不要求携带验证码答案，也不检查"该会话是否已通过验证码校验"——验证码状态与账号口令校验之间没有任何 session/一次性 token 绑定。
- 因此验证码形同虚设：直接丢掉第一个请求、反复发送第二个请求，每次都会真正进入账号口令比对流程，验证码限制绕过后就可以对后台口令进行任意次数的在线爆破（登录响应的状态码/Cookie 可作成功判定）。
- 口令字段是简单 MD5：客户端提交的是 `md5(明文)`，抓包拿到 `password` 值即可以相同 MD5 重放或做字典对比。

## 触发条件

- 目标为 SiteServer CMS（原文标题标注 6.8.3 最新版），后台登录 API `/api/v1/administrators/actions/login` 可访问。
- 登录接口不校验验证码状态（与 captcha check 接口互相独立），且未对登录接口做频率限制/锁定（原文未提锁定，按接口结构可无限重放）。
- 攻击者能收到登录响应（200 即账号口令正确，返回 `SS-ADMIN-TOKEN` Cookie 与管理员 JSON）。

## 利用步骤

1. 打开后台登录页 `SiteServer/pageLogin.cshtml`，输入账号、口令、验证码，用 Burp 抓包。
2. 观察两条请求：`POST /api/v1/captcha/LOGIN-CAPTCHA/actions/check`（body `{"captcha":"..."}`）与 `POST /api/v1/administrators/actions/login`（body `{"account":"admin","password":"<md5>","isAutoLogin":true}`），两者互不携带对方的校验结果。
3. 丢弃验证码 check 请求，直接把 login 请求发到 Repeater/Intruder：验证码不参与校验，服务器照常比对账号口令。
4. 响应 `HTTP/1.1 200 OK` 且 `Set-Cookie: SS-ADMIN-TOKEN=...`，JSON `value` 返回 `userName: "admin"` 等管理员信息，即登录成功；用该 Cookie 访问后台。
5. 若口令未知，把 `password` 字段替换成候选口令的 MD5 字典，直接用 Intruder 对 login 接口爆破（无需任何验证码处理）。

## PoC

最小登录包（无需先调验证码接口）：

```http
POST /api/v1/administrators/actions/login HTTP/1.1
Host: 127.0.0.1
Content-Type: application/json;charset=utf-8
Referer: http://127.0.0.1/SiteServer/pageLogin.cshtml
Content-Length: 84
Connection: keep-alive

{"account":"admin","password":"7fef6171469e80d32c0559f88b377245","isAutoLogin":true}
```

- `password` 为明文口令的 MD5（原文称"简单的 md5 加密"）。
- 成功响应：`HTTP/1.1 200 OK`，`Set-Cookie: SS-ADMIN-TOKEN=...`，JSON 返回 `value` 对象（`id`、`userName`、`password`、`passwordFormat: "Encrypted"`、`countOfLogin` 等）。
- 被跳过的验证码请求形如：`POST /api/v1/captcha/LOGIN-CAPTCHA/actions/check`，body `{"captcha":"a1ki"}`，Cookie 含 `SS-LOGIN-CAPTCHA=...`（错误时返回 400）。

## 变体与关联

- 通用模式：凡"验证码校验接口"与"登录/改密接口"分成两个独立请求、登录接口又不校验「本会话是否通过验证码」的系统都可照此跳过，例如两步式流程只信客户端状态（见 [[web-generic-auth-captcha-two-step-client-state-parameter-bypass]]）。
- 相似验证码缺陷对比：验证码校验失败不阻断（[[web-generic-auth-captcha-failure-not-enforced-missing-exit-checkflag-bug]]）、验证码仅前端校验（[[web-generic-auth-captcha-client-side-only-validation-bruteforce]]）——本卡是"接口分离、登录接口完全不管验证码"这一类。
- 关联：同文章的另一场景为 SiteServer CMS 6.8.3 后台多处 SQL 盲注（[[web-generic-sqli-siteserver-admin-multi-point-blind]]）；SiteServer 其它注入卡 [[web-generic-sqli-siteserver-ajaxcmsservice-gettitles-union-admin]]。
- 边界：若服务端把验证码答案与登录请求绑定（登录必须带验证码答案或 captcha 通过后签发的一次性 token）即失效；若后台还有锁定策略，爆破需换手法。

## 检测与防御

- 检测：登录接口出现大量请求而同期几乎没有 `/api/v1/captcha/.../actions/check` 请求；同一账号/IP 高频 `actions/login` 200/非 200 交替；登录请求不带验证码字段。
- 防御：把验证码校验并入登录接口（或登录必须携带验证码通过后签发并绑定 session、一次性使用的凭证），验证码答案验证后立即作废；对 `actions/login` 做失败计数、账号锁定、IP 限流；强制强口令与后台二次认证；日志监控异常登录频率。
