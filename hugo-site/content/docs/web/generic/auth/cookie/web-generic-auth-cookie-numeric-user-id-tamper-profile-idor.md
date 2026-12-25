---
id: web-generic-auth-cookie-numeric-user-id-tamper-profile-idor
title: Cookie 数字用户 ID（N_ID）可篡改：GET /player? 返回 JSON 用户资料，Burp Intruder 枚举可遍历海量用户 name/email
type: scenario
domain: web
path: web/generic/auth/cookie
technique: cookie-numeric-user-id-tamper-profile-idor
tags:
- web
- auth
- cookie
- idor
- pii
- enumeration
- burp-intruder
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1371
  verified_at: '2026-12-18T17:39:34+08:00'
  notes: 已对照原文幻灯片与全部图片核对：GET /player? 按 Cookie 数字 N_ID 取用户、JSON 字段与响应、Burp Intruder 枚举（payload 250–303）一致；已修正 payload 区间描述并泛化目标信息。
url: /docs/web/generic/auth/cookie/web-generic-auth-cookie-numeric-user-id-tamper-profile-idor/
draft: false
kb_aliases:
- N_ID 越权
- Cookie 用户 ID 遍历
- cookie 数字 ID IDOR
- /player? 越权读资料
- Burp Intruder 遍历 N_ID
---

## 一句话结论

登录后的用户资料接口 `GET /player?` 直接以 Cookie 里的数字用户标识 `N_ID` 决定查询对象（Cookie 中同时带 `N_ACCT`、`N_LANG` 与 `N_TOKEN`，但 `N_ID` 未与 `N_TOKEN` 会话绑定），把 `N_ID` 改成其他数值即返回对应用户的 JSON 资料（name、email、email_validated、retrieval_time、s_id、tier、division）；用 Burp Intruder 遍历 `N_ID` 大量请求均 200 且返回不同邮箱，原文称可访问约 2 亿用户资料。

## 原理

- **身份来源错误**：接口按 Cookie 中客户端提交的 `N_ID`（数字用户 ID）去查用户，而不是按服务端会话（`N_TOKEN` 等凭据）解析出的身份；未做「请求者 == 目标用户」的对象级授权。
- **Cookie 值明文可改**：`N_ID=200258342` 是纯数字、无签名/加密；`N_ACCT`（用户名）、`N_LANG` 同样在 Cookie 里。
- **响应直接回显 JSON 用户对象**：`{"user":{"name":..., "email":..., "email_validated":false, "retrieval_time":"...", "s_id":580327, "tier":null, "division":null}}`——不同 `N_ID` 返回不同用户的 name/email/s_id。
- **批量枚举可行**：把 `N_ID` 设为 Burp Intruder 的 payload（数字递增/字典），响应 200、长度与 email 字段各不相同即可逐条取回用户资料；原文截图显示用 Burp Intruder 对 N_ID 以 payload 250–303 连续枚举，54 条请求全部 200、Length 与 email 各不相同。
- **为什么成立**：开发者把「客户端声明的用户 ID」当身份依据，未与会话凭据绑定，属于典型的 Cookie 数字 ID 水平越权（IDOR）。

## 触发条件

- 已登录任一普通账号（持有合法 Cookie 与会话）。
- 资料/查询接口从 Cookie 中的数值用户标识（本例 `N_ID`）识别对象，未与当前会话绑定。
- 攻击者可修改 Cookie 重放请求，并可对接口做自动化遍历。

## 利用步骤

1. 登录自己的账号，抓包查看 `GET /player?` 请求的 Cookie（含 `N_ACCT=<own>; N_ID=<数字>; N_LANG=en_US` 等），同时保留 `N_TOKEN` 等原值。
2. 只把 `N_ID` 改成其他数字（±1 或任意），其余 Cookie 保持不变，重放请求。
3. 观察响应 JSON 中 `user.name` / `user.email` 变为其他用户 → 确认越权。
4. 用 Burp Intruder 把 `N_ID` 位置设为数字 payload（1..N 或字典）批量跑，按 200 响应与 email 字段去重，收集 name/email/s_id。
5. 可再试同时改 `N_ACCT` 为用户名，或试其他参数（如 `id`/`player`）扩大读取面。

## PoC

```http
GET /player? HTTP/1.1
Host: <target>
Accept: application/json, text/javascript, */*; q=0.01
Cookie: ping_session_id=<session>; N_TOKEN=<own token>; N_ACCT=<own acct>; N_ID=200258342; N_LANG=en_US;
```

```text
# 响应（节选，N_ID=200258342 返回自己）
{"user":{"name":"<own>","email":"<own>@mail","email_validated":false,
 "retrieval_time":"2015-12-11T12:57:36.642Z","s_id":580327,"tier":null,"division":null}}
# 把 N_ID 改为其他数值后返回他人 name/email/s_id（Burp Intruder 遍历 N_ID：
# payload 250..303 均返回 200，Length 与 email 字段各不相同）
```

## 变体与关联

- 同族 Cookie 身份 IDOR：[[web-generic-auth-cookie-username-plaintext-userinfo-idor]]（Cookie 明文 UserName 改值读他人资料）。
- 变体：Cookie 中的 `uid` / `userid` / `N_ACCT` 等用户标识同样可改；若响应是 HTML 表单回填则看回填字段，若是 JSON 则可按响应长度/字段做盲枚举；可结合 `page`/`limit` 类参数放大拉取。
- 边界：若 `N_ID` 与 `N_TOKEN` 做了绑定签名校验则失效；原文未给出接口鉴权细节，未在本机复现；原文目标为 2015 年漏洞，可能已修复。

## 检测与防御

- 检测：审计接口是否用 Cookie 里的用户标识做查询；对同一会话短时间内 `N_ID` 大量变化、以及不同 `N_ID` 的 200 响应做异常告警。
- 防御：身份只从服务端会话/签名令牌解析，Cookie 中的用户 ID 不作为查询依据；对象级授权；Cookie 签名/加密覆盖所有身份字段；接口限速与枚举风控。
