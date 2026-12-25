---
id: ctf-web-http-header-spoof-xff-referer-ua-cookie-admin
title: CTF 请求头条件题逐项伪造：POST + X-Forwarded-For 127.0.0.1 + 指定 UA + Referer 域名 + Cookie admin=1
type: scenario
domain: ctf
path: ctf/web
technique: http-header-spoof-xff-referer-ua-cookie-admin
tags:
- ctf
- web
- http-header
- spoofing
- x-forwarded-for
- referer
- user-agent
- cookie
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1360
  verified_at: '2026-12-17T12:42:52+08:00'
  notes: 已对照原文与截图核对：POST→X-Forwarded-For 127.0.0.1→UA Waterfox/50.0→Referer www.bilibili.com（无协议）→Cookie admin=1 五步逐项提示与最终 flag 页一致；PoC 与原文一致；无比赛名/题目名/URL/来源。
url: /docs/ctf/web/ctf-web-http-header-spoof-xff-referer-ua-cookie-admin/
draft: false
kb_aliases:
- 逐项伪造 HTTP 请求头
- X-Forwarded-For 127.0.0.1 本地访问
- Referer 域名校验绕过
- Cookie admin=1 伪造
- HTTP 头闯关
---

## 一句话结论

服务端若把可被客户端任意伪造的 HTTP 头当作访问条件（本题逐项检查：必须 POST、`X-Forwarded-For: 127.0.0.1`、指定 `User-Agent`、`Referer` 含指定域名、`Cookie: admin=1`），每次响应只提示下一条未满足条件；按提示在 Burp Repeater / curl 中逐项补齐即可全部通过拿到 flag。

## 原理

- HTTP 请求头完全由客户端控制、属于不可信输入：`X-Forwarded-For` 通常由代理链追加，后端若直接用它做“仅 localhost 可访问”的判断即可被伪造（`X-Real-IP`、`Forwarded` 同理）；`User-Agent`、`Referer` 由客户端任意设置；Cookie 值也可改写，服务端若仅凭 `admin=1` 这类客户端布尔值判管理员即可伪造。
- 本题是一道“按响应提示逐项满足”的关卡：非 POST 时返回提示改用 POST；POST 后检查 XFF（提示参考 X-Forwarded-For 词条）；`X-Forwarded-For: 127.0.0.1` 后检查 UA（提示 please use Waterfox/50.0）；再将要求改为 Referer 来自指定站点（提示里只写域名，不带 `http://`）；最后要求 `Cookie: admin=1`，满足即返回 flag。
- Referer 值写成 `www.bilibili.com` 不带协议也能通过，说明服务端做的是包含域名的子串匹配而不是严格 URL 解析。

## 触发条件

- 服务端用可伪造请求头（XFF / UA / Referer / Cookie）做访问控制或关卡判断；
- 响应会提示缺失条件（或题面直接给出），能任意改包重放。

## 利用步骤

1. 按提示改用 POST 并带表单体（如 `want=yes` / `want=1`）。
2. 加 `X-Forwarded-For: 127.0.0.1`，观察下一提示（UA）。
3. 将 `User-Agent` 改为 `Mozilla/5.0 (Windows NT 10.0; WOW64; rv:56.0) Gecko/20100101 Waterfox/50.0`。
4. 加 `Referer: www.bilibili.com`（按提示无需协议头）。
5. 加 `Cookie: admin=1` 重放，响应返回 flag。

## PoC

```
POST /index.php?want=yes HTTP/1.1
Host: <target>
User-Agent: Mozilla/5.0 (Windows NT 10.0; WOW64; rv:56.0) Gecko/20100101 Waterfox/50.0
Content-Type: application/x-www-form-urlencoded
Cookie: admin=1
Referer: www.bilibili.com
X-Forwarded-For: 127.0.0.1
Content-Length: 6

want=1
```

## 变体与关联

- 同类：只信任 XFF 做 IP 白名单/内网访问判定；若后端取 XFF 的最后一个（最左/最右）值语义不同，逐一试探。
- `Referer` 校验绕过：子串匹配时任意包含目标域名即可（`https://evil.com/?x=www.target.com` 之类）；缺失 Referer 时观察是否放行；站内跳转/`data:` 页面可伪造 Referer。
- 客户端 Cookie 布尔值（`admin=1`）属典型“信任客户端状态”缺陷；真实系统应使用服务端会话与签名。

## 检测与防御

- 检测：后端访问控制依赖 `X-Forwarded-For`/`Referer`/`User-Agent`/`Cookie` 明文值；同一来源短时间内出现大量不同 XFF 值的请求。
- 防御：IP 限制应基于 TCP 对端地址，或由受信反向代理重写头并剥离客户端自带的 XFF；权限用服务端会话（HttpOnly + 签名）；不要把 Referer/UA 当安全边界。
