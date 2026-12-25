---
id: web-generic-open-redirect-client-redirect-next-token-optional
title: 幕布 /client_redirect 的 next 任意 URL 跳转：next 可填第三方链接，token 正确与否无关且删除也跳转，302 Location 直跳外站
type: scenario
domain: web
path: web/generic/open-redirect
technique: client-redirect-next-param-unvalidated-302
tags:
- web
- open-redirect
- redirect
- token
- client
cve: []
affected_versions: 1.1.9
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1330
  verified_at: '2026-12-16T19:37:35+08:00'
  notes: 已对照原文全文与截图30核对：PC 客户端精选菜单发起 https://mubu.com/client_redirect?token=...&next=...，next 可填第三方链接、token 正确与否无关且删除也跳转，响应 302 且 Location 指向外站。核对发现并已修正卡片通路：原稿把端点写成 /api/user/client_redirect、示例写成 http://baidu.com，已按原文与截图改为 /client_redirect 与 https://baidu.com。无 sources/source_url 字段，domain 与 path 首段一致，未含赛事名；原文 1.1.9 版本声明保留。
url: /docs/web/generic/open-redirect/web-generic-open-redirect-client-redirect-next-token-optional/
draft: false
kb_aliases:
- 幕布 client_redirect 任意跳转
- next 参数任意 URL 跳转
- 客户端精选跳转开放重定向
- mubu open redirect
- client_redirect next
---

## 一句话结论

`https://mubu.com/client_redirect?token=xxx&next=/explore`（PC 客户端点击“幕布精选”菜单时用于自动登录并跳回浏览器的接口）的 `next` 参数未做白名单，可填任意第三方 URL；token 正确与否不影响跳转、甚至去掉该参数也会跳转，GET 请求即返回 302 `Location` 指向攻击者站点，可做开放重定向/钓鱼跳板。

## 原理

- **接口用途**：PC 客户端“幕布精选”菜单会在客户端外拉起浏览器并带上 token 与 next，命中 `client_redirect`（原文地址 `https://mubu.com/client_redirect?token=<token>&next=<url>`），服务端校验/写入登录态 Cookie 后 302 跳到 next，实现“客户端点精选 → 浏览器自动登录打开精选页”。
- **缺陷**：`next` 直接作为 `Location`（无同源/白名单/相对路径限制），`token` 参数不做有效性强校验（正确与否不要紧，去掉也照跳）——任何人构造 GET 请求都会得到 302 到任意第三方站点。
- **抓包证据**：`GET https://mubu.com/client_redirect?token=<...>&next=https://baidu.com HTTP/1.1` → `HTTP/1.1 302`，`Location: https://baidu.com`，并伴 `Set-Cookie: ...`。
- **影响**：以官方域名链接作信任背书跳转到钓鱼/恶意下载页；可配合短链或邮件传播。
- **边界**：原文只展示 302 到第三方 https 地址；token 不校验不直接等于登录绕过（跳转后是否完成自动登录未在文中证明）。

## 触发条件

- 目标存在 client_redirect / redirect 类端点，参数为完整 URL（next / url / redirect 等）。
- `next` 无白名单或只做简单前缀检查、未限定站内相对路径。
- 无需登录即可发起 GET 请求（302 直接返回）。

## 利用步骤

1. 在 PC 客户端菜单点“幕布精选”，用代理抓浏览器发起的跳转请求：`https://mubu.com/client_redirect?token=xxx&next=/explore`。
2. 把 `next` 改为 `https://attacker.example/` 发送，观察响应行与 `Location`。
3. 删掉 `token` 参数再发一次，确认仍 302 跳转（token 有效性无关）。
4. 构造钓鱼链接 `https://mubu.com/client_redirect?next=https://attacker.example/login` 发给目标；点击后浏览器经官方域 302 到攻击者页面。

## PoC

```http
GET /client_redirect?token=<token>&next=https://baidu.com/ HTTP/1.1
Host: mubu.com
...

HTTP/1.1 302
Location: https://baidu.com
Set-Cookie: ...
```

删掉 token 仍跳转（示意）：

```text
GET /client_redirect?next=https://baidu.com/ HTTP/1.1
Host: mubu.com
```

## 变体与关联

- 关联：[[web-generic-open-redirect-share-link-recursive-302-check-client-side-bypass]]、[[web-generic-open-redirect-nested-trusted-chain-bypass]]、[[web-generic-open-redirect-whitelist-substring-lookalike-domain]]（开放重定向的校验绕过与白名单子串手法）。
- 关联：[[web-generic-open-redirect-url-parser-confusion-bypass]]（URL 解析器差异绕过）。
- 变体：next 用 `//evil.com`、`https://evil.com`、反斜杠、`@`、编码等尝试绕白名单（若目标加了前缀校验）。
- 变体：若 client_redirect 会写登录态 Cookie，注意 token 是否可被攻击者控制的 next 带走（原文未验证）。

## 检测与防御

- 服务端：next 只允许站内路径（如 `/explore`）或做严格域名白名单，拒绝 `//`、绝对 URL、scheme；token 强制校验且一次性。
- 前端/客户端：跳转参数按白名单枚举；对外链跳转加确认页。
- 检测：日志中 next/redirect 参数值出现外部域名、协议或 `//`；302 响应 Location 的 host 不在白名单时告警并阻断。
