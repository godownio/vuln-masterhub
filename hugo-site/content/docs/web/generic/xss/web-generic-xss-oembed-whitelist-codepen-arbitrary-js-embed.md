---
id: web-generic-xss-oembed-whitelist-codepen-arbitrary-js-embed
title: Steam 聊天客户端 OEMBED 嵌入白名单被 codepen.io 穿透：白名单 provider 可托管任意 JS，聊天消息里的嵌入即可在客户端内执行脚本（CEF XSS）
type: scenario
domain: web
path: web/generic/xss
technique: steam-chat-oembed-whitelist-codepen-xss
tags:
- xss
- oembed
- embed
- whitelist
- codepen
- cef
- react
- desktop
- chat
- client-side
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1375
  verified_at: '2026-12-18T19:23:46+08:00'
  notes: 已对照原文（3D/3E 节 codepen.io 白名单嵌入、dangerouslySetInnerHTML 断点、远程控制台 Object.keys(window) diff、window.top.postMessage 被 sandbox 挡）核对；已把「OEMBED/Embedly 白名单」的过度归属改为原文的「oembed 服务一般靠 Embedly 式白名单」，同步 staging 草稿；dedup 仅自身重复，与本报告后段 openexternalforpid 卡为前后链非重复
url: /docs/web/generic/xss/web-generic-xss-oembed-whitelist-codepen-arbitrary-js-embed/
draft: false
kb_aliases:
- OEMBED 白名单嵌入 XSS
- codepen.io 嵌入 XSS
- oEmbed provider 任意 JS
- Steam 聊天 XSS
- CEF 聊天客户端 XSS
- 嵌入白名单绕过
---

## 一句话结论

Steam 聊天客户端用 OEMBED 嵌入第三方内容（oembed 服务一般靠 Embedly 式的 provider 白名单 + iframe sandbox 限制嵌入源），但白名单里的 codepen.io 本身就是「可托管任意 JavaScript 的代码分享服务」：攻击者把自己的 CodePen 链接发进聊天，客户端按白名单把它转成 `[OEMBED]` 嵌入并加载，页面里的 JS 就在聊天客户端（CEF 类桌面壳）的上下文里执行——不需要找 XSS 过滤绕过，白名单 provider 直接提供 JS 执行原语；之后可用 DevTools 远程控制台 dump `Object.keys(window)` 等继续探索客户端能力。

## 原理

- **OEMBED 渲染面**：聊天消息里的链接会被服务端转成 `[OEMBED]` BBCode（原始 HTML），客户端把返回的 HTML 插入 DOM（原文在 `dangerouslySetInnerHTML`/`innerHTML` 上设断点，定位到聊天服务器能下发的 oembed 元素路径）。
- **白名单 = 信任边界**：Embedly 这类 oembed 服务靠「provider 白名单 + iframe sandbox」限制嵌入源；但白名单按域名而不是按内容安全——任何被列入白名单的 provider 只要能承载用户生成 HTML/JS（codepen.io 的 CodePen），就等于把任意 JS 带进客户端。
- **为什么在桌面客户端里更严重**：聊天客户端跑在定制的 CEF（Chrome Embedded Framework）里；普通网页权限下只允许通过 postMessage 与父进程通信、并通过 loopback WebSocket 做特权操作；但若嵌入 iframe 不放进特殊的 `<webview>`，iframe 的 `window` 对象仍与客户端同处一个 window 体系（原文指出 Electron 类桌面应用中可利用 iframe 的 window 访问危险 API）。
- **局限**：OEMBED sandbox 阻止了 `window.top` 访问，无法直接用 `window.top.postMessage()` 指挥客户端做特权操作（原文尝试失败）。

## 触发条件

- 目标客户端会渲染用户发来的 OEMBED 嵌入（聊天/评论等任何 oembed 渲染点）。
- 白名单 provider 中存在可托管任意 JS 的站点（如 codepen.io）。
- 客户端未把嵌入放进隔离的 `<webview>`/独立进程。
- 服务端不过滤 `[OEMBED]`，或会把用户发的链接自动转成该 BBCode。

## 利用步骤

1. 在聊天客户端里发各种链接（如 Vimeo），观察服务端把链接替换成 `[OEMBED]` 标签的 BBCode 行为。
2. 枚举/探测 oembed 白名单 provider，找可托管任意 JS 的白名单域名（例：codepen.io）。
3. 在 codepen.io 建一个含任意 JS 的 Pen，把链接发进聊天。
4. 客户端加载白名单 provider 的 iframe → JS 在客户端页面上下文执行。原文用远程 Chrome DevTools 控制台接管该页面，对 `Object.keys(window)` 与普通 Chrome 做 diff 找差异。
5. 继续找可用能力：`window.top.postMessage` 被 sandbox 挡，转向自定义 URI 协议（见关联卡）。

## PoC

原文无完整 PoC；手段是用 codepen.io 作品页做 OEMBED 嵌入，让页面内 JS 在客户端上下文执行（原文用远程 devtools 控制台确认）：

```text
1) 在 codepen.io 建一个含 JS 的 Pen，复制链接
2) 把链接发进聊天（触发服务端 [OEMBED] 渲染 / 客户端 OEMBED 加载）
3) 客户端加载白名单 provider 的 iframe → JS 在聊天客户端页面内执行
```

## 变体与关联

- 同类「桌面客户端 XSS / 自定义协议 → RCE」：[[pentest-initial-access-overwolf-url-scheme-cef-xss-sandbox-escape-rce]]、[[web-generic-xss-typora-cve-2023-2317-typora-protocol-updater-dom-xss-reqnode-rce]]、[[pentest-initial-access-origin-url-scheme-angular-template-injection-xss-asyncopenurl-rce]]。
- 本条链的下一步：[[pentest-initial-access-steam-openexternalforpid-10400-arbitrary-command]]。
- 变体：白名单 provider 换成任何用户可托管内容的站点（jsfiddle、gist、slides 等）；聊天 BBCode `[url=javascript:...]` 也是候选（但该客户端会剥 javascript: URI，详见主链卡）。

## 检测与防御

- 检测：聊天消息里出现 codepen.io/embed、jsfiddle 等代码托管域名的 oembed 链接；客户端加载外部 iframe；`[OEMBED]` 内容含 script。
- 防御：OEMBED 白名单只允许纯媒体 provider（YouTube 等），排除可托管任意 JS 的站点；嵌入用 sandbox iframe + 独立进程并禁用脚本；CSP 限制 frame-src 与脚本源。
