---
id: web-generic-websocket-socketio-force-polling-transport-match-replace
title: Socket.io 强制 HTTP 轮询降级：Burp 匹配替换改写 socket.io.js 的 transports 默认值（字面量版 + 正则版覆盖应用显式传参），把 WS 消息变成可 Repeater/Intruder/Scanner 的 HTTP 请求
type: scenario
domain: web
path: web/generic/websocket
technique: socketio-force-polling-transport-match-replace
tags:
- web
- websocket
- socket.io
- polling
- burp
- match-and-replace
- downgrade
- transport
- tooling
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:38:54+08:00'
  notes: '已对照原文与截图（图 10 socket.io.js this.transports=n.transports||["polling","websocket"]、图 12 正则版规则）核对：字面量/正则两条 Match and Replace 规则、Require non-cached response 强制刷新、EIO=3 transport=polling 轮询与 212:/215: 长度前缀 body 均与原文一致；非组件漏洞，无 affected_versions，cve=[]。'
url: /docs/web/generic/websocket/web-generic-websocket-socketio-force-polling-transport-match-replace/
draft: false
kb_aliases:
- socket.io 强制 polling
- socket.io 降级 HTTP
- this.transports=["polling"]
- Force Socket.io to use HTTP
- socket.io transports 匹配替换
- socket.io 轮询降级
- socket.io 关闭 websocket 传输
---

## 一句话结论

socket.io 客户端走 WebSocket 还是 HTTP long-polling 由客户端 JS 决定（`this.transports=n.transports||["polling","websocket"]`）：在 Burp 的 Match and Replace 里把 `/socket.io/socket.io.js` 响应体中的默认 transports 改成 `["polling"]`（应用显式传了 transports 时用正则把整段赋值表达式替换掉），强制刷新后客户端只用 `GET/POST /socket.io/?EIO=3&transport=polling&...` 长轮询收发消息，WebSocket 通道消失，消息成为 HTTP History 里的普通请求，可用 Repeater/Intruder/Scanner 重放与扫描。

## 原理

- socket.io（v2 / Engine.IO v3，`EIO=3`）默认 transports 为 `["polling","websocket"]`：先用 HTTP long-polling 建会话拿 `sid`，再尝试 Upgrade 到 WebSocket。客户端库 socket.io.js 中构造 Manager 时写的是 `this.transports=n.transports||["polling","websocket"]`——不显式传 `transports` 就取默认值。
- 传输选择发生在客户端：服务端两种传输都实现了（HTTP 回退本来就是为 WebSocket 不受支持/被拦截的环境准备）。因此无需改服务端，只改客户端加载到的 JS，客户端就不再发起 Upgrade 请求，之后业务消息全走 HTTP。
- Burp 的 Match and Replace（Proxy → Options）能在响应经代理时改写 body：字面量规则把 `["polling","websocket"]` 换成 `["polling"]` 即可覆盖默认情况；若应用自己传了 `transports`（`n.transports` 非空，默认值用不上），字面量替换不到，改用正则 `this.transports=.*?\.transports\|\|\["polling","websocket"]` 连同赋值表达式整体替换成 `this.transports=["polling"]`。
- 被改写的 socket.io.js 会被浏览器缓存，所以原文强调要启用 Burp 的 `Require non-cached response`（或 Ctrl+F5 强制刷新），让浏览器重新拉取被改的 JS 才会生效。
- 效果：HTTP History 里出现多条 `/socket.io/?EIO=3&transport=polling&t=...&sid=...` 的 200（body 带长度前缀，如 `212:42[...]` / `215:42[...]`），WebSockets History 不再有新帧；这些 HTTP 请求就是后续重放/注入/扫描的载体。

## 触发条件

- 目标前端使用 socket.io：请求特征为 `/socket.io/?EIO=...&transport=websocket|polling`，且能找到 `/socket.io/socket.io.js`。
- 测试流量经 Burp（或其他能改响应体的代理/中间人）。
- 浏览器/客户端会重新加载被改写的 JS（开启 Require non-cached response 或强制刷新）。
- 这是把 WebSocket 消息变成可被 HTTP 工具测试的"降级"手法，本身不是漏洞；能打出什么取决于业务消息内容。

## 利用步骤

1. Proxy → HTTP history 确认 socket.io：有 `/socket.io/?EIO=3&transport=websocket&sid=...` 的 101 与 `/socket.io/?EIO=3&transport=polling...` 的 200，并找到 `/socket.io/socket.io.js`。
2. Proxy → Options → Match and Replace → Add：Type=`Response body`，Match=`["polling","websocket"]`，Replace=`["polling"]`，Comment `Force Socket.io to use HTTP`（字面量，默认页面即可命中）。
3. 若应用自身带 transports（socket.io.js 的默认值被应用传参覆盖），编辑该规则勾选 `Regex match`：Match=`this.transports=.*?\.transports\|\|\["polling","websocket"]`，Replace=`this.transports=["polling"]`。
4. 开启 Burp 的 `Require non-cached response` 或 Ctrl+F5 强制刷新页面。
5. 验证：HTTP history 中出现多条 `transport=polling` 的 200（如 `212:42[...]`、`215:42[...]`），WebSockets history 不再增长、101 不再出现。
6. 在 HTTP history 里对这些 polling 请求用 Repeater 重放（sid 会话与长度前缀的处理见关联卡）。

## PoC

```text
# Burp Proxy -> Options -> Match and Replace（Type: Response body）
# 1) 字面量规则（默认 transports）
Match:   ["polling","websocket"]
Replace: ["polling"]
Comment: Force Socket.io to use HTTP

# 2) 正则规则（应用显式传 transports 时）
[x] Regex match
Match:   this.transports=.*?\.transports\|\|\["polling","websocket"]
Replace: this.transports=["polling"]

# 刷新（Require non-cached response / Ctrl+F5）后的 HTTP history
GET /socket.io/?EIO=3&transport=polling&t=MJJ3Coh&sid=...   -> 200   225
GET /socket.io/?EIO=3&transport=polling&t=MJJ3AxU&sid=...   -> 200   327
# 响应 body 形如
212:42["challenge solved",{...}]
215:42["challenge solved",{...}]
```

说明：以上为原文在测试环境（自建 socket.io 演示站点）的截图实测流程，本库未复跑。

## 变体与关联

- 通用做法（不限于 socket.io）：按 RFC 6455 §4.1 改 101 握手响应，让任意客户端库作废 WebSocket 连接并回退 → [[web-generic-websocket-upgrade-abort-rfc6455-response-match-replace]]
- 降级后用 Repeater/Intruder 重放 socket.io 消息（sid 宏、会话处理规则、`<长度>:<载荷>` 前缀）→ [[tools-burp-socketio-polling-repeater-macro-session-rule-sid]]
- WebSocket 帧的 Burp 拦截改帧测试（未降级路线）→ [[web-generic-websocket-message-tamper-xss-sqli]]
- 变体：其他客户端库通常也有等价的"仅长轮询/禁用 websocket"配置项，思路同样是改写客户端加载的 JS/配置；没有 HTTP 回退的库只能用 RFC 6455 阻断法。
- 边界：若 socket.io 服务端被配置为只接受 websocket 传输，polling 请求会被拒绝，本方法失效（此时只能走 WS 拦截路线）。

## 检测与防御

- 本卡是测试手法（把 WebSocket 降级为 HTTP 以便用 HTTP 工具重放/扫描），不是直接漏洞；原文借此暴露的 XSS/注入取决于业务消息本身。
- 服务端/防御视角：若业务只打算走 WebSocket，socket.io/Engine.IO 服务端可配置 `transports` 仅 `["websocket"]` 关闭 polling 端点，缩小被 HTTP 工具直接重放的面；但这不是安全边界——polling 与 websocket 两种传输上的业务消息必须做同等的鉴权、参数化与输入校验。
- 中间人改写 JS 的防御：全站 HTTPS，对引入的 socket.io.js 使用 SRI；不要把客户端脚本当安全边界。
- 检测：同一客户端由 WS 突然改为高频 polling（与基线不符）；反复非缓存拉取 socket.io.js；对 `/socket.io/?EIO=...&transport=polling` 的异常参数/长度前缀扫描流量。
