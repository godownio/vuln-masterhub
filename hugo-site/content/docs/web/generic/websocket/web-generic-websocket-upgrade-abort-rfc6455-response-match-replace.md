---
id: web-generic-websocket-upgrade-abort-rfc6455-response-match-replace
title: WebSocket 升级阻断降级：按 RFC 6455 §4.1 的作废条件改 101 握手响应（101→200 OK、删 Upgrade/Connection/Sec-WebSocket-* 头），客户端必须放弃 WebSocket 连接，迫使库回退 HTTP
type: scenario
domain: web
path: web/generic/websocket
technique: websocket-upgrade-abort-rfc6455-match-replace
tags:
- web
- websocket
- rfc6455
- handshake
- burp
- match-and-replace
- downgrade
- http-fallback
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:38:58+08:00'
  notes: '已对照原文与截图（图 15 Disable Websockets 四条规则、101 原始响应 Sec-WebSocket-Accept 值、Auto-modified 200 OK）核对：RFC 6455 §4.1 五条 fail 条件、101→200 OK / 空 Upgrade: websocket / Connection: upgrade→close / ^Sec-WebSocket-.*$ 四条 Response header 规则均与原文一致；无 affected_versions，cve=[]。'
url: /docs/web/generic/websocket/web-generic-websocket-upgrade-abort-rfc6455-response-match-replace/
draft: false
kb_aliases:
- WebSocket 升级阻断
- Disable Websockets
- RFC 6455 4.1 废除连接
- 101 Switching Protocols 改 200 OK
- Sec-WebSocket-Accept 校验失败
- '删除 Upgrade: websocket 响应头'
- WebSocket 降级 HTTP
- 阻断 WS 握手
---

## 一句话结论

WebSocket 握手本质是一次 HTTP Upgrade：客户端发 `Upgrade: websocket`，服务器回 `101 Switching Protocols` 才开始帧通信。RFC 6455 §4.1 规定了一串客户端"必须废除 WebSocket 连接"的条件（状态码非 101、Upgrade/Connection 头缺失或值不符、Sec-WebSocket-Accept 缺失或不正确、出现客户端未请求的 Sec-WebSocket-Extensions）。用 Burp Match and Replace 对**响应头**做 4 条规则——`HTTP/1.1 101 Switching Protocols`→`HTTP/1.1 200 OK`、删除 `Upgrade: websocket`、`Connection: upgrade`→`Connection: close`、正则删除 `^Sec-WebSocket-.*$`——即可让任何合规客户端库的 WebSocket 升级一律失败；socket.io 这类有 HTTP 回退的库随即改走 polling，WS 消息变成 HTTP 请求。

## 原理

- RFC 6455 §4.1（客户端握手处理）列出的"客户端必须 fail the WebSocket connection"条件（原文引用）：
  1. 收到的状态码不是 101 → 客户端仍按 HTTP 过程处理响应（不进入 WebSocket）；
  2. 响应缺 `Upgrade` 头，或其值（大小写敏感）不等于 `WebSocket` → 必须废除连接；
  3. 响应缺 `Connection` 头，或其值不等于 `Upgrade` → 必须废除连接；
  4. 响应缺 `Sec-WebSocket-Accept`，或其值不等于 `base64(SHA-1(Sec-WebSocket-Key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))` → 必须废除连接；
  5. 响应含客户端握手消息中未请求的 `Sec-WebSocket-Extensions` → 必须废除连接。
- 这些判定全在客户端做：代理把服务器真实的 101 响应改成任一违约形态后，浏览器/客户端库就认为升级失败并废弃该连接，服务器再正常也无济于事。
- 原文的四条响应头替换规则同时踩了第 1、2、3、4 条：状态行 101→200 OK；删 `Upgrade: websocket`；`Connection: upgrade`→`Connection: close`；正则 `^Sec-WebSocket-.*$` 清掉 `Sec-WebSocket-Accept`（连同 `Sec-WebSocket-Extensions` 等所有 Sec-WebSocket-* 头）。
- 升级失败后，socket.io 客户端会回退 HTTP polling（它本就先用 polling 建会话），流量随即落到 HTTP History，可用 HTTP 工具重放/扫描；不支持回退的库则报错或重试升级。
- 原文提醒的副作用：客户端在 WS 被阻断时会反复重试重连，产生大量多余的 HTTP 流量；某些库/实现行为可能不同直接报错。socket.io 场景优先用改 transports 的方法（见关联），方法 B 的价值在"对协议本身、不依赖库"。

## 触发条件

- 目标站点使用 WebSocket（任意客户端库），目的是逼客户端放弃 WS 升级、回退到 HTTP（或阻断 WS 升级）。
- 测试流量经 Burp（或能改响应头的代理）。
- 客户端库按 RFC 6455 校验握手（浏览器/合规库），且支持 HTTP 回退（如 socket.io）；否则只会失败或重试。

## 利用步骤

1. 抓包确认握手：请求带 `Upgrade: websocket`、`Connection: Upgrade`、`Sec-WebSocket-Key: ...`；响应 `101 Switching Protocols`、`Upgrade: websocket`、`Connection: Upgrade`、`Sec-WebSocket-Accept: ...`。
2. Burp → Proxy → Options → Match and Replace 添加 4 条 Type=`Response header` 的规则（原文 Comment 均为 Disable Websockets）：
   - Literal：`HTTP/1.1 101 Switching Protocols` → `HTTP/1.1 200 OK`
   - Literal：`Upgrade: websocket` → 空（删除该头）
   - Literal：`Connection: upgrade` → `Connection: close`
   - Regex：`^Sec-WebSocket-.*$` → 空（删除所有 Sec-WebSocket-* 头）
3. 刷新页面：原 101 响应被改写为 `HTTP/1.1 200 OK` + `Connection: close`，客户端按 RFC 废弃此 WS 连接。
4. 看 HTTP history：WS 升级请求不再成功（WebSockets History 不再新增）；socket.io 客户端转入 `transport=polling` 的 HTTP 请求（结果同改 transports 的方法）。
5. 若客户端反复重试升级产生大量流量，或目标是 socket.io，改用 transports 改写（见关联）；否则可再加规则让客户端认为服务端不支持 WebSocket 以停止重试。

## PoC

```text
# Burp Proxy -> Options -> Match and Replace（Type: Response header）
[Literal] "HTTP/1.1 101 Switching Protocols" -> "HTTP/1.1 200 OK"
[Literal] "Upgrade: websocket"               -> (空)
[Literal] "Connection: upgrade"              -> "Connection: close"
[Regex]   "^Sec-WebSocket-.*$"               -> (空)

# 原文实测：服务器原始响应
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: UDhmOR2JM0wMNdm6NhE4KKucdD4=

# 经规则改写后（Auto-modified response）
HTTP/1.1 200 OK
Connection: close
```

说明：以上为原文在测试环境的截图实测流程；本库未复跑。原文规则写的是小写 `Connection: upgrade`，同样命中了原始 `Connection: Upgrade` 响应头。

## 变体与关联

- socket.io 专用、更干净的做法（改 socket.io.js 的 transports 默认值）→ [[web-generic-websocket-socketio-force-polling-transport-match-replace]]
- 降级后用 Repeater 重放 socket.io 消息（sid 宏、会话处理规则、长度前缀）→ [[tools-burp-socketio-polling-repeater-macro-session-rule-sid]]
- WS 升级处理差异（代理误判 Upgrade 导致的请求走私）→ [[web-generic-http-smuggling-websocket-upgrade-proxy-mismatch]]
- 变体：只把 101 改成 200，或只删 `Sec-WebSocket-Accept`，也能触发废除（RFC 条件 1 / 4）；原文一次上四条是为了覆盖不同实现校验顺序。
- 边界：若客户端库不校验握手（非合规实现），升级可能照常成功；不支持 HTTP 回退的库只会报错，不产生可重放的 HTTP 通道。

## 检测与防御

- 本卡是测试手法（按 RFC 6455 违约条件阻断 WS 升级、迫使其回退 HTTP），不是直接漏洞。
- 防御：socket.io/Engine.IO 服务端若不需要 HTTP 回退，可配置 `transports` 只保留 websocket；但所有传输上的业务消息必须统一鉴权、参数化与输入校验，不能假设"WS 被阻断就没有 HTTP 面"。
- 中间人改响应头的防御：全站 HTTPS + HSTS；客户端按 RFC 严格校验握手正是本卡所依赖、也是正常客户端应有的行为。
- 检测：短时间大量失败的 Upgrade/101 重试；同一客户端 WS 握手与后续 polling 并存（被降级或回退）；服务端可对"101 发出后被客户端立即断开并改走 HTTP"的异常模式做监控。
