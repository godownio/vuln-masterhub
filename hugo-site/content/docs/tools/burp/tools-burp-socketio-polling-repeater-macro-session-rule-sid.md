---
id: tools-burp-socketio-polling-repeater-macro-session-rule-sid
title: Burp Repeater 当 socket.io (Engine.IO polling) 客户端：sid 绑定会话（无效请求 400 Session ID unknown 即杀会话）+ `<长度>:<载荷>` 帧，用宏取新 sid + Check session is valid 会话规则自动回填 sid/Cookie
type: scenario
domain: tools
path: tools/burp
technique: burp-socketio-polling-repeater-macro-session-sid
tags:
- tools
- burp
- socket.io
- websocket
- polling
- macro
- session-handling
- repeater
- engine.io
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:39:20+08:00'
  notes: 已对照原文与截图（图 21 自定义参数 sid 与正则 "sid"\:"(.*?)"、图 24 Check session is valid 配置、图 29 旧 sid 重放 200 body 1:1）核对：Engine.IO 长度前缀 <len>:<payload>、无效请求 400 Session ID unknown 终止会话、宏取新 sid 并回填 sid 参数+cookie jar 的会话规则配置均与原文一致。判定保留：非纯按钮教程——其『sid 绑定会话 + 无效即杀会话』『Check session is valid 按错误串判失效→宏刷新参数与 Cookie』『Engine.IO 长度前缀帧』均为可迁移方法，与既有 tools-burp 宏+会话规则族（tools-burp-macro-session-rule-refresh-onetime-csrf-token、tools-burp-token-extractor-header-token-refresh）同族且场景独立（dedup 仅自匹配 duplicate 1=自身，3 条 related 非同链）。无 affected_versions，cve=[]。
url: /docs/tools/burp/tools-burp-socketio-polling-repeater-macro-session-rule-sid/
draft: false
kb_aliases:
- Burp Repeater socket.io
- socket.io sid 宏
- Engine.IO polling 重放
- Session ID unknown
- Check session is valid socket.io
- socket.io 会话处理规则
- sid 正则提取
- socket.io 消息重放
---

## 一句话结论

socket.io 降级到 HTTP polling 后仍不能直接 Repeater 重放：polling 请求绑 `sid`（无效请求返回 `400 {"code":1,"message":"Session ID unknown"}` 并终止会话），body 还带 Engine.IO 的长度前缀帧（`<长度>:<载荷>`，如 `215:42[...]`，一条响应可含多个包）。做法是：Burp 宏录制**不带 sid** 的 `GET /socket.io/?EIO=3&transport=polling&t=<ts>` 建新会话，正则 `"sid"\:"(.*?)"` 提取新 sid；再建 Session Handling Rule 的 "Check session is valid"（响应体出现 `Session ID unknown` 判为失效 → Run macro 并回填当前请求的 `sid` 与 cookie jar），Scope 限 `/socket.io/`、参数 `EIO,sid,t,transport`，Tools Scope 勾 Repeater/Intruder/Scanner。此后 Repeater 每次重放都会透明换新 sid，可对 socket.io 消息做重放、爆破与扫描。

## 原理

- Engine.IO v3（socket.io v2 默认，`EIO=3`）polling：`GET /socket.io/?EIO=3&transport=polling&t=<ts>`（不带 sid）新建会话，首包是 `0{"sid":"...","upgrades":["websocket"],"pingInterval":25000,"pingTimeout":5000}`，外面套长度前缀（原文截图 `96:0{...}2:40`）；后续请求必须携带 `sid` 与 `io=` cookie。
- 服务端对无效请求（sid 过期/不存在、长度前缀不符等）返回 `400 {"code":1,"message":"Session ID unknown"}` 并结束该会话——手动重放/扫描只要一个字段错，会话就废，必须重新建会话拿新 sid（原文把它列为 Repeater 化的第 1 个问题）。
- 长度前缀：body 为 `<len>:<payload>`，len 是冒号后该包的字符数（`hello`→`5:hello`；响应示例 `215:42["challenge solved",{...}]`，图片里实见 `96:0{...}2:40`）。多个包可在同一 HTTP 请求/响应里连续出现（原文正文写成 `5:hello,4:john,3:doe` 只是示意，截图是无分隔拼接）。长度算错 → 服务器视作无效 → 会话终止（原文第 2 个问题）。
- Burp 宏（Project options → Sessions → Macros）录一条请求并按其响应用正则提取参数；Session Handling Rule 的 "Check session is valid" 动作在每条请求前先做一次校验（可 Run macro），按响应体里的特征串判定会话是否有效；判无效时可再 Run macro，并把宏响应里提取的参数回填当前请求（Update only the following parameters: sid），同时从 session handling cookie jar 更新 cookie。
- 为什么可行：新会话的建立是完全无状态的 GET（不带 sid 也能成功），会话身份只靠 sid/cookie；宏每次能拿到新 sid，于是"手动重开会话 → 复制 sid → 改包"的循环被规则自动化。

## 触发条件

- socket.io polling 已可用（通常先做 transports 降级，或站点本就 polling）。
- 服务端对无效 sid 返回可识别的错误（此处 body 含 `Session ID unknown`）并终止会话。
- 用 Burp（社区版即可：宏与 Session Handling Rules 都支持）。
- 请求模板固定（EIO/transport/t 等参数可预设）。

## 利用步骤

1. 确认 polling 请求格式与失效响应：`GET /socket.io/?EIO=3&transport=polling&t=...&sid=<旧>` → `400 {"code":1,"message":"Session ID unknown"}`。
2. 建宏：Project options → Sessions → Macros → Add，录制 `GET /socket.io/?EIO=3&transport=polling&t=MJJJ4Ku`（不带 sid）。Configure item：EIO=3、transport=polling、t=MJJJ4Ku 设为 preset value；Cookie handling 两项（收/发 session handling cookie jar 里的 cookie）勾上。
3. 定义自定义参数：宏编辑器 → Configure item → Custom parameter locations → Add：Parameter name=`sid`；选 Extract from regex group，正则 `"sid"\:"(.*?)"`，勾 Case sensitive。
4. 建会话处理规则：Project options → Sessions → Session Handling Rules → Add；Rule Actions → Add → "Check session is valid"。Action 里：Make request(s) to validate session = Run macro → 选上面的宏；Inspect response：Response body，Look for expression=`Session ID unknown`（Literal string，Case-insensitive，Match indicates Invalid session）；勾 "If session is invalid, perform the action below: Run a macro"（同一宏）；勾 "Update current request with parameters matched from final macro response" → Update only the following parameters: `sid`；勾 "Update current request with cookies from session handling cookie jar"。
5. Scope：Tools Scope 勾 Repeater、Intruder、Scanner（原文还勾 Target/Spider/Sequencer）；URL Scope 用 custom scope：Include 协议 Any、File `/socket.io/`；Parameter Scope 限制为含参数 `EIO, sid, t, transport` 的请求。
6. 在 Repeater 重放：持旧 sid 的请求先被 400（Session ID unknown）→ 规则检测到后跑宏拿新 sid，更新 sid 参数与 cookie 再发 → 200（body 如 `1:1`）；随后把请求送 Intruder/Scanner 做爆破、注入扫描（注意每次改 body 时长度前缀要与载荷长度一致，原文作者改插件也未完成，需手工/脚本维护）。

## PoC

```text
# 1) 宏：新建 socket.io 会话（不带 sid）
GET /socket.io/?EIO=3&transport=polling&t=MJJJ4Ku HTTP/1.1
Host: <host>
-> HTTP/1.1 200 OK
   Content-Type: text/plain; charset=UTF-8
   Content-Length: 103
   Set-Cookie: io=ZKZojCHtIDX7RwX0AAAv; Path=/; HttpOnly

   96:0{"sid":"ZKZojCHtIDX7RwX0AAAv","upgrades":["websocket"],"pingInterval":25000,"pingTimeout":5000}2:40

# 2) 自定义参数提取: parameter name = sid
#    regex (case sensitive):  "sid"\:"(.*?)"

# 3) Session handling rule: Check session is valid
#    validate: Run macro [New socket.io sid]
#    inspect : Response body contains "Session ID unknown" (literal, insensitive) => Invalid session
#    on invalid: Run macro, Update only parameter: sid, update cookies from cookie jar

# 4) 重放效果
GET /socket.io/?EIO=3&transport=polling&t=MJJiUKY&sid=4sBZJXrnczMqb75IAABN  -> 400 {"code":1,"message":"Session ID unknown"}
GET /socket.io/?EIO=3&transport=polling&t=MJJiUKY&sid=BQtTKGSIYDowVlhAABP  -> 200  body: 1:1
#    （规则透明地把 sid 参数与 cookie 换成新会话的值）
```

说明：以上为原文在测试环境（自建 socket.io 演示站点）的截图实测，sid/cookie 值均为原文示例；本库未复跑。

## 变体与关联

- 前置降级：[[web-generic-websocket-socketio-force-polling-transport-match-replace]]；通用 WS 升级阻断：[[web-generic-websocket-upgrade-abort-rfc6455-response-match-replace]]
- Burp 宏 + Session Handling Rule 的通用机制（一次性 CSRF token 回填）→ [[tools-burp-macro-session-rule-refresh-onetime-csrf-token]]
- 相关：WebSocket 消息篡改测试（拦截改帧的未降级路线）→ [[web-generic-websocket-message-tamper-xss-sqli]]
- 变体：EIO=4（socket.io v3+）的 polling 包分隔符与格式不同（`\x1e` 等），需按实际协议调整；若只需在每条请求前刷新 sid，也可用 Rule Actions 的 "Run a macro" 动作直接回填参数。
- 局限：原文结尾说作者改了一个现有 Burp 插件自动计算 socket.io 长度前缀，但服务器对其不友好、未完成——自动爆破消息体时长度前缀需脚本/插件维护。

## 检测与防御

- 防御：socket.io 服务端对无效 sid/长度前缀严格拒绝（原文场景里 400 + 终止会话已是这类行为）；但业务消息的鉴权与输入校验不能依赖传输层/会话层，polling 与 websocket 上的消息要同等做参数化、schema 校验与限速。
- 检测：同一 sid 连续 400 Session ID unknown（自动化重放特征）；同一 IP/账号反复新建 sid（宏每轮新会话）；polling POST 的 body 长度前缀与实际载荷不符；对 `/socket.io/` polling 端点的异常高频访问。
- 服务端加固：若业务只用 WebSocket，可在 socket.io/Engine.IO 配置 `transports: ["websocket"]` 关掉 polling 端点，缩小被 HTTP 工具直接重放的面（不替代业务层防护）。
