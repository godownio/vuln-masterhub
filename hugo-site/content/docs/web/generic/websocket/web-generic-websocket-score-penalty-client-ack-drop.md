---
id: web-generic-websocket-score-penalty-client-ack-drop
title: WebSocket 计分游戏把惩罚做成“下发 error 帧、等客户端回传确认才回滚”：拦截丢弃 error 帧即可保留越界分数并触发奖励
type: scenario
domain: web
path: web/generic/websocket
technique: websocket-score-penalty-client-ack-bypass
tags:
- websocket
- socket.io
- game-logic
- client-side-trust
- message-tampering
- burp
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1142
  verified_at: '2026-12-13T09:58:58+08:00'
  notes: 已对照原文 socket.io 源码与 WS 截帧核对；PoC power 改为远大于 1e20 的取值
url: /docs/web/generic/websocket/web-generic-websocket-score-penalty-client-ack-drop/
draft: false
kb_aliases:
- 计分游戏分数回滚绕过
- 丢弃 error 帧跳过惩罚
- socket.io 分数篡改
- 服务端惩罚依赖客户端确认
- receivedError 回传绕过
---

## 一句话结论

当计分游戏在单次得分越界时只向客户端下发 `error` 消息，并把“分数回滚”实现为客户端收到后主动回传 `receivedError`、服务端再据此把分数改回旧值，惩罚实际上由客户端驱动；用 Burp 拦截并丢弃服务端的 `error` 帧（或让客户端不回传确认），服务端保存的越界高分不会回滚，下一次任意 `click` 在入口判断 `score > 1e20` 时直接返回奖励。

## 原理

- **服务端逻辑**（原文源码要点）：`click` 事件里先判断 `sessions[socket.id] > 1e20` 则返回 FLAG；否则用 `Math.floor(Math.random() * json.power) + 1 + oldValue` 计分并把 `sessions` 更新为新值，回发 `recievedScore`；若 `json.power > 10`，仅 `socket.emit("error", oldValue)` 并把旧值记入 `errors[socket.id]`。
- **回滚依赖客户端**：真正的回滚发生在另一个事件 `receivedError` 里——`sessions[socket.id] = errors[socket.id]` 然后回发分数。只有客户端在收到 `error` 后主动发送 `receivedError`，服务端才会把分数改回旧值。
- **为什么丢帧就成立**：`json.power` 由客户端提交，填一个远大于 `1e20` 的值（如 `1e21`）后 `newValue = floor(random*power) + 1 + oldValue` 大概率越过阈值（随机值偏小未过时可再点一次继续累加）；此时服务端发出的 `error` 帧只是“通知”，服务端状态尚未回滚。用 Burp 的 WebSocket 拦截把服务端→客户端方向的 `error` 帧丢弃，浏览器端就不知道发生过越界，不会发送 `receivedError`；`sessions[socket.id]` 保持越界高分。下一次 `click` 在函数开头命中 `> 1e20` 分支，返回 FLAG。
- **还有一处逻辑缺陷**：`if (json.value != sessions[socket.id])` 只 `emit` 一条错误消息，并没有 `return`，所以即使第二步的 `value` 与当前分数不一致，计分仍会继续执行，服务端不把客户端上报的分数当权威值校验。
- **本质**：这是“服务端把惩罚/回滚的落实委托给客户端确认”的信任边界错误，等价于客户端校验漏洞在 WebSocket 计分场景中的形态；任何需要客户端配合才能生效的惩罚，都可以被拦截帧或改客户端跳过。

## 触发条件

- 游戏/积分服务端在规则违反时只发送通知类消息，回滚/扣分由客户端确认事件（如 `receivedError`、`ack`、`resetDone`）触发。
- 分数或道具状态保存在服务端内存/会话中，但“惩罚后的值”等待客户端确认才写回。
- 客户端提交的 `power`/步长/倍率未经服务端上限校验，可直接构造越界数值。
- 攻击者能拦截 WebSocket 帧（Burp Proxy 支持 `101 Switching Protocols` 后的双向帧拦截与丢弃）。

## 利用步骤

1. 连接目标 WebSocket（socket.io 常见帧形如 `42["click","{\"value\":0,\"power\":1}"]`），正常玩一轮，记录 `click`/`recievedScore`/`error`/`receivedError` 的帧格式与字段。
2. 提交一个远大于阈值的倍率：`{"value":<当前分数>,"power":1000000000000000000000}`（1e21），服务端把分数更新为 `random*power` 量级并回发 `recievedScore`，同时下发 `error`；若本次随机结果未超过 1e20，保持丢弃 error 帧再点一次即可累加。
3. 在 Burp 中开启 WebSocket 拦截，丢弃服务端→客户端的 `error` 帧（或直接不发送 `receivedError`），确保服务端不回滚分数。
4. 再发送一次 `click`（`value` 用上一步回发的新分数），服务端在函数开头判断 `> 1e20`，返回 `recievedScore` 内容为 FLAG。

## PoC

```text
# 第 1 步：越界得分（socket.io 4.x 事件帧，msg 是 JSON 字符串）
42["click","{\"value\":0,\"power\":1000000000000000000000}"]

# 服务端回发（正常客户端会显示该分数，数值为 1e20~1e21 量级的随机结果）：
42["recievedScore","{\"value\":<1e20~1e21 之间的随机数>}"]
# 服务端随即回发惩罚通知，Burp 拦截并 Drop 此帧：
42["error","{\"value\":0}"]

# 第 2 步：再次 click，触发入口阈值判断
42["click","{\"value\":<上一步回发的新分数>,\"power\":1}"]
# 响应：
42["recievedScore","{\"value\":\"FLAG\"}"]
```

说明：帧格式依据原文 socket.io 源码与 Burp WebSockets 截图整理，数值以实际响应为准；PoC 未对真实目标执行。

## 变体与关联

- 同族“客户端状态机/校验可跳过”见 [[web-generic-auth-digital-lock-client-validate-step-skip]]：服务端不维护步骤状态，客户端可直接提交最终步骤；本卡是服务端状态存在但回滚等待客户端确认。
- WebSocket 帧篡改的通用测试手法（Burp WebSockets History、工具直连 ws）见 [[web-generic-websocket-message-tamper-xss-sqli]]。
- 若服务端把 `power` 做了上限、并在同一 `click` 处理函数内直接 `sessions = oldValue`，则丢帧无效；若改用一次性 token 或服务端随机倍率，越界构造也会失效。

## 检测与防御

- 惩罚必须在检测到违规的同一服务端事务内立即生效（直接写回旧值/清零），不要等待客户端确认事件。
- 服务端对 `power`、步长、倍率等参数做范围校验与上限钳制，不信任客户端上报的当前分数；分数不匹配时应拒绝本次操作（`return`）而不是只提示。
- 奖励判定与状态变更放在同一原子操作内；敏感结果不要只依赖客户端可见的 UI 状态。
- 监控异常大的数值参数与“error 后无 receivedError”的会话模式，可作为作弊检测信号。
