---
id: ctf-web-websocket-quiz-id-reset-score-accumulate
title: WebSocket 答题刷分：服务端下发答案 + 首题按提交 id 清零 + 分数跨局累积
type: scenario
domain: ctf
path: ctf/web
technique: websocket-quiz-id-reset-score-accumulate
tags:
- ctf
- web
- websocket
- logic-flaw
- score-forgery
- id-control
- quiz
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1123
  verified_at: '2026-12-13T06:20:46+08:00'
  notes: 已对照原文全文与23张图核对：服务端消息含answer与send_time、计分公式1000+max((send_time-recv_time)*50,-500)、send_time>=time()返回???、首题edit_score(id,0)、flag条件1000*len(kahoot.json)、两局分数累加8997到17996后返回flag，均与图文一致；卡内未落原始flag与比赛名；原文未标注版本未填affected_versions；未在本机执行PoC
url: /docs/ctf/web/ctf-web-websocket-quiz-id-reset-score-accumulate/
draft: false
kb_aliases:
- 答题游戏刷分
- WebSocket 答题作弊
- 首题清零 id 可控
- 分数跨局累积
- send_time 复用服务端值
- 服务端下发答案
---

## 一句话结论

答题类 WebSocket 服务如果把正确答案随题目一起下发、按客户端自报的 `id` 在房间内存储分数、且"第一题清零"只作用于该题提交的那个 `id`，就可以首题用一个 id 吸收清零、其余题目用另一个固定 id 持续得分，利用分数跨局持久化反复开局，把累计分数刷到 flag 阈值；时间校验只拒绝 `send_time >= time()` 时，直接回传服务端下发的 `send_time` 即可通过并拿到接近满额的每题分数。

## 原理

- **服务端把答案发给了客户端**：题目消息经 Base64+JSON 下发，字段里直接包含 `answer`；客户端无需知道题目内容，原样回填即可答对（文中"其实响应也会返回答案"）。
- **计分公式可预测**：答对后执行 `edit_score(scores, room_id, data['id'], get_score(scores, room_id, data['id']) + 1000 + max((send_time - recv_time) * 50, -500))`。基础分 1000，时间差部分最低按 -500 计，因此即使不伪造时间，每题也至少能拿 500；把 `send_time` 设成服务端下发消息里的时间值（略早于服务器收到答案的 `recv_time`），时间差接近 0，每题接近 1000 分。
- **时间校验只挡未来时间**：入口逻辑是 `if (scores := get_room_scores(room_id)) is not None and send_time >= time(): 返回 "???"`。它只拒绝"未来"的时间戳，不复核该时间是否等于题目下发时间，也不在服务端记录题目下发时刻，所以回传消息中携带的 `send_time` 总能通过；直接传 `time()` 可能因网络/执行顺序被判定为未来而收到 "???"，略减一个极小值（如 `time()-0.000001`）即可。
- **首题清零只清一个 id**：`if i == 0: edit_score(scores, room_id, data['id'], 0)` 只把第一题提交的 `id` 分数置 0，而 `id` 完全由客户端提供。首题用一个专用 id（吸收清零），其余题目用另一个 id 计分，后者不会被重置。
- **分数按房间跨局持久化**：分数存放在 `scores[room_id][id]`，重新开局/重新连接同一房间时既有分数仍在；flag 条件是 `get_score(...) >= 1000 * len(kahoot.json)`。于是每局 9 题给"计分 id"加约 9000 分，第二局即可越过 10000 阈值，服务端在结束消息里返回 flag。
- **为什么成立**：身份（id）由客户端决定且被用作分数键，等于把计分对象的所有权交给了攻击者；重置逻辑只针对"当前提交的 id"，而不是清空整个房间；答案与时间戳都信任客户端/回传值，缺少任何服务端侧的题目状态与答题时限校验。

## 触发条件

- 存在 WebSocket 答题/竞赛类接口，分数按 `(room_id, 客户端 id)` 存储并能多次开局复用。
- 服务端消息包含正确答案或答案可由客户端推导；答案提交只需回填该字段。
- 分数重置仅针对首题提交的 id（或只清部分键），不是整房间清零。
- 时间戳校验只检查 `send_time < now`，没有服务端记录题目下发时间、没有答题窗口与频率限制。
- flag 发放条件为累计分数阈值。

## 利用步骤

1. 创建/进入房间，抓 WebSocket 帧，确认协议为 Base64(JSON)，题目消息含 `question`、`answers`、`answer`、`send_time`。
2. 编写脚本：收到题目后，用 `send_time = 消息中的 send_time`、`answer = 消息中的 answer` 回包；首题 `id` 用专用值（如 `id1`），其余题用 `id0`。
3. 打到最后一题后读取服务端结束消息，观察 `scores` 列表：`id0` 的分数应为 9×约 1000，`id1` 仅首题分数。
4. 关闭连接，用同一房间重新开局重复上述流程；`id0` 分数跨局累加，`id1` 仍被首题清零。
5. 当 `id0` 分数达到 `1000 × 题目数` 时，服务端结束消息的 `message` 字段返回 flag。

## PoC

```python
import websocket, json
from base64 import b64decode, b64encode

uri = 'ws://target:5000/room/<room_id>'

def play():
    ws = websocket.create_connection(uri)
    ws.recv()  # 首帧/欢迎帧
    for i in range(10):
        msg = json.loads(b64decode(ws.recv()).decode())
        if 'end' in msg:
            break
        ws.send(b64encode(json.dumps({
            'id': '1' if i == 0 else '0',   # 首题专用 id 吸收清零，其余题固定 id 累积
            'answer': msg['answer'],        # 服务端下发的答案
            'send_time': msg['send_time'],  # 回传服务端下发的时间，绕过 send_time >= now 校验
        }).encode()))
    print(json.loads(b64decode(ws.recv()).decode()))  # scores / end / message
    ws.close()

for _ in range(2):   # 分数跨局累积，第二局即可越过阈值
    play()
```

## 变体与关联

- 若服务端不下发答案，可先正常答题一局收集题库（题目固定时），或利用答案判断的宽松比较/客户端计算漏洞。
- 若时间校验改为"服务端记录下发时间 + 限制答题窗口"，回传旧时间会被识破，但 `max(..., -500)` 这类保底加分策略仍可能允许低速刷分。
- 若分数键改成服务端会话身份而非客户端 id，仍可尝试同一账号多开、重复开局累积。
- 关联：[[ctf-web-client-aes-score-forgery-hardcoded-key-iv]]（客户端加密的分数被硬编码密钥伪造，属"分数生成/存储信任客户端"的另一形态）、[[ctf-web-wasm-client-game-logic-tamper-proof-forgery]]（客户端游戏逻辑可篡改）。
- 边界：服务端每局清空整个房间分数、按连接会话计分且禁止重复开局、或题目/答案永不重复且限制答题次数时，该刷分方式不成立。

## 检测与防御

- 服务端不要向客户端下发正确答案；答案校验在服务端完成，题目标识与下发时间由服务端记录。
- 分数键使用服务端会话/用户身份，不使用客户端自报 id；首题或每局开始时清空整个房间/会话的分数，按局独立计分。
- 时间差只做参考，不作为加分依据；如需速度奖励，用服务端记录的下发时间计算并做上限钳制。
- 监控异常：同一房间短时间内大量重复开局、同一 id 跨局持续累加、答题间隔恒定/过短、客户端回传的 send_time 与题目下发时间高度一致等。
