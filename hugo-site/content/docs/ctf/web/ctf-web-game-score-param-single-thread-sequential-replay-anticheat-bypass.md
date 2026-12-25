---
id: ctf-web-game-score-param-single-thread-sequential-replay-anticheat-bypass
title: 游戏计分参数防作弊绕过：直接改 getGod=1000 会触发检测，改用 Burp Intruder 单线程按 0 到 1001 顺序逐个重放即通过并返回 flag
type: scenario
domain: ctf
path: ctf/web
technique: game-score-param-single-thread-sequential-replay-anticheat-bypass
tags:
- ctf
- web
- business-logic
- parameter-tampering
- intruder
- anti-cheat
- sequential-replay
- burp
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1437
  verified_at: '2026-12-20T19:31:44+08:00'
  notes: 已对照原文与截图核对：POST /index.php 的 getGod 参数、单改 1000 触发反作弊提示、Intruder 0 到 1001 单线程顺序重放在 1001 返回 flag（358 vs 316 字节）均与抓包/Intruder 截图一致；原文未给服务端代码已按现象措辞；未实际复现
url: /docs/ctf/web/ctf-web-game-score-param-single-thread-sequential-replay-anticheat-bypass/
draft: false
kb_aliases:
- 游戏金币防作弊绕过
- getGod 参数篡改
- Intruder 单线程顺序重放
- 计分参数 0 到 1001 逐个递增
- 反作弊跳变检测绕过
- 顺序递增重放绕过检测
---

## 一句话结论

游戏类接口把金币/分数由客户端 POST 提交（如 `getGod=<n>`）时，服务端的「反作弊」只校验请求之间是否连续/有序，而不验证数值的真实来源：把参数一次改成目标值 1000 会返回反作弊警告，但用 Burp Intruder 以**单线程**按 0,1,2,…,1001 的顺序逐个重放同一请求（每次 +1），服务端一路放行，在 `getGod=1001` 的响应里返回 flag。

## 原理

- 页面交互时浏览器持续向 `POST /index.php` 发送 Ajax 请求，请求体是 `getGod=<当前数值>`（抓包中可见游戏过程中 `getGod=97` 等）；过关要求为「收集 1000 金币」。
- 直接把 `getGod` 改成 1000 重放，响应不是过关内容，而是一段「拒绝……适度游戏」的反作弊提示，说明单次大跳变被检测。
- 用 Intruder 的 Numbers 载荷从 0 跑到 1001（步长 1）、并把并发设为 1 按顺序发送时，`getGod=1001` 的响应长度为 358（正常为 316），正文出现 flag；多线程并发跑会触发反作弊、拿不到。
- 从现象推断：反作弊只看相邻请求的连续性/先后顺序（例如本次值相对上次的增量、或必须按序号递增），且依赖请求到达顺序；它并不校验数值是否来自真实游戏过程。因此把缺失的中间步骤补齐并按序重放，就能满足校验直达阈值。原文未给出服务端实现，confidence 定为 medium。
- 关键约束是**顺序**：校验一旦依赖相邻两次请求的比较，乱序/并发就会失败，必须单线程串行。

## 触发条件

- 小游戏/积分/进度类参数由客户端提交；过关阈值（如 1000）由服务端按该参数判断并发放奖励；
- 存在「反作弊」但只是相邻请求或顺序层面的校验（一次改到目标值被拦，按序逐个补上则通过）；
- 攻击者能抓包重放同一请求并批量改一个数值参数（Burp Intruder 的 Numbers 载荷）；
- 有可观察的终点响应（拿到 flag）。

## 利用步骤

1. 抓包确认游戏过程向 `POST /index.php` 发送 `getGod=<n>`（Ajax，带 `X-Requested-With: XMLHttpRequest`）。
2. 直接把 `getGod=1000` 重放一次，观察反作弊提示响应，确认单发大值被拦。
3. 把该请求送进 Burp Intruder：Payload position 设为 `getGod=§0§`，Payloads 选 Numbers，From 0、To 1001、Step 1。
4. 在 Intruder 的 Resource pool 把并发线程数设为 1，按 Payload 序号顺序发送（不能多线程）。
5. 观察响应列表：前 1001 个多为 200/316 字节，`getGod=1001` 的响应 200/358 字节，正文即 flag。
6. 等价的脚本复现：同一 session 内用 for 循环按序串行 POST `getGod=0..1001`，遇到响应含 flag 即停。

## PoC

```http
POST /index.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
X-Requested-With: XMLHttpRequest
Cookie: PHPSESSID=<session>

getGod=§0§
```

```text
# Burp Intruder: Payloads -> Numbers, From=0, To=1001, Step=1
# Resource pool: Maximum concurrent requests = 1（单线程、按序号顺序）
# getGod=1001 -> 200, 响应正文出现 flag
```

```python
# 按原文步骤重写的等价串行脚本（示意）
import requests
s = requests.Session()
s.cookies.update({"PHPSESSID": "<session>"})
for n in range(0, 1002):          # 必须按序、串行
    r = s.post("http://target/index.php", data={"getGod": n},
               headers={"X-Requested-With": "XMLHttpRequest"})
    if "flag" in r.text:
        print(n, r.text)
        break
```

## 变体与关联

- 变体：同样「只查单步是否跳变」的反作弊可用于签到步数、答题进度、等级积分、抽奖次数等参数——把缺失的中间值按序补齐即可。
- 变体：校验依赖会话内上一状态时，要在同一会话上串行执行；并发/乱序失败恰好说明校验依据是顺序/相邻而非数值合法性。
- 关联：[[ctf-web-websocket-quiz-id-reset-score-accumulate]]（计分/状态累加类逻辑）、[[ctf-web-client-aes-score-forgery-hardcoded-key-iv]]（客户端计分伪造）、[[ctf-web-wasm-client-game-logic-tamper-proof-forgery]]（游戏逻辑篡改）。
- 边界：服务端若对每步做签名/挑战-应答，或最终统一由服务端结算而不逐次信任客户端数值，顺序重放无效；原文未给出服务端源码，本卡只固化「单线程按序逐值重放」这一在原文可见有效的操作手法。

## 检测与防御

- 防御：不要以客户端提交的分数/金币作为过关依据；进度应由服务端按真实操作计算，或对每步做服务端事件校验与签名；反作弊应校验完整状态/序列合法性，而不是只看相邻增量。
- 检测：同一会话极短时间内出现大量按序号递增的同一请求（Intruder 特征）；数值参数呈 0,1,2,… 的等差序列且请求间隔均匀；同一账号在无真实游戏事件时分数持续增长。
