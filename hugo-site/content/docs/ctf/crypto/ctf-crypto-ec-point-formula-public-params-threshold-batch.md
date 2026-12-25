---
id: ctf-crypto-ec-point-formula-public-params-threshold-batch
title: 椭圆曲线点提交服务只校验 X == c*P + d*Q 与同 groupID 数量阈值：P、Q 参数公开时离线批量生成 201 个合法 (c,d,cP+dQ) 同组提交，直接越过阈值拿 flag
type: scenario
domain: ctf
path: ctf/crypto
technique: ec-point-submission-public-params-threshold-batch
tags:
- ctf/crypto
- ecc
- threshold
- public-params
- logic-flaw
- batch-submit
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1414
  verified_at: '2026-12-20T08:43:41+08:00'
  notes: 已对照原文服务端与参数文件核对：X == c*P + d*Q 校验、按 x 去重、同 groupID 计数 > POINT_TRESHOLD(200) 返回 flag1、collision 才置 collision_found 均与原文代码一致；原文写 send 200 点但代码为严格大于，卡片按 201 点修正；c=1..201,d=0 生成合法点依赖子群素数阶说明，与原文注释一致；未对远端复跑。
url: /docs/ctf/crypto/ctf-crypto-ec-point-formula-public-params-threshold-batch/
draft: false
kb_aliases:
- EC 点提交阈值刷点
- cP+dQ 公开参数批量提交
- 椭圆曲线点校验服务
- groupID 阈值逻辑缺陷
- 200 点阈值绕过
---

## 一句话结论

椭圆曲线 DLP 风格服务接受 JSON `{x, y, c, d, groupID}`，校验 `E((x,y)) == c*P + d*Q` 后按 x 去重入库，同一 groupID 入库点数 `> 200` 即返回第一段 flag（只有发生碰撞时才附带碰撞数据）。由于参数文件已公开曲线、P、Q，攻击者不需要解 DLP 或找碰撞：离线取 201 个不同 c（如 c=1..201, d=0）算出对应点 `c*P` 的 (x,y)，以同一 groupID 逐个提交即可把计数刷过阈值拿到第一段 flag。

## 原理

- **服务端校验**：读懂 `server.sage`：收到 x,y,c,d 后 `X = E((x,y))`，若 `X == c*P + d*Q` 才进入 `get_response`；否则返回 "Value mismatch!"。
- **入库与计数**：`get_response` 先 `SELECT * FROM points WHERE x = :x`：
  - x 不存在 → 插入 (x, y, c, d, groupID)，统计 `SELECT x FROM points WHERE groupID = :gID`；若 `len(points_found) > POINT_TRESHOLD(200)` 则在响应里追加 `flag1`。
  - x 已存在且 (c,d) 相同 → "Point already included"，不入库；x 已存在但 (c,d) 不同 → 判定 collision，插入并置 `server.collision_found`，只有点数也 > 200 时才连同 collision 数据一起返回。
- **弱点**：第一段 flag 的门槛只是"同 groupID 入库点数 > 200"，与是否碰撞（真正的 ECDLP 难题）解耦；而合法点 `c*P + d*Q` 用公开参数 P、Q 可无限生成（无需私钥 x），因此 201 个不同 x 就能拿 flag1。碰撞（同一 x 对应两组不同 (c,d) ⇒ 需要解 Q 相对 P 的离散对数）只影响第二段。
- **阈值边界**：条件是 `len(points_found) > 200`（严格大于）→ 需要 201 个点；x 必须互不相同（否则只算一个/触发 collision 分支），取 c=1..201, d=0 时 `c*P` 在素数阶子群上互不相同。

## 触发条件

- 服务端校验提交点等于 `c*P + d*Q`，且 P、Q、曲线参数对攻击者公开；
- 第一段 flag（或奖励）的发放只依赖同 groupID 的入库点数量阈值，而不要求碰撞；
- 服务不限制同 groupID/单连接提交次数，也不校验 c,d 唯一性或要求困难参数。

## 利用步骤

1. 读 `parameters.sage`、`server.sage`：确认 E、P、Q 公开，`POINT_TRESHOLD = 200`，`len(points_found) > 200` 时响应含 `flag1`。
2. 本地 Sage/脚本生成 201 个合法点：c=1..201, d=0 → X = c*P 取 (X[0], X[1])（c 递增保证 x 不同；也可随机 (c,d)）。
3. 用同一个 `groupID` 依次发送 JSON `{"x": str(X[0]), "y": str(X[1]), "c": c, "d": 0, "groupID": "mygroup"}`。
4. 第 201 个入库后响应含 `points_found: 201` 与 `flag1`。

## PoC

```python
# Sage 环境（P, Q 来自公开的 parameters.sage；E = EllipticCurve(GF(p), [a, b])）
import socket, json
s = socket.create_connection((host, port))
for c in range(1, 202):
    X = c * P                                     # d = 0
    req = json.dumps({"x": str(X[0]), "y": str(X[1]),
                      "c": c, "d": 0, "groupID": "mygroup"})
    s.send(req.encode())
    resp = s.recv(8192)
    if b"flag1" in resp:
        print(resp); break
```

说明：协议按原文 `server.sage` 的 JSON 字段整理（原文服务端为 asyncore，逐条请求响应式）；若服务端要求逐条新连接，按同样字段重连即可。未对远端复跑。

## 变体与关联

- [[crypto-ecc-ecdlp-80bit-prime-order-pollard-rho]]、[[crypto-ecc-unknown-curve-projective-cubic-fit-weierstrass-dlp]]、[[crypto-ecc-singular-cubic-cusp-additive-group]]：真正需要碰撞/解 ECDLP 的卡。
- 变体：阈值若是 ">= N" 则需 N 个点；若服务按 x 全局去重（跨 groupID）可换 (c,d) 生成不同 x；若要求碰撞才发 flag，则碰撞条件 `c1*P+d1*Q == c2*P+d2*Q` ⇒ `(c1-c2)*P = (d2-d1)*Q = (d2-d1)*x*P` ⇒ 需解 Q=xP 的 DLP（小阶子群可用 Pollard rho）。
- 关联：服务端逻辑缺陷型卡——把"困难事件（碰撞）"与"计数阈值"解耦，导致公开参数批量刷点。

## 检测与防御

- **出题/服务设计**：奖励发放应与真正困难的事件（碰撞/私钥）绑定：无碰撞不发放 flag1，或 flag1 也用碰撞导出量加密；限制同 groupID 可提交点数/速率，拒绝 c,d 过于简单的批量（如 d=0）。
- **审计**：检查阈值判定是否独立于困难校验；公开参数派生量（c*P+d*Q）不应被当作"工作量证明"。
- **边界**：这是 CTF 服务端逻辑设计缺陷，不是密码学算法漏洞；只影响第一段 flag。
