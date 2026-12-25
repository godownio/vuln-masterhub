---
id: cloud-serverless-scf-socks5-vps-reverse-bridge
title: 云函数反连 VPS 搭 SOCKS5 隧道：本地 SOCKS5 代理触发函数、Forward Server 双向 socket 承载 TCP 长连接
type: scenario
domain: cloud
path: cloud/serverless
technique: serverless-reverse-socket-socks5-tunnel
tags:
- serverless
- scf
- socks5
- proxy
- tunnel
- vps
- python
cve: []
severity: low
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V917
  verified_at: '2026-11-17T18:18:39+08:00'
  notes: 已对照原文 9001 与全部 16 图核对：图05 为 SOCKS5 Proxy Server+Forward Server(VPS) <-> Cloud Function <-> Target 架构，图09 运行日志 socks5.py -sp 53201/-bp 53203、'Tencent IP:81.68.156.174 <=> <客户端IP> established' 与卡中步骤/示例日志吻合，图07 Proxifier SOCKS5:53201、图08 MySQL 经代理连通（5.7.33），图11/12 为 bash 反弹原理图。原理（函数 POST 触发、函数同时 connect 目标与 VPS Forward Server、VPS 配对两侧 socket）与原文 server.py/socks5.py 代码一致；15 分钟超时限制原文明确。属可复用的 serverless 反向 socket 桥梁架构而非纯控制台步骤；与 cloud-serverless-function-url-mitmproxy-egress-ip-rotation（HTTP 请求重放）机制不同，非重复。云平台能力类，无受影响版本可言，未设 affected_versions。PoC 未复跑。
url: /docs/cloud/serverless/cloud-serverless-scf-socks5-vps-reverse-bridge/
draft: false
kb_aliases:
- 云函数 SOCKS5
- SCFProxy
- 云函数反向连接 VPS
- Forward Server 隧道
- 云函数 TCP 代理
- serverless socks proxy
---

## 一句话结论

云函数本身不能监听端口，但可以主动发起出站 socket；把云函数当作“反向桥梁”——本地 SOCKS5 代理把目标地址 POST 到 API 网关触发函数执行，函数同时连接目标服务器与 VPS 上的 Forward Server，VPS 再把两条 socket 对接——即可让 MySQL、RDP 等任意 TCP 长连接经由云函数出口出网。

## 原理

- 云函数由 API 网关触发器拉起，入站只能通过 HTTP/WebSocket 事件，自身没有可供外部直连的监听端口；但函数内可以 `socket.connect` 任意出站地址，且出口经云厂商 NAT。
- SOCKS5 正常流程是服务端在本地对目标发起连接并同步两端 IO。云函数无法充当“被客户端连入的 SOCKS5 服务端”，因此把连接拆成两段：本地 SOCKS5 代理只做协议解析，不直接连目标；它把目标 host/port 通过 POST 发给 API 网关（触发云函数），同时等待 VPS 上 Forward Server 的连接。
- 云函数收到事件后，先 connect 目标服务器（socket A），再反向 connect VPS 的 Forward Server 监听端口（socket B），随后在函数内同步 A/B 的 IO；VPS 侧 Forward Server 收到 B 后，与对应的本地 SOCKS5 代理 socket 配对转发。于是 Client→VPS→云函数→Target 形成完整链路。
- 目标看到的是云函数的出口 IP，真实客户端与 VPS 地址都不出现在目标侧；同时因为是 socket 级隧道而非 HTTP 请求重放，MySQL、RDP、SSH 等非 HTTP 协议都能承载。
- 为什么需要 VPS：云函数只能主动出网，无法被攻击者直接连入，必须有公网可达的 Forward Server 承接函数的反向连接；这也意味着该方案比纯 HTTP 代理多一台固定基础设施。
- 局限：云函数单次执行有超时（原文实测最长约 15 分钟长连接），超时后隧道断开需重连；每条连接都会触发一次函数调用，按调用时长计费。

## 触发条件

- 能注册并部署云函数，平台允许函数发起任意出站 TCP/HTTP 请求（未被网络策略限制）。
- 有一台公网 VPS 可运行 SOCKS5 代理与 Forward Server，并能被云函数出网访问。
- 本地客户端能把代理指向 SOCKS5 监听端口（Proxifier 或应用自带代理）。
- 连接时长需求在云函数超时限制内，或应用能容忍断线重连。

## 利用步骤

1. 在 VPS 上运行改造版 SOCKS5 服务：`socks5_process` 完成认证与目标地址解析后不再本地建连，而是向云函数 API 网关 POST `{"host": address, "port": port}` 触发函数；同时把该客户端 socket 放入等待队列。
2. 编写云函数 `main_handler(event, context)`：解析 event body 的 host/port，`socket.connect` 目标服务器，再 `socket.connect` VPS 的 Forward Server 端口，函数内双向转发两条 socket 的数据。
3. VPS 的 Forward Server 收到函数的反向连接后，从等待队列取出对应客户端 socket，与函数连接配对接管（可通过请求中携带的随机 token 关联同一次触发）。
4. 客户端把 MySQL/RDP 客户端代理指向 SOCKS5 端口，应用按普通 SOCKS5 方式连接目标。
5. 观察 VPS 日志确认 `Tencent IP:<云函数出口IP> <=> <客户端IP> established` 类似的配对日志，目标侧连接成功即链路打通。

## PoC

```python
# 云函数：接收目标信息，双向连接并转发
def main_handler(event, context):
    import json, socket
    data = json.loads(event["body"])
    target = socket.create_connection((data["host"], data["port"]))
    bridge = socket.create_connection((VPS_IP, FORWARD_PORT))
    # 将 target 与 bridge 的 IO 双向同步（select/双线程均可）
```

```text
# 本地/VPS 侧改造 SOCKS5 的 connect 阶段（不直接连目标，改为触发云函数）
def socks5_connect(client):
    address, port = extract_target_info(client)
    requests.post(API_URL, json={"host": address, "port": port})
```

## 变体与关联

- 变体：工具化实现见 SCFProxy（同时实现 HTTP 代理、SOCKS5 与反弹 shell 三种模式）；也可用多地域多函数做出口轮换。
- 变体：若不需要非 HTTP 协议，直接用 HTTP 请求重放型云函数代理更简单，见 [[cloud-serverless-function-url-mitmproxy-egress-ip-rotation]]。
- 关联：[[cloud-serverless-function-url-mitmproxy-egress-ip-rotation]]（云函数出口 IP 池）、[[pentest-c2-faas-flask-proxy-traffic-forwarding]]（FaaS 反代 C2）。
- 边界：云函数执行超时（约 15 分钟）限制长连接；平台若限制任意出站地址或 TCP 端口则不通；需要一台 VPS，暴露面与成本高于纯 HTTP 方案。

## 检测与防御

- 检测（业务侧）：同一目标连接呈现云厂商出口 IP、且同一会话内源 IP 变化；非 HTTP 协议流量中异常的 TLS/协议指纹与客户端不一致。
- 检测（云平台侧）：函数出站连接数远大于入站事件、出站目标分散且包含非常见端口、单次调用时长贴近超时阈值。
- 防御：业务按账号/设备指纹风控；对云厂商 ASN 的非常见协议与高频连接做限制；云平台租户侧限制函数出站网段与端口。
