---
id: iot-protocol-miio-lan-handshake-token-leak-forge-header-checksum-control
title: miio 局域网协议身份劫持：mirobo discover --handshake 1 广播握手拿 IP/ID/Token，hello bytes 发 UDP 54321 取含 ts 的 header，伪造 Header(Device_ID/ts/length/unknown) + cmd(id/method/params) + checksum(token) 控制设备
type: scenario
domain: iot
path: iot/protocol
technique: miio-lan-handshake-token-leak-forge-control-message
tags:
- iot
- protocol
- miio
- udp
- token
- lan
- smart-home
- spoofing
- replay
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1436
  verified_at: '2026-12-20T18:50:52+08:00'
  notes: 已对照原文与图 11/12/13/14/20 核对：mirobo discover --handshake 1 返回 IP/ID/Token、hello bytes 发 UDP 54321 取 header（length 32/unknown 0/device_id/ts）、Msg=Header+cmd+checksum(token)、set_power 示例与原文一致；原文未给伪造发送代码（未实测）
url: /docs/iot/protocol/iot-protocol-miio-lan-handshake-token-leak-forge-header-checksum-control/
draft: false
kb_aliases:
- miio 协议
- mirobo discover
- --handshake 1
- python-miio
- miio token
- hello bytes 54321
- 智能家居 UDP 控制
- set_power 伪造
---

## 一句话结论

厂商 B 的智能设备在同一局域网用专有 UDP 协议「miio」通信：广播一个握手包，支持 miio 的设备会回复自身信息（token、IP、ID）；再向设备 UDP 54321 端口发一串 hello bytes 拿到设备消息的 `header`（含 ts 等字段）；然后凭泄漏的 token、ID 伪造控制消息 `Msg = {Header(Device_ID、ts、length、unknown), cmd(id、method、params), checksum(token)}` 发给设备即可控制它。原文用 `python-miio` 的 `mirobo discover --handshake 1` 一步拿到 IP/ID/Token，以打开智能插座为例 `cmd={'id':1,'method':'set_power','params':['on']}`。

## 原理

- **miio 协议**：原文称厂商 B 设备在同一局域网内通过专有的加密 UDP 网络协议 miio 通信控制。其上层的「身份」就是设备的 token：控制消息的 checksum 字段直接用 token（图 13：`checksum = b'\xd7\x13H\xb6…'`，正是发现阶段拿到的 token 前 16 字节）。
- **握手泄漏 token**：向局域网广播握手包（`--handshake 1`），设备会回复 IP、ID、Token（图 12：`IP 192.168.199.222 (ID: 03a55bfe) - token: b'd71348b60d03ead67a4fd1a1be3af559…'`）。
- **hello bytes 取 header**：向设备的 UDP 54321 端口发 hello bytes，设备返回消息结构体 `header`（图 13：length 32、unknown 0、device_id、ts=1970-01-01 00:38:51、data、checksum 等）——拿到包含 ts 变量的 header 样本。
- **伪造控制消息**：控制消息 `Msg` 结构 = `Header{Device_ID, ts, length, unknown}` + `cmd{id, method, params}` + `checksum(token)`（图 14）。用已知 token 算 checksum、填 header（修正 ts/length）与 cmd 即可让设备执行指令。
- **为什么能劫持**：token 在局域网握手时就被广播式泄漏，之后设备仅凭 token 校验消息；同一局域网内任何人（无配对、无用户确认）都能拿到 token 并伪造合法控制包 → 设备被任意控制。

## 触发条件

- 攻击者与厂商 B 的 miio 设备在同一局域网（能收到 UDP 广播、能访问设备 UDP 54321）。
- 设备开启了 miio 协议（局域网控制）。
- 攻击者知道/能拿到设备 token（握手指令即可）。

## 利用步骤

1. 安装 python-miio，执行 `mirobo discover --handshake 1`：收到设备的 IP、ID、Token（图 12）。
2. 向该设备 UDP 54321 端口发送 hello bytes，获取设备返回的 `header` 结构（含 ts 等字段）。
3. 以泄漏的 token 计算 checksum；按 `Header{Device_ID, ts, length, unknown}` + `cmd{id, method, params}` + `checksum(token)` 组装 `Msg`。
4. 向设备发送伪造的 `Msg`，例如打开智能插座：`cmd={'id':1,'method':'set_power','params':['on']}`。
5. 设备返回执行结果 → 控制成功。

## PoC

原文的控制消息结构：

```
typedef struct {
    Header,      // Device_ID, ts, length, unknown
    cmd,         // id, method, params ...
    checksum     // token
} Msg;
```

原文命令与示例：

```
mirobo discover --handshake 1
# INFO:mio.device: IP 192.168.199.222 (ID: 03a55bfe) - token: b'd71348b60d03ead6...'

hello bytes → 设备 UDP 54321 端口 → 返回 header（含 ts；图 13 的 gettoken.py 输出）

cmd = {'id':1, 'method':'set_power', 'params':['on']}
```

说明：原文未贴 python-miio 的伪造发送代码（只给了步骤与结构）；本卡未复现。

## 变体与关联

- 同文配网 UDP 广播泄漏 userid/token：[[iot-protocol-smart-speaker-provisioning-udp-broadcast-userid-token-leak]]
- 同文云端 userid 身份劫持：[[iot-protocol-smart-home-cloud-userid-single-factor-sequential-enumeration-hijack]]
- 同类「局域网协议明文/可伪造」卡：[[iot-protocol-ppcs-p2p-plaintext-udp-json-simulator]]、[[iot-protocol-mdns-bonjour-service-forgery-mitm]]
- 原文还对比了厂商 C 的「带认证的密钥协商 + 对称密钥加密」协议（ECDH+ECDSA 签名 + localkey），认为其局域网交互「目前安全」，但提示设备身份依赖 ECC-sPubKey（多个设备一个 key），该 key 失窃后设备可被伪造。
- 边界：原文没给 token 的算法细节（python-miio 内部处理）；不同固件版本行为可能不同。

## 检测与防御

- 厂商：不要把 token 放进明文握手响应；局域网控制要带每次会话的认证/非对称签名或用户确认；给 token 加设备绑定与轮换。
- 网络：局域网内发现 UDP 54321 的 hello bytes 探测、或同网段出现向设备 54321 端口发大量控制包（非官方 APP IP）→ 告警；启用 AP 隔离等。
- 用户：不把智能家居设备暴露在不可信局域网；固件升级；设备启用官方 APP 的局域网控制鉴权（如支持）。
- 监控：设备端对重复/异常 id 的 set_power 等控制指令与源 IP 的审计。
