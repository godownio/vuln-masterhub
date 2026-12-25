---
id: iot-protocol-ble-wormhole-gatt-relay-mitm
title: BLE 虫洞（中继）攻击：近手机端 BLE Peripheral 伪造设备 + 远程 Tunnel + 近设备端 BLE Central 同步 GATT 信息，跨距离做 GATT 层中间人（窃听/篡改/会话劫持）
type: scenario
domain: iot
path: iot/protocol
technique: ble-wormhole-gatt-relay-mitm
tags:
- iot
- ble
- bluetooth
- gatt
- gap
- mitm
- relay-attack
- wormhole
- tunnel
- protocol
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1535
  verified_at: '2026-12-22T14:50:21+08:00'
  notes: 已对照原文及 2 张架构图核对：虫洞架构（BLE Peripheral/Tunnel/BLE Central 三分工）、GAP/GATT 角色、攻击场景与原文一致；原文为概念性介绍、无 PoC，卡内已如实标注；触发条件与防御段为通用补充，未与原文冲突；匿名化通过。
url: /docs/iot/protocol/iot-protocol-ble-wormhole-gatt-relay-mitm/
draft: false
kb_aliases:
- BLE 虫洞攻击
- BLE 中继攻击
- BLE 跨距离 MITM
- GATT 中间人
- BLE Peripheral 伪造设备
- GATTacker 虫洞
- Btlejuice 中继
- BLE Relay Tunnel
---

## 一句话结论

BLE 是近距离无线协议，但只要用「虫洞」架构把两段 BLE 链路远程接起来——手机侧放一个伪造真实设备的 BLE Peripheral，设备侧放一个连接真实设备的 BLE Central，两者之间用任意远程通道（Tunnel）转发 GATT 数据——就能让相隔万里的手机和设备像面对面一样完成连接与通讯，实现跨距离的 GATT 层中间人：窃听/篡改数据，或借中继完成设备对 Central 的认证后长期控制设备。

## 原理

- BLE（Bluetooth Low Energy）是近距离无线通讯协议（原文称传输距离可达约 100 米），典型模型是 `Phone <--BLE--> Device`。扩展距离可以先加中继（`Phone <--BLE--> Relay <--BLE--> Device`）；跨距离则用隧道：`Phone <--BLE--> BLE Peripheral <--Tunnel--> BLE Central <--BLE--> Device`。原文把 `BLE Peripheral <--Tunnel--> BLE Central` 这一段称为「虫洞」。
- BLE 协议栈（原文图 01）：APPS → HOST（GAP、GATT、ATT、Security Manager、L2CAP）→ HCI → Controller（Link Layer、Direct Test Mode、Physical Layer）。其中 GAP 负责连接（Peripheral 广播，Central 扫描并连接），GATT 负责连接后的通讯（Profile → Service → Characteristic，Characteristic 带 Properties/Value/Descriptor，不同 Characteristic 代表设备的不同功能，原文图 02）。
- 虫洞攻击的三部分实现：
  - **BLE Central（靠真实 Device）**：连接 Device，获取其全部 Service/Characteristic 以及设备名、MAC 等信息，经 Tunnel 传给另一端的 BLE Peripheral 用于伪造；同时保持与 Device 的连接，供后续操作。
  - **Tunnel**：websocket、socket、xmpp、http 等任意能远程通讯的通道，在 BLE Central 与 BLE Peripheral 之间传数据。
  - **BLE Peripheral（靠 Phone）**：用 Central 传来的 Device 信息完全伪造 Device，供 Phone 连接；Phone 后续对 Device 的读写操作经 Tunnel 转发到 Central 端，由 Central 对真实 Device 执行并回传结果。
- 这样 Phone 与 Device 在同一时间点甚至跨时间完成了「近距离接触」——只要网络可达，不在乎距离。原文总结：虫洞攻击本质上就是 MITM。
- 攻击场景（原文）：窃听或篡改数据（洞悉 Phone↔Device 的数据通讯并按需篡改）；会话劫持（对某些设备，通过虫洞完成 Device 对 BLE Central 的认证并保持该连接，之后可任意操作 Device）。
- 适用面：手环、智能门锁、无钥匙进入、医疗设备等使用 BLE 的 IoT 设备。

## 触发条件

- 目标是 BLE 通讯（手机/中央设备与 BLE 设备之间）。
- 攻击者能在手机附近放置伪造的 BLE Peripheral（BLE 适配器），并在真实设备附近放置 BLE Central，两端之间网络可达（Tunnel）。
- 手机愿意连接这个伪造的 Peripheral（原文未展开广播/地址克隆等配对细节；原文提及的实现工具 GATTacker、Btlejuice 提供了具体做法）。
- 设备端未启用能抵御中间人的配对方式（如 LE Secure Connections 的用户确认），或应用层没有端到端加密/防重放。

## 利用步骤

1. 在真实设备附近部署 BLE Central：连接 Device，枚举其 GATT 数据库（Services、Characteristics、设备名、MAC 等）。
2. 经 Tunnel（websocket/socket/xmpp/http 等任意远程通道）把枚举到的信息同步给手机侧的 BLE Peripheral。
3. 手机侧的 BLE Peripheral 用这些信息伪造 Device，等待 Phone 连接。
4. Phone 连接后，Peripheral 把 Phone 对 Device 的每个读写请求经 Tunnel 转发给 Central，Central 在真实 Device 上执行并把响应回传。
5. 达成目的：全程窃听/篡改数据；或借中继完成 Device 对 Central 的认证并保持连接，之后任意操作 Device（会话劫持）。

## PoC

无 PoC（原文未给出代码或报文级样例）。原文给出两个该攻击的开源实现供参考：GATTacker、Btlejuice（具体用法见其文档与代码）。

## 变体与关联

- 同思想的其他协议中继攻击：[[iot-protocol-nfc-digital-key-relay-attack]]（NFC 数字钥匙中继）、[[iot-protocol-pkes-rf-relay-lf-uhf-unlock]]（PKES 射频中继）。
- BLE 相关：[[iot-protocol-ble-gatt-write-handle-gatttool-replay]]、[[iot-protocol-ble-smart-lock-static-unlock-password-replay]]、[[iot-protocol-bluetooth-bias-legacy-auth-downgrade-role-switch]]、[[iot-protocol-ble-android-hci-btsnoop-capture]]。
- 工具：GATTacker（随 2016 年某国际安全会议的 BLE 安全白皮书公开）、Btlejuice。
- 变体：Tunnel 可用任意远程通讯协议（websocket/socket/xmpp/http 等）；原文还列举了伪造 Device 让 Phone 强制连接的拒绝服务用法（属 DoS，本卡不展开）。

## 检测与防御

- 检测：BLE 链路时延/抖动异常（中继会引入额外 RTT）；同一设备标识在不同位置同时出现；设备端连接日志出现异常并发/来源；RSSI 与物理距离不符；对 GATT 操作时序做指纹。
- 防御：配对使用 LE Secure Connections 并要求用户确认（数字比较/Passkey），抵御中间人；应用层端到端加密并加 nonce/序列号防重放；敏感操作要求物理确认（按键）；设备端限制广播与连接策略；上线前用 GATTacker/Btlejuice 做自测。
