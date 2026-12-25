---
id: code-analysis-reverse-windows-pegasus-mailslot-credential-broadcast-xor-envelope
title: Pegasus 邮槽凭据广播与 NetMessageEnvelope 三层 XOR：SMB Mailslot 单向域广播每次一组凭据，包首 4 字节密钥每轮循环右移 5 位 + SHA1 校验，8 字节密钥 XOR 凭据结构后再按字段用带移位 8 字节密钥加密
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: pegasus-mailslot-netmessageenvelope-three-layer-xor-credential-broadcast
tags:
- windows
- malware-analysis
- pegasus
- buhtrap
- banking-trojan
- mailslot
- smb
- xor
- credential
- protocol
- reverse-engineering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1446
  verified_at: '2026-12-21T00:23:19+08:00'
  notes: 已对照原文及截图核对：SMB MailSlot Write Mail Slot(1)/Unreliable & Broadcast、Size 153/Data 122 字节、TARGET_BUILDCHAIN_HASH 播种广播名、NetMessageEnvelope 三层 XOR（4 字节密钥循环右移 5 位 + SHA1；8 字节密钥 XOR 结构；ENC_BUFFER 字段级带移位 8 字节密钥）、20 秒–11 分钟节奏均与原文一致；邮槽十六进制 IOC 与来源团队名已匿名；未复现。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-pegasus-mailslot-credential-broadcast-xor-envelope/
draft: false
kb_aliases:
- Pegasus 邮槽 凭据广播
- NetMessageEnvelope 三层 XOR
- SMB Mailslot 凭据外泄
- TARGET_BUILDCHAIN_HASH 播种广播名
- 密钥循环右移 5 位
- ENC_BUFFER 字段 XOR
- MAILSLOT <18位十六进制广播名>
---

## 一句话结论

Pegasus 把窃取的域凭据通过基于 SMB 的 Mailslot 单向广播给域内所有主机（受数据包大小限制每次只广播一组凭据，广播名随机但以编译期变量 `TARGET_BUILDCHAIN_HASH` 为种子保证域内统一）；数据由 `NetMessageEnvelope` 包裹并做三层 XOR：第一层用包首 4 字节作密钥、每轮循环右移 5 位并带 SHA1 完整性校验，第二层用结构开头 8 字节密钥（不移位）解出凭据字段与添加日期，第三层对 `ENC_BUFFER` 的单字段（计算机名、域名、用户名、密码）再用带移位的 8 字节密钥解密。

## 原理

- **为什么用 Mailslot**：Mailslot 是基于 SMB 的单向小数据广播机制，可把凭据一次性推送给域内所有主机而不必逐台建连；因有包大小上限，一次只广播一组凭据；在所有可用凭据中选"最早广播"的那组，保证最终所有凭据都被广播过至少一次。
- **发送节奏**：发布版中间隔 20 秒到 11 分钟不等（代码 `Sleep(rg.rgGetRnd(&rg, 2000, 15000))`，调试版 2–5 秒）。
- **广播名与角色协同**：插件名随机生成，但随机数生成器以 `TARGET_BUILDCHAIN_HASH`（创建时可预设的编译期变量）为种子，使域内所有感染机用同一广播名；邮槽消息除凭据外还用于宣告"本机有外网访问"并寻找同样有外网的其他感染机——未连外网的机器可经有外网的感染机（pipe）中转通信。`NetMessageEnvelope` 的类型字段标明内部消息类型。
- **三层 XOR**（密钥随数据一起传输）：
  1. `NetMessageEnvelope`：带 SHA1 完整性校验；密钥取数据包开头 4 字节，每轮循环向右移 5 位（旋转 4 字节密钥）；
  2. 第二层：XOR 加密的数据结构，含凭据字段及其添加日期，结构开头是 8 字节密钥（不移位）；
  3. 第三层：解码凭据结构后，从 `ENC_BUFFER` 反序列化单个字段（计算机名、域名、用户名、密码），这些字段用带移位的 8 字节密钥加密。
- SMB 抓包形态：SMB Mailslot Protocol `Write Mail Slot (1)`、Priority 0、Class `Unreliable & Broadcast (2)`、Size 153、Mailslot Name `\MAILSLOT\<18位十六进制广播名>`、Data 122 字节（`84 ce 5d b6 c6 e4 e6 5f f9 54 57 a6 e9 b5 9b b3 2c 10 99 01 f3 87 1e f5 ...`）。

## 触发条件

- 感染机已取得凭据（来自 LoginPasswords 或另一台 Pegasus 拷贝）。
- 域内 SMB 可达（445 开放、Mailslot 广播未被防火墙拦截）；Windows 主机默认的 Mailslot 接收端可收广播。
- 多台感染机共享同一 `TARGET_BUILDCHAIN_HASH` 种子（同批编译/部署）才能使用相同广播名。

## 利用步骤

（分析/解密方向，原文附有解密脚本与 PCAP，外链不在此保留）

1. 抓包定位 SMB Mailslot 广播：`Write Mail Slot`、Class 为 `Unreliable & Broadcast`，记录 Mailslot Name 与 Data。
2. 第一层：取 Data 开头 4 字节作初始密钥，按"每轮循环右移 5 位"滚动密钥对 `NetMessageEnvelope` 做 XOR，解出后用内嵌 SHA1 校验完整性。
3. 第二层：取解出结构开头 8 字节作 XOR 密钥（不移位），解出含凭据字段及添加日期的结构。
4. 第三层：对 `ENC_BUFFER` 中逐个字段（计算机名、域名、用户名、密码）用带移位的 8 字节密钥解密，得到明文凭据。
5. 对照广播名 `\MAILSLOT\<18位十六进制广播名>` 等特征在域内流量中检索其他主机。

## PoC

原文未在正文贴出代码，给出 SMB 抓包中 Mailslot 消息结构（Wireshark 解码）：

```text
SMB Mailslot Protocol
  Opcode: Write Mail Slot (1)
  Priority: 0
  Class: Unreliable & Broadcast (2)
  Size: 153
  Mailslot Name: \MAILSLOT\<18位十六进制广播名>
  Data (122 bytes): 84ce5db6c6e4e65ff95457a6e9b59bb32c109901f3871ef5...
```

第三层解密流程（按原文描述整理，非原文脚本）：NetMessageEnvelope(4 字节滚动密钥 + SHA1) → 8 字节密钥 XOR 结构 → ENC_BUFFER 字段级带移位 8 字节密钥。

## 变体与关联

- 同一 `NetMessageEnvelope`（SHA1 + XOR）也用于 Pipe 双向通信（用不同 id 字段区分消息类型，如 `PMI_SEND_QUERY`/`PMI_CHECK_STATUS_QUERY`；Payload 常再包一层 Envelope 并加新加密层）。
- 同篇同族：[[code-analysis-reverse-windows-pegasus-domain-replication-smb-admin-share-wmi-seeded-dropper]]（横向复制消费这些凭据）、[[code-analysis-reverse-windows-pegasus-c2-buildchain-hash-des-cbc-egress-working-hours]]（C&C 的 DES 加密与出网探测）、[[code-analysis-reverse-windows-pegasus-cmd-exe-movefileexw-payment-hook]]。
- `TARGET_BUILDCHAIN_HASH` 同时是 C&C 流量的密钥来源（见 C&C 卡），说明它是该家族编译期配置的公共种子。

## 检测与防御

- **检测**：内网出现 SMB Mailslot `Write Mail Slot` 且 Class 为 `Unreliable & Broadcast`、名字为异常十六进制串（IOC `\MAILSLOT\<18位十六进制广播名>`）；主机间非正常时间的高频广播；Suricata 有公开 Pegasus 特征可订阅（公开的 Suricata 规则仓库）。
- **防御**：防火墙/主机策略限制工作站之间的 SMB Mailslot 广播与 445 东西向流量；为凭据做分层隔离与定期轮换，避免一台失陷令全网凭据外泄；对异常命名管道/邮槽名告警。
