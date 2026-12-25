---
id: code-analysis-reverse-windows-c2-init-random-key-hash-ack-mutex-name
title: C2 初始化握手：随机长度 >0x10 的通信密钥，先发长度(1B)+密钥+密钥 hash(4B)，等 4 字节确认比对 hash；成功后发 dna/进程窗口/zlib 压缩用户信息，CC 返回 8 字节作互斥体名
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: c2-init-random-key-hash-ack-mutex-name
tags:
- windows
- malware-analysis
- c2
- protocol
- handshake
- mutex
- reverse-engineering
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T14:20:01+08:00'
  notes: 已对照原文文字与截图核对：dna 10 个 CC（socket 结构 4B IP 加 4B 端口小端）、GetTickCount 作种子 srand 后 rand()%10 选点、握手依次发送长度 1B/密钥/hash 4B 并等 4B 确认比对 hash、握手后发 dna/进程窗口/zlib 压缩用户信息、CC 返回 8 字节作互斥体名，均与原文及截图一致；dna 条目中的真实 C2 IP 字节已按规则用占位符脱敏；affected_versions 原文未标注，不设置。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-c2-init-random-key-hash-ack-mutex-name/
draft: false
kb_aliases:
- C2 初始化通信 握手
- 随机通信密钥 hash 校验
- 8 字节 互斥体名称
- conkey_len hash
- dna 文件 10 个 CC 地址 随机选择
- sockaddr 结构 CC 地址
---

## 一句话结论

某木马的 wkcli2000002.dll 上线时先与 CC 做初始化握手：从 dna 文件的 10 个 CC 地址（十六进制 socket 结构，按当前时间随机选一个）里选点，随机生成长度 >0x10 的通信密钥，依次发送密钥长度（1 字节）、密钥内容、密钥 hash（4 字节），等待 CC 回 4 字节确认并比对 hash；成功后发送 dna 内容、进程/窗口信息与 zlib 压缩后的用户信息，最后把 CC 返回的 8 字节数据作为互斥体名称创建互斥对象。

## 原理

- **CC 地址来源**：dropper 释放的 dna 文件保存 10 个 CC 及端口，数据不是明文，而是十六进制 socket 结构（截图：每条 8 字节，4 字节 IP + 4 字节端口，端口小端如 `BB 01 00 00`=443、`90 1F 00 00`=8080）。
- **随机选点**：`GetTickCount()` 作种子 → `srand` → `rand()` → `cdq; mov ecx, 0Ah; idiv ecx` 取余，在 10 个 CC 中随机选一个。
- **握手（截图伪代码）**：
  - `encrypt_send((int)v2, (int)&conkey_len, 1u)`：发送密钥长度（1 字节）；
  - `encrypt_send((int)v2, (int)com_key, (unsigned __int8)conkey_len)`：发送密钥内容（长度 >0x10 的随机通信密钥）；
  - `encrypt_send((int)v2, (int)&conkey_hash, 4u)`：发送密钥内容的 hash 校验值（4 字节）；
  - `recv_decrypt((int)v2, (int)&v11, 4u)`：等待 CC 返回 4 字节确认值；
  - `v11 != v6`：比较收到的确认值与发送的 hash 是否一致，一致才认为初始化通信成功。
- **握手成功后发送**：
  1. dna 文件内容经通信密钥处理后发送；
  2. 进程及窗口信息；
  3. 用户信息：先保存到文件 → zlib 压缩 → 再用通信密钥算法处理后发送。
- **互斥体名称来自 CC**：发送完上述信息后等待 CC 返回 8 字节数据，程序把这 8 字节作为互斥体名称建立互斥对象（由服务端下发互斥名，便于服务端控制/查杀对抗）。
- **后续**：初始化通信成功后，wkcli2000002.dll 解密尾部配置里的 svc.dll（zlib 解压，原名 mini.dll）并加入启动项持久化。

## 触发条件

- 样本为分阶段木马：dropper 释放带 dna（CC 列表）的组件，组件与 CC 建立自定义协议连接。
- 分析视角：CC 已失效时只能静态分析握手逻辑与报文顺序。

## 利用步骤

分析步骤（非攻击步骤）：

1. 从 dna 文件按 socket 结构（IP 4B + 端口 4B 小端）解析 CC 列表。
2. 在样本中定位 `srand(GetTickCount())` → `rand()%10` 的选点逻辑。
3. 跟踪 `encrypt_send`/`recv_decrypt` 调用顺序，还原握手报文：长度(1B) + 密钥(len) + hash(4B) → 等 4 字节确认。
4. 还原握手后发送的三段数据（dna、进程窗口、zlib 压缩用户信息）与 8 字节互斥体名的处理。
5. 自建假 CC 按报文顺序回放即可与样本交互、继续动态分析。

## PoC

握手报文顺序示意（按截图伪代码整理，非可直接运行的攻击代码）：

```text
client -> CC : len(1B)
client -> CC : conkey(len B, 随机, len > 0x10)
client -> CC : hash(conkey)(4B)
CC -> client : ack(4B)          ; 必须 == hash(conkey)
client -> CC : encrypt(dna 内容) || 进程及窗口信息 || encrypt(zlib(用户信息文件))
CC -> client : mutex_name(8B)   ; 作为互斥体名称 CreateMutex
```

CC 地址（dna 文件条目示例，按截图十六进制；各条目前的 4 字节 IP 属真实 IOC，已用占位符脱敏）：`<IP 4 字节小端> BB 01 00 00` → 端口 0x1BB=443；`<IP 4 字节小端> 90 1F 00 00` → 端口 0x1F90=8080。

## 变体与关联

- 同一样本链：[[code-analysis-reverse-windows-dropper-tail-config-table-zlib-dll-loadlibrary]]（dropper 释放 dna 与 wkcli2000002.dll）、[[code-analysis-reverse-windows-custom-key-rotation-xor-string-decrypt]]（字符串/API 名解密）。
- 其他 C2 自定义协议卡：[[code-analysis-reverse-windows-protego-rat-c2-custom-crypto-protocol]]、[[code-analysis-reverse-windows-danabot-c2-binary-protocol-commands]]。
- 变体：密钥长度、hash 算法（4 字节）与确认方式可变；互斥名可来自服务端（本卡）或硬编码。
- 边界：CC 失效时无法完整动态复现，只能静态还原协议。

## 检测与防御

- 检测：网络侧识别“1 字节长度 + 随机密钥 + 4 字节 hash + 4 字节回显”的握手模式；主机侧监控由服务端数据命名的互斥体创建；dna 文件（小体积、含 socket 结构）写盘。
- 防御：出站流量审计与 C2 协议指纹；对未知二进制自定义协议做深度包检测；EDR 监控互斥体创建与异常配置文件读取。
