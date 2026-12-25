---
id: iot-industrial-modicon-umas-reservation-bypass-downgrade-native-rce
title: 施耐德 Modicon UMAS 预定认证绕过与降级原生 RCE：MemoryBlockRead 泄露应用密码哈希→上传无密码项目→未公开命令读写内存/调用内部函数
type: scenario
domain: iot
path: iot/industrial
technique: modicon-umas-enhanced-reservation-hash-bypass-downgrade-native-rce
tags:
- iot
- industrial
- plc
- modbus
- umas
- schneider
- authentication-bypass
- downgrade
- memory-corruption
- rce
- native-code
cve:
- CVE-2021-22779
- CVE-2020-7537
- CVE-2019-6829
- CVE-2018-7852
severity: critical
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V895
  verified_at: '2026-11-17T08:23:30+08:00'
  notes: 已对照原文与 15 张图核对：图02 UMAS 头（0x5A/session/FCode/Command）、图03 MemoryBlockWrite 0x21、图04 case 0x6E 增强预定、图05 0x20 字节缓冲区、图06 MNGT_NEW_RESV 与密码哈希计算、图09/12/14/13 分别确认 ReadPhysicalAddress 0x28/Block 0x20/WritePhysicalAddress 0x29/PrivateMessage 0x6D、图15 的 _reserve_no_password 脚本与卡 PoC 一致；CVE 关联（2021-22779/2020-7537/2019-6829/2018-7852）与原文一致，降级四步来自原文。核对中修正函数名笔误 MNGR_NEW_RESV→MNGT_NEW_RESV（图06）。未验证点：未实测 PLC，WritePhysicalAddress/PrivateMessage 到原生 RCE 需自建 C++ 对象与 ROP（原文亦未给完整 exp）；原文未给具体固件版本号，versions 不设。
url: /docs/iot/industrial/iot-industrial-modicon-umas-reservation-bypass-downgrade-native-rce/
draft: false
kb_aliases:
- CVE-2021-22779
- ModiPwn
- UMAS MemoryBlockRead
- EnhancedReservation 绕过
- CVE-2020-7537
- CVE-2019-6829
- CVE-2018-7852
- WritePhysicalAddress
- ReadPhysicalAddress
- PrivateMessage
- Modicon M340 M580
---

## 一句话结论

Modicon M340/M580 的 UMAS 协议中，未认证的 `MemoryBlockRead`（功能码 0x20）可读取包含应用程序密码哈希的块；攻击者用泄露的哈希完成增强预定（0x6E）的挑战应答，取得 1 字节预定令牌，再上传无应用密码的新项目文件实现降级，从而解锁被禁用的未公开命令 `ReadPhysicalAddress`（0x28，任意读）、`WritePhysicalAddress`（0x29，任意写）与 `PrivateMessage`（0x6D，调用内部函数/虚表），最终在 PLC 上执行原生代码。

## 原理

- Modbus/TCP 上以保留功能码承载 UMAS：报文头含 `Function Code 0x5A`、UMAS session、UMAS FCode、Command；UMAS 提供认证、二进制传输与固件更新等扩展。
- 预定（reservation）机制用于串行化对 PLC 程序的修改：成功预定后 PLC 返回 1 字节令牌，后续需要认证的 UMAS 命令都要携带该令牌。早期 basic reservation（0x10）无挑战应答，依赖工程站与 PLC 间硬编码共享密钥；增强预定（0x6E）改为应用密码的挑战应答：双方交换 0x20 字节随机缓冲区，与密码哈希结合计算 `MNGT_NEW_RESV` 结果（图06 固件代码）。
- **CVE-2021-22779 的根因**：增强预定所依赖的密码哈希并未保密。`MemoryBlockRead`（0x20，Block ID/Offset/Length）无需认证即可读取预配置内存块，而工程软件 EcoStruxure 本身就用它提前读取密码哈希来本地校验用户输入——因此任何未认证攻击者都能读取同一哈希。
- 拿到密码哈希后，攻击者按协议生成 `user_data` 与 `plc_data` 两个 0x20 字节挑战缓冲区，用泄露的块数据调用 `solve_challenge_with_leaked_data(block_secret, user_data, plc_data)` 算出挑战结果，再发送 `TakePLCReservation`（携带 challenge_result）取得预定令牌，完成认证绕过。
- **降级**：取得令牌后，攻击者上传一个未配置应用密码的新项目文件并释放预定；PLC 回到无密码状态，basic reservation（0x10）与旧的未公开命令重新可用。
- **从命令到原生代码**：`ReadPhysicalAddress`（0x28）把任意地址内存拷贝到响应（仅检查缓冲区大小，不限制地址），可泄露内存/密码哈希，也可读硬件地址导致 PLC 崩溃（DoS，本卡不展开）；`WritePhysicalAddress`（0x29）向任意地址写任意数据，可改函数指针、栈变量、C++ 虚表指针，结合 ROP 获得控制流；`PrivateMessage`（0x6D）把输入缓冲区中的指针当作 C++ 对象访问并触发回调/虚函数，攻击者先用 `MemoryBlockWrite`（0x21，无需认证）把伪造对象写入已知地址，再让 `PrivateMessage` 调用其虚表函数，配合 ROP 执行攻击者代码。
- 文章称这些过去被归类为 DoS 的命令实际上可实现原生 RCE；攻击可对工程工作站隐藏更改，且只需网络可达。

## 触发条件

- 目标为施耐德 Modicon M340 或 M580（文中称最新固件仍受影响），UMAS/Modbus TCP 端口对攻击者网络可达。
- PLC 配置了应用密码时，需先利用 CVE-2021-22779 泄露哈希绕过增强预定；未配置密码时 `WritePhysicalAddress`/`PrivateMessage` 直接可用。
- 攻击者掌握 UMAS 报文结构（FCode/Block ID/Offset/Length）并能构造挑战应答与伪造 C++ 对象/ROP 链。
- 降级需要能够上传新项目文件并重新建立 basic reservation。

## 利用步骤

1. 连接 PLC 的 Modbus/TCP 端口，确认 UMAS 头（0x5A）与命令响应正常。
2. 发送 `MemoryBlockRead`（0x20）读取存放应用密码哈希的内存块（Offset/Length 按目标固件定位），得到 `block_secret`。
3. 发送增强预定（0x6E）获取 0x20 字节 `plc_data`，本地生成 `user_data`，用 `solve_challenge_with_leaked_data` 计算 challenge_result。
4. 发送 `TakePLCReservation`（带 challenge_result）取得 1 字节令牌，之后需要认证的命令都携带该令牌。
5. 降级：上传未配置应用密码的新项目文件，释放预定并断开；用 basic reservation（0x10）重新连接，无需密码。
6. 使用 `WritePhysicalAddress`（0x29）写入伪造对象/ROP 数据，或用 `PrivateMessage`（0x6D）触发攻击者控制的 C++ 对象虚表调用，获得原生代码执行。
7. 可选：用 `ReadPhysicalAddress`（0x28）先泄露内存布局、函数指针等以辅助构造。

## PoC

原文给出的绕过脚本核心（示意，偏移按固件调整）：

```python
def _reserve_no_password(self):
    enhanced_reserve_message = EnhancedReserveManagment(...)
    user_data = enhanced_reserve_message.user_data[:0x20]
    plc_data = self.send_recv(enhanced_reserve_message).data[:0x20]

    data = self.send_recv(MemoryBlockRead(...)).data
    offset = ...
    block_secret = self.send_recv(MemoryBlockRead(..., offset)).data

    challenge_result = solve_challenge_with_leaked_data(block_secret, user_data, plc_data)
    take_reservation = TakePLCReservation(..., challenge_result)
    self.connection_id = self.send_recv(take_reservation).connection_id
```

报文结构：

```text
UMAS 0x21 MemoryBlockWrite: FCode | Block ID | Offset | Length | Data
UMAS 0x20 MemoryBlockRead : FCode | Block ID | Offset | Length
UMAS 0x6E EnhancedResv   : FCode | 0x20-byte buffer
UMAS 0x28 ReadPhysicalAddress : FCode | address | length ...
UMAS 0x29 WritePhysicalAddress: FCode | address | data...
UMAS 0x6D PrivateMessage : FCode | pointer...
```

降级后 RCE 步骤：

```text
1. CVE-2021-22779 绕过认证并预定 PLC
2. 上传未配置应用密码的新项目文件
3. 释放预定并断开
4. 用 basic reservation 重新连接（无需密码）
5. 发送 WritePhysicalAddress 或 PrivateMessage 触发原生代码执行
```

## 变体与关联

- 变体：若项目文件从未设置应用密码，可跳过绕过直接使用 `WritePhysicalAddress`/`PrivateMessage`。
- 变体：`MemoryBlockRead` 也可用于读取其他敏感内存块；`ReadPhysicalAddress` 是无块限制的任意读。
- 关联：UMAS 预定令牌的旁路复用/暴力与 MITM 绕过见 [[iot-industrial-modicon-umas-reservation-token-sidechannel-mitm]]。

## 检测与防御

- 检测：Modbus/TCP 连接中出现功能码 0x5A 且 UMAS FCode 为 0x20/0x28/0x29/0x6D/0x6E 的异常组合；短时间多次 `MemoryBlockRead` 读取非日志块；未认证会话尝试 `TakePLCReservation`；上传项目文件后应用密码被清除。
- 防御：按施耐德指南配置应用密码、网络分段、ACL 限制只有工程站可访问 PLC；监控并阻断未授权 Modbus/UMAS；升级包含缓解措施的固件（文中补丁尚不完整）。
- 加固：迁移到具备加密与双向认证的 Modbus Security/TLS；对 PLC 内存读写命令做白名单；限制项目文件上传来源。
- 边界：本文为 Armis 研究翻译，未给出完整可执行 exp；`WritePhysicalAddress`/`PrivateMessage` 到 RCE 需自行构造 C++ 对象与 ROP，实际利用难度与固件版本相关。
