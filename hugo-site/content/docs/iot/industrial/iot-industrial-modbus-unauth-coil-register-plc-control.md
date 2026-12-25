---
id: iot-industrial-modbus-unauth-coil-register-plc-control
title: Modbus/TCP 无认证直连 PLC：写线圈解锁维护模式、写控制寄存器改变阀门开度并读附加寄存器取结果
type: scenario
domain: iot
path: iot/industrial
technique: modbus-unauth-coil-register-process-control
tags:
- iot
- industrial
- modbus
- plc
- coil
- register
- unauthorized-control
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1253
  verified_at: '2026-12-14T14:22:14+08:00'
  notes: 已对照原文核对；寄存器/线圈映射与操作序列取自原文实例三，PoC 为 pymodbus 等价改写（原文未给原始报文）
url: /docs/iot/industrial/iot-industrial-modbus-unauth-coil-register-plc-control/
draft: false
kb_aliases:
- Modbus 直接控制 PLC
- 写线圈解锁维护模式
- 阀门开度寄存器
- FC5/FC6 写 PLC
- 工控寄存器映射探测
- 报警日志线圈使能
---

## 一句话结论

暴露在网络的 Modbus/TCP PLC（502）没有认证，可直接用功能码 5/6/15/16 写线圈与保持寄存器控制物理过程：先写解锁线圈解除正常运行时的写保护，把工作模式寄存器切到维护模式（如 3），向控制寄存器写入目标值（如阀门开度 >60），再恢复模式，最后从状态/附加寄存器区读出执行结果——全链不需要任何凭据。

## 原理

- **Modbus 无认证**：协议本身没有身份、签名或加密，能连到 502 端口的任何人都能读写 PLC 暴露的寄存器与线圈。功能码：1/2 读线圈/离散输入，3/4 读保持/输入寄存器，5 写单线圈，6 写单寄存器，15/16 写多线圈/多寄存器。
- **寄存器映射**：PLC 把过程量映射到地址空间。原文设备的布局：状态寄存器 `0x0000-0x0009`（监视用）、控制寄存器 `0x000A-0x0014`（控制用）、状态线圈 `0x0000-0x0009`、控制线圈 `0x000A-0x0014`、附加寄存器 `0x1000-0x1063`（存放结果）；阀门开度状态在寄存器 `0x0008`，控制寄存器为 `0x0010`。
- **维护模式旁路**：正常运行时工作模式被锁定，直接写控制寄存器无效；改变模式需先操作一个控制线圈解锁（原文只有线圈 15 可写）。工作模式寄存器为 `0x00B`：`3`=维护模式、`0`=运行模式。这层“锁”只是流程约定，不是认证。
- **操作序列**：写线圈 15 为 true 解锁 → 工作模式寄存器写 3（维护模式）→ 控制寄存器 `0x0010` 写入目标开度（原文写 100，要求 >64）→ 恢复：线圈 11 写 0、控制器 15 改 false。执行后状态寄存器 `0x0008` 反映实际开度，附加寄存器 `0x1000-0x1007` 出现结果值，逐字节转 ASCII 即得内容。
- **报警日志读取**：日志使能开关是控制线圈 `0x000D`（13），写 true 后状态寄存器区 `0x100`（256）起出现日志数据；其中时间戳按字节序重排（原文 `190d54e05c` → `5CE0540D`）转十进制即 Unix 时间戳，再转日期时间。
- **为什么危害大**：改变的是真实物理过程（阀门开度、报警开关），无认证、无审计、无需漏洞利用；寄存器映射可通过文档、HMI 组态或直接 fuzz 得到（原文即通过 fuzzing 找到可写线圈和日志寄存器）。

## 触发条件

- PLC/RTU 的 Modbus/TCP 502 端口可从攻击者位置直达（工控网络暴露或边界穿透）。
- 目标未启用 Modbus/TLS、IP 白名单、写保护或独立安全联锁（SIS）。
- 寄存器/线圈映射可获取（手册、组态文件、抓包或 fuzz 探测）。

## 利用步骤

1. 连接 502，读状态寄存器/线圈确认设备与量程（如阀门开度寄存器 `0x0008`）。
2. 探测可写控制线圈（原文只有线圈 15 可改），写 true 解锁。
3. 将工作模式寄存器（`0x00B`）改为维护模式值 3。
4. 向控制寄存器（`0x0010`）写入目标值（原文 100，要求大于 64），观察状态寄存器变化。
5. 恢复现场：线圈 11 写 0、控制器 15 改 false，把工作模式切回运行。
6. 从附加寄存器区（`0x1000` 起）读取结果并转 ASCII；日志场景先写线圈 13 使能，再读 `0x100` 起寄存器，按字节序重排解析时间戳。

## PoC

原文未给出原始报文，只描述了操作序列；等价最小实现（pymodbus，地址按原文映射）：

```python
from pymodbus.client import ModbusTcpClient

c = ModbusTcpClient("TARGET_IP", port=502)
c.write_coil(15, True)                 # 解锁
c.write_register(0x000B, 3)            # 维护模式
c.write_register(0x0010, 100)          # 阀门开度 >64
c.write_coil(11, False)                # 恢复
c.write_coil(15, False)
rr = c.read_holding_registers(0x1000, 8)
print(bytes(rr.registers))             # 结果转 ASCII

# 报警日志场景
c.write_coil(13, True)                 # 日志使能
log = c.read_holding_registers(0x100, 32)
```

## 变体与关联

- 中间人视角的 Modbus 篡改（响应改写、按来源屏蔽写命令）见 [[iot-industrial-modbus-read-input-register-response-tamper]] 与 [[iot-industrial-modbus-write-command-source-shielding]]；本卡是直连设备直接写控制量。
- S7comm 的未授权 CPU 启停与写 DB 状态伪造见 [[iot-industrial-s7comm-unauth-cpu-start-stop-control]]、[[iot-industrial-s7comm-elevator-multi-db-state-forgery]]。
- 变体：用功能码 16 一次写多个寄存器；先 fuzz 未知映射再操作；把报警日志/审计线圈一起关掉降低被发现概率。
- 边界：启用 Modbus/TLS、IP 白名单、PLC 写保护或独立硬接线联锁时，本手法失效或影响受限。

## 检测与防御

- 网络层：Modbus/TCP 不出工控区；工业防火墙白名单只放行授权主站与必要功能码；启用 Modbus/TLS/VPN。
- 设备层：对关键控制寄存器做写保护与范围校验；维护模式切换需本地/物理确认；安全联锁不依赖 Modbus 可写逻辑。
- 检测：监控对控制线圈/寄存器的写操作来源与频率，尤其是解锁线圈、模式寄存器、控制寄存器被非 HMI 地址写入；维护模式频繁切换、日志使能线圈被外部写入均为高风险信号。
