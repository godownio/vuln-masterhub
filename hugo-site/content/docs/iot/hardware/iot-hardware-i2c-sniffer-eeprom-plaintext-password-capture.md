---
id: iot-hardware-i2c-sniffer-eeprom-plaintext-password-capture
title: 嵌入式数字密码锁 I2C 嗅探：MCU 校验时向 EEPROM 明文取回密码，挂接 SCL/SDA 用 I2C sniffer 直接抓到明文口令
type: scenario
domain: iot
path: iot/hardware
technique: i2c-bus-sniffer-plaintext-password-verification-eeprom
tags:
- iot
- hardware
- i2c
- sniffer
- eeprom
- 24c
- plaintext-password
- physical-access
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1511
  verified_at: '2026-12-22T07:01:41+08:00'
  notes: 已对照原文核对：拆离键盘面板露出主板、MCU+24C02 EEPROM、SCL/SDA/GND 接 BusPirate、minicom 115200 进 I2C 调试模式、I2C sniffer 监听、输入密码按确认键后 MCU 向 EEPROM 发起校验并明文取回密码、little-endian 反显，以及短接 Reset 触点恢复出厂默认口令（0123#）均与原文一致；设备型号与作者名已匿名化；dedup 与离线逻辑分析仪 24C 解码卡为 related 非同链（现场总线嗅探 vs 离线解析）；affected_versions 未设；PoC 为串口操作示意，未实机复现。
url: /docs/iot/hardware/iot-hardware-i2c-sniffer-eeprom-plaintext-password-capture/
draft: false
kb_aliases:
- I2C sniffer 抓密码
- EEPROM 明文口令嗅探
- I2C 总线嗅探
- 数字密码锁硬件破解
- 24C02 密码嗅探
- 嵌入式设备 I2C 抓包
---

## 一句话结论

在可物理接触设备（拆开外壳露出主板）的前提下，若设备的 MCU 把口令存于 I2C 接口的外部 EEPROM、且校验时向 EEPROM 请求并取回明文口令，则把 EEPROM 的 SCL/SDA 与 GND 接到支持 I2C sniffer 的调试器上被动监听，再正常输入一次密码触发校验，即可在 MCU↔EEPROM 的总线流量中直接看到 EEPROM 返回的明文正确密码（数据为小端序，字节会反着显示）；同一主板上短接 Reset 触点与地还能把设备恢复出厂默认（默认管理口令）作为另一种绕过方式。

## 原理

- **I2C 基础**：I2C 只用两条线——SCL（时钟）与 SDA（数据），外加 GND，为主从多设备架构；每个设备各有读/写地址，通信前需知道地址。很多存储系统配置与参数的 EEPROM 使用 I2C 与 MCU 通信，芯片手册会直接标出 SCL/SDA 引脚。
- **设计缺陷**：本案例设备的密码存放在 I2C EEPROM（24C 系列）中；用户在键盘按下"起始码 + 任意掩码数字 + 正确密码 + #（确认）"后，MCU 向 EEPROM 发密码验证请求，EEPROM **把正确密码以明文发回 MCU** 以完成比对。口令在总线上明文出现，只要能在物理上接触总线即可旁听。
- **I2C sniffer 原理**：调试器的 I2C sniffer 模式被动监听 SCL/SDA 上的帧（类似 Wireshark 抓包），不需要参与通信；所以只需把 EEPROM 的 SCL、SDA 与地线接到调试器（注意共地），对设备正常运行影响很小。
- **触发点**：确认键（#）按下后 MCU 才发起校验请求，嗅探必须在这次交互发生时开启。
- **字节序**：密码按 little-endian 存储/传输，抓到的字节序列与实际输入的数字顺序相反（原文示例：密码 123 与 456 在 sniffer 里反着显示）。
- **物理入口**：该设备键盘部分可从外部拆离，露出内部 PCB 主板；这是整个攻击的前提。主板上还标有 Reset 复位触点，短接它与 Ground 可恢复出厂设置（默认管理口令如 `0123#`），达到绕过目的——但每次都要卸螺丝、恢复出厂设置后容易被用户发现。

## 触发条件

- 可物理接触并打开设备外壳，露出内部 PCB（能接触到存储口令的 EEPROM 的 SCL/SDA 引脚）。
- 设备用外部 I2C EEPROM 保存口令，且 MCU 校验时从 EEPROM 明文读回口令（而非在 MCU 内做哈希比对/加密传输）。
- 有 I2C 嗅探工具与连接手段：支持 I2C sniffer 的硬件调试器（BusPirate 等）经串口 115200 与主机相连，或逻辑分析仪；需要接 SCL/SDA/GND。
- 能正常触发一次口令校验流程（在键盘上输入密码并按确认键）。

## 利用步骤

1. 拆开设备外壳或拆离键盘面板，露出主板；读芯片丝印定位 MCU 与 EEPROM（如 24C02），查其 datasheet 确认 I2C 的 SCL、SDA 引脚。
2. 把 EEPROM 的 SCL、SDA 和 GND 引线接到调试器的对应接口（并保证共地）。
3. 用 minicom 或串口工具以 115200 波特率连接调试器，进入 I2C 调试模式。
4. 开启 I2C sniffer 模式（被动监听总线，调试器的菜单/命令以实际固件版本为准）。
5. 在键盘上按设备流程输入一次密码（起始码 + 随身掩码数字 + 正确密码 + `#`）触发 MCU→EEPROM 校验。
6. 在 sniffer 输出中定位校验请求后的回包：EEPROM 返回的就是明文密码；按 little-endian 还原顺序（反着读）得到真实密码。
7. 备选绕过：短接主板 Reset 触点与 Ground 恢复出厂设置，再用默认管理口令进入并重设密码（缺点：需反复拆机、恢复出厂易被发现）。

## PoC

原文未给出可执行 PoC 脚本；原文以截图演示的操作为串口交互（示意）：

```text
# 主机经串口连到调试器（波特率 115200），进入 I2C 调试模式
minicom -D /dev/ttyUSB0 -b 115200
# 选择 I2C 模式 → 开启 I2C sniffer（详细菜单以所用调试器固件为准）
# 按键盘：0 + 掩码数字 + 密码 + # 触发校验，sniffer 输出中即出现 EEPROM 返回的明文密码
```

（原文另附演示视频链接；未提供抓取解析脚本。）

## 变体与关联

- [[iot-hardware-saleae-i2c-24c-eeprom-read-decode]]：同是 24C EEPROM 的 I2C 解析，但那是离线导入逻辑分析仪抓包、按 Setup Write/Read 语义区分地址与数据字节；本卡是在真实设备上现场挂接总线被动嗅探 MCU↔EEPROM 的明文口令校验交互，触发条件与目标不同。
- [[iot-hardware-logic-analyzer-custom-sync-data-frame-password]]：逻辑分析仪解自定义同步串行协议里的口令校验帧，同为"抓总线明文口令"思路但协议与工具链不同。
- 变体：用逻辑分析仪（如 Saleae）替代专用调试器抓 I2C 再手工按帧解析；直接从 EEPROM 读存储内容（夹取/读时序）；短接 Reset 触点恢复出厂口令；使用出厂默认管理口令（原文示例默认 `0123#`）。
- 边界：嗅探只在 MCU 与 EEPROM 之间明文交互时有效；若设备在 MCU 内部做哈希/挑战-响应或总线加密，则需从 EEPROM 内容或固件层面另找突破口。

## 检测与防御

- **协议设计**：口令不要以明文经总线在 MCU 与外部存储器间往返；只把加盐哈希/消息认证码存在 MCU 内部或安全芯片，校验在安全边界内完成；必要时总线通信加认证/加密（挑战-响应）。
- **存储与固件**：启用 EEPROM 写保护、存储加密；MCU 开启读保护（RDP/加密启动）防止固件与密钥被读出；不要在出厂设置中使用弱默认口令，强制首次使用修改。
- **物理防护**：外壳防拆（防拆开关、螺丝封胶、结构卡扣内藏、点胶封装），隐藏或抹除 SCL/SDA 等测试点/调试焊盘，整机屏蔽；安全设计应在产品设计之初纳入（原文总结：仅有软件层防护、攻击者又能物理接触时，那些防御形同虚设）。
- **检测信号**：非授权的拆机/防拆开关触发；设备被恢复出厂设置的告警；异常的外部调试器接入（调试口被启用）。
