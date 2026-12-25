---
id: iot-hardware-logic-analyzer-custom-sync-data-frame-password
title: 逻辑分析仪解自定义同步串行协议：CLK 高电平期间数据下降沿起始、LSB-first 读 3 字节帧，0x33 口令校验命令的地址 01/02/03 三个数据字节拼出口令
type: scenario
domain: iot
path: iot/hardware
technique: logic-analyzer-custom-sync-data-frame-password
tags:
- iot
- hardware
- logic-analyzer
- custom-protocol
- clk-data
- lsb-first
- password-recovery
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1456
  verified_at: '2026-12-21T05:07:48+08:00'
  notes: 已对照原文与图片(01-05)核对：logicdata 波形 clk/data 帧边界约定（CLK 高电平数据下降沿起始、数据上升沿结束、LSB-first、3 字节帧=指令/地址/数据）、0x33 三条命令 0x33 0x01 0x40 / 0x33 0x02 0x31 / 0x33 0x03 0x10 拼出口令均与原文一致；无 PoC（原文仅波形截图与人工按位解读），已如实标注。
url: /docs/iot/hardware/iot-hardware-logic-analyzer-custom-sync-data-frame-password/
draft: false
kb_aliases:
- 逻辑分析仪自定义协议
- logicdata 自定义同步串行帧
- CLK 高电平数据下降沿
- LSB-first 三字节命令帧
- 0x33 口令校验命令
- 逻辑分析仪抓包口令恢复
---

## 一句话结论

抓到 clk/data 两通道的 logicdata 波形后，按波形约定自定解码规则：每条命令在时钟高电平、数据下降沿之后开始，数据从低位到高位（LSB-first）发送，3 字节一帧——第 1 字节为指令类型、第 2 字节为地址、第 3 字节为数据，命令以时钟高电平期间数据上升沿结束。筛出指令类型 `0x33`（口令校验）的三条命令 `0x33 0x01 0x40`、`0x33 0x02 0x31`、`0x33 0x03 0x10`，三个数据字节 0x40 0x31 0x10 拼起来就是口令。

## 原理

- **自定义同步串行**：不是标准 UART（无起始位/固定波特率），只能靠两条数字通道 `clk` 与 `data` 的边沿关系定帧；逻辑分析仪软件（能打开 logicdata 采集文件的那类上位机）负责显示两条电平轨迹并放大。
- **原文对波形的约定**：
  - 每条指令在时钟高电平、数据出现下降沿后开始；
  - 数据按从低位到高位的顺序发送（LSB-first）；
  - 命令帧格式：1 字节指令类型 + 1 字节地址 + 1 字节数据；
  - 时钟高电平期间数据电平的上升沿代表本次命令结束；
  - 时钟高电平时数据电平的高/低分别表示 1/0。
- **状态机**：`0x33` 是指令类型中的口令校验命令，按地址分三帧 `0x33 0x01 s1`、`0x33 0x02 s2`、`0x33 0x03 s3`，s1 s2 s3 连起来即三字节口令。
- **读出的三条命令**：`0x33 0x01 0x40`、`0x33 0x02 0x31`、`0x33 0x03 0x10` → 口令 `0x40 0x31 0x10`（按 ASCII 拼写约定写成 `403110`）。

## 触发条件

- 只有自定义协议的波形抓包（logicdata 等采集文件），没有协议文档；
- 需要先从波形推断帧边界（起始沿、结束沿）、位序（LSB/MSB）与电平对应关系；
- 能在波形中识别出重复出现的指令类型（如 0x33）以及每帧的地址/数据字节位置。

## 利用步骤

1. 在逻辑分析仪上位机软件中打开 logicdata，把 `clk`、`data` 两条电平轨迹分别显示出来。
2. 找一段清晰波形放大，确认"时钟高电平 + 数据下降沿开始、高电平下数据上升沿结束"的帧边界，以及位序（低位先出）。
3. 以帧边界为界，每 3 个字节切一帧，按"时钟高电平时的数据电平高=1、低=0"逐位读出每帧的指令类型/地址/数据。
4. 在一串帧里找指令类型为 `0x33` 的帧（原文对应校验口令），按地址 0x01/0x02/0x03 取第三字节。
5. 三个数据字节 0x40、0x31、0x10 拼成口令，按题目要求的格式输出（如十六进制串 403110）。

## PoC

无 PoC（原文为逻辑分析仪界面截图 + 人工按位解读，未给出脚本）。

## 变体与关联

- 关联：[[iot-hardware-saleae-logic-uart-decode]]（标准 UART 用分析器自动解码，自定义协议需手工定帧）；
- 关联：[[iot-hardware-saleae-i2c-24c-eeprom-read-decode]]、[[iot-hardware-saleae-spi-four-channel-ascii-flag-decode]]、[[iot-hardware-saleae-spi-inky-phat-epaper-frame]]（其它用逻辑分析仪解总线协议的同类手法）；
- 关联：[[iot-hardware-sle4428-logic-card-command-frame-password-recovery]]（同篇的另一点：SLE4428 卡 3 字节命令帧与 0x33 口令校验命令）。
- 变体：若位序/电平极性一时看不出，可先假设 LSB-first 读出若干帧，找 ASCII 或规律性字节（如重复的地址 01/02/03）校验假设。
- 边界：波形有噪声时可调阈值/采样率或取多个周期做多数表决；脉冲宽度畸变会导致位错位。

## 检测与防御

- 该类协议把口令明文放在总线上，攻击者只需一台逻辑分析仪即可重放/恢复；设备端应做加密认证或挑战-应答，口令不以明文传输。
- 硬件上保护测试点不被轻易探到（或使用屏蔽/灌封），固件里避免在调试/维护命令中返回敏感数据。
