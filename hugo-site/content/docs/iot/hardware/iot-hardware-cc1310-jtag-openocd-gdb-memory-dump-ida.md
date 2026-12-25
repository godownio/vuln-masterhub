---
id: iot-hardware-cc1310-jtag-openocd-gdb-memory-dump-ida
title: CC1310 会议胸牌的 JTAG 片上调试与分段 dump：数据手册 RGZ 引脚（TMS 24 / TCK 25 / TDO 26 / TDI 27）→ 万用表找板上引出点 → FT2232H + OpenOCD（telnet 4444 halt）→ arm-none-eabi-gdb target remote :3333 → dump flash/BootROM/SRAM → IDA 按段重定位
type: scenario
domain: iot
path: iot/hardware
technique: cc1310-jtag-openocd-gdb-memory-dump-ida
tags:
- iot
- hardware
- jtag
- openocd
- gdb
- cc1310
- cortex-m
- memory-dump
- firmware
- reverse-engineering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1534
  verified_at: '2026-12-22T15:03:32+08:00'
  notes: 已对照正文与 17 张图片核对：CC1310F64RGZ 的 RGZ 引脚图（24 TMS/25 TCK/26 TDO/27 TDI，图03）、手写引脚映射 24→12/25→7/26→9/27→10（图04）、OpenOCD minimodule.cfg+cc1310.cfg 日志（cc1310.jrc/cc1310.dap/cc1310.cpu 6 breakpoints 4 watchpoints，adapter speed 100 kHz，图07）、telnet 4444 halt 输出（xPSR/pc/msp，图08）、gdb target remote :3333（图09）、cc13xx 内存映射（图10）、IDA 段 FLASH/BROM/SRAM（图11）、strings（图12）均一致；会议名、主办方、作者名未入卡。dedup 排除自身后无 likely_duplicate。未实机操作。
url: /docs/iot/hardware/iot-hardware-cc1310-jtag-openocd-gdb-memory-dump-ida/
draft: false
kb_aliases:
- CC1310 JTAG 调试
- CC1310 引脚 TMS TCK TDO TDI
- OpenOCD arm-none-eabi-gdb dump
- dump binary memory 固件
- FT2232H mini module JTAG
- JTAG 引脚 万用表 定位
- Cortex-M JTAG 内存 dump
---

## 一句话结论

对支持 JTAG 的 Cortex-M MCU（原文 CC1310 会议胸牌）做片上调试：按数据手册 RGZ 封装 Pinout 找 JTAG 引脚（TMS=24、TCK=25、TDO=DIO_16=26、TDI=DIO_17=27，加 GND），用万用表找到板上引出的测试点后接 FT2232H mini module；OpenOCD 用 minimodule.cfg + cc1310.cfg 起服务（telnet 4444 可 halt/reset/断点），arm-none-eabi-gdb `target remote localhost:3333` 连上后 `dump binary memory` 分别导出 flash（0x0–0x10000）、BootROM（0x10000000–0x10020000）、SRAM（0x20000000–0x20005000）三段，再在 IDA 里合并重定位。

## 原理

- **目标硬件**：CC1310F64RGZ（VQFN48，7×7mm）——ARM Cortex-M3 最高 48MHz，64KB 片上 flash、20KB SRAM、30 GPIO，RF 支持 1GHz 以下；外置 25Q32 SPI flash（32Mbit）、LCD、4 LED、6 按键。芯片支持 JTAG 仿真调试，外挂支持 ARM 的仿真器即可访问整个内存空间并片上动态调试。
- **JTAG 引脚（数据手册 RGZ Pin Diagram）**：pin 24 JTAG_TMSC、pin 25 JTAG_TCKC、pin 26 DIO_16（JTAG_TDO，high-drive）、pin 27 DIO_17（JTAG_TDI，high-drive）；JTAG 至少需 TMS/TCK/TDI/TDO 四线 + GND（RST 可选）。原文用万用表量出板上引出的测试点（手写对应：24→12、25→7、26→9、27→10，另有 GND）。
- **仿真器**：FT2232H mini module（MPSSE 多协议：SPI/JTAG/I2C 共用 GPIO），也可用 J-Link 等。
- **OpenOCD**：`-f interface/ftdi/minimodule.cfg -f target/cc1310.cfg`；连接后打印 JTAG tap `cc1310.jrc`、`cc1310.dap enabled`、`cc1310.cpu`（hardware has 6 breakpoints, 4 watchpoints）。telnet localhost 4444 提供 halt/reset/断点等命令；GDB server 监听 tcp/3333。
- **cc13xx 内存映射（Instance Summary）**：FLASHMEM 0x00000000 128KB、BROM 0x10000000 128KB、GPRAM 0x11000000 8KB、SRAM 0x20000000 20KB、RFC_RAM 0x21000000 4KB——据此只 dump 有效区段（flash 0x0–0x10000、BROM 0x10000000–0x10020000、SRAM 0x20000000–0x20005000）。
- **IDA 合并**：三段按各自基址设段（FLASH 00000000–00010000、BROM 10000000–1001CC00、SRAM 20000000–20005000）并重定位，跨段地址引用才正确；随后 strings 里找 "Puzzle :"、"answer:"、"Right!"、"Wrong!" 等定位校验逻辑。

## 触发条件

- 目标 MCU 支持 JTAG 且调试口未被读保护熔断；
- 板上有 JTAG 信号测试点/排针可接触（万用表量线、飞线焊接），有物理接触；
- 有 FT2232H/J-Link 等仿真器与 OpenOCD、arm-none-eabi-gdb、IDA；
- 设备所有者授权。

## 利用步骤

1. 查 MCU 数据手册 Pin Diagram 找 JTAG 引脚（CC1310 RGZ：24 TMS、25 TCK、26 TDO、27 TDI）及 GND。
2. 万用表蜂鸣档在板上找这些信号引出的测试点，焊线（或探针）。
3. 接 FT2232H mini module（TMS/TCK/TDO/TDI/GND）。
4. `openocd -f interface/ftdi/minimodule.cfg -f target/cc1310.cfg`（adapter speed 100 kHz），确认打印出 JTAG tap / dap / cpu 信息。
5. `telnet localhost 4444` → `halt` 暂停 CPU（打印 xPSR、pc、msp）。
6. `arm-none-eabi-gdb` → `target remote localhost:3333` 连 GDB server。
7. 按内存映射 dump：`dump binary memory cc1310_flash.bin 0 0x10000`、`dump binary memory cc1310_brom.bin 0x10000000 0x10020000`、`dump binary memory cc1310_sram.bin 0x20000000 0x20005000`。
8. IDA 合并三文件并设段基址/重定位；strings 找 "Puzzle :"、"answer:"、"Right!"、"Wrong!" 等定位校验逻辑。

## PoC

```text
# OpenOCD
openocd -f /usr/local/share/openocd/scripts/interface/ftdi/minimodule.cfg \
        -f /usr/local/share/openocd/scripts/target/cc1310.cfg
# → JTAG tap: cc1310.jrc ... cc1310.dap enabled ... cc1310.cpu: 6 breakpoints, 4 watchpoints

telnet localhost 4444
> halt
# target state: halted ... xPSR: 0x01000015 pc: 0x0000696c msp: 0x20004f98

arm-none-eabi-gdb
(gdb) target remote localhost:3333
(gdb) dump binary memory cc1310_flash.bin 0 0x10000
(gdb) dump binary memory cc1310_brom.bin 0x10000000 0x10020000
(gdb) dump binary memory cc1310_sram.bin 0x20000000 0x20005000
```

## 变体与关联

- 同层硬件卡：[[iot-hardware-stm32-firmware-extraction-uart-flash-swd-rdp]]（STM32 SWD/JTAG + RDP）、[[iot-hardware-nrf51-swd-readback-protection-ldr-gadget-dump]]（nRF51 APPROTECT 下 OpenOCD 借核 dump）、[[iot-hardware-bes2300-rom-bootloader-uart-dump]]
- 拿到 dump 后的进度篡改：[[iot-hardware-cc1310-badge-sram-level-counter-patch-flash-writeback]]（本卡配套）
- 变体：SWD 只需 SWCLK/SWDIO 两线；读保护设备参考 nRF51/STM32 卡；GDB 也可 `dump memory` 分段导出。

## 检测与防御

- 检测：量产设备 JTAG/SWD 口未熔断（调试器能 halt）即风险。
- 防御：量产时关闭调试口（读保护/熔断）、不引出调试测试点、启用安全启动/固件签名与加密。
