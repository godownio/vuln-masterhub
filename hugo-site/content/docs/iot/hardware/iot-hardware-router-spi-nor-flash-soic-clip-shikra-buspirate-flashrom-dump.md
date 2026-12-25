---
id: iot-hardware-router-spi-nor-flash-soic-clip-shikra-buspirate-flashrom-dump
title: 便携路由器 SPI NOR Flash 免拆在线转储：SOIC-8 夹 + Shikra(FT2232H)/Bus Pirate + flashrom，芯片丝印看不清时按同型数据手册猜引脚
type: scenario
domain: iot
path: iot/hardware
technique: spi-nor-flash-soic-clip-shikra-buspirate-flashrom-dump
tags:
- iot
- hardware
- spi
- flashrom
- soic-clip
- shikra
- bus-pirate
- firmware-dump
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1381
  verified_at: '2026-12-18T21:55:40+08:00'
  notes: 已对照原文及全部 18 张截图核对：8-lead SOP/DIP 引脚图（1 CS#/2 SO/3 WP#/4 VSS/5 SI/6 SCLK/7 HOLD#/8 VCC）、Shikra 换算表（1→*CS4、2→SDO3、4→GND18、5→SDI2、6→SCK1）、dmesg ttyUSB0、flashrom -p ft2232_spi:type=232H -r spidump.bin 输出 Found GigaDevice flash chip GD25Q16(B) (2048 kB, SPI)、Bus Pirate 命令与固件 6.1 限速 2MHz 警告均与原文一致；芯片丝印图读为 25Q16CS1G(G) 属目视近似。原文未声明受影响版本，不设 affected_versions。
url: /docs/iot/hardware/iot-hardware-router-spi-nor-flash-soic-clip-shikra-buspirate-flashrom-dump/
draft: false
kb_aliases:
- SOIC-8 夹 读 SPI flash
- Shikra flashrom 转储
- Bus Pirate flashrom 读固件
- ft2232_spi:type=232H
- GD25Q16 转储
---

## 一句话结论

带外置 SPI NOR Flash（SOIC-8/SOP-8 封装）的便携路由器，可用 SOIC-8 芯片夹不拆焊在线夹住 Flash，按数据手册把 8 个引脚接到 Shikra（FT2232H）或 Bus Pirate 的 SPI 接口，再用 flashrom 整片读出：`flashrom -p ft2232_spi:type=232H -r spidump.bin`（flashrom 报 `Found GigaDevice flash chip "GD25Q16(B)" (2048 kB, SPI)`）；芯片丝印看不清就先用 USB 显微镜读丝印，再按同型芯片数据手册猜相邻引脚定义。

## 原理

- 路由器固件通常放在板载小 8 脚 SPI NOR Flash（原文 GigaDevice `25Q16CS1G` = GD25Q16(B)，2048 kB）里；大芯片是 SoC，第三颗小芯片是 RAM。
- **免拆芯片夹**：SOIC-8/SOP-8 夹直接夹在 Flash 封装两排脚上（拆焊容易把芯片弄坏），跳线引到编程器。芯片 Pin1 看封装上的圆点。
- **引脚定义（8-lead SOP/DIP，俯视）**：1 CS#、2 SO、3 WP#、4 VSS、5 SI、6 SCLK、7 HOLD#、8 VCC。
- **Shikra（Xipiter，FT2232H）SPI 引脚**：header 上 SCK=1、SDI=2、SDO=3、*CS=4、GND=18；原文换算表：chip 1 CS#→*CS(4)、2 SO→SDO(3)、4 VSS→GND(18)、5 SI→SDI(2)、6 SCLK→SCK(1)。
- 接好后 Linux `dmesg | grep tty` 应见 FTDI USB Serial Device（ttyUSB0）；`flashrom -p ft2232_spi:type=232H -r spidump.bin` 即可识别芯片并 Reading flash。
- Bus Pirate 备选：`flashrom -p buspirate_spi:dev=/dev/ttyUSB0,spispeed=1M -c 'GD25Q16(B)' -r cheapo2.bin`；flashrom 警告 Bus Pirate 固件 ≤6.1 不支持 >2MHz SPI，会限速 2MHz，且转储比 Shikra 慢。
- 拿到转储后与厂商官网最新固件做 diff，可看出新版本修补了什么（为挖旧版漏洞服务）。

## 触发条件

- 有目标设备实物、可拆壳；外置 SPI Flash 为 SOP/SOIC-8 等引脚外露封装。
- 有 SOIC-8 夹、跳线、Shikra 或 Bus Pirate（或 CH341A 等 SPI 编程器），Linux 上有 flashrom。
- 芯片型号未知时能拿到相近型号数据手册做引脚对照。

## 利用步骤

1. 开壳定位主板上的 8 脚小芯片（SPI Flash）；用 USB 显微镜/摄像头读不清丝印时按同型芯片查找数据手册。
2. 把 SOIC-8 夹夹到 Flash 上（对 Pin1 圆点）。
3. 按 Shikra SPI 换算表接 5 根线（CS#/SO/SI/SCLK/GND）。
4. `dmesg | grep tty` 确认 ttyUSB0；执行 `flashrom -p ft2232_spi:type=232H -r spidump.bin`。
5. 输出里确认芯片被识别（如 GD25Q16(B)、2048 kB），得到整片 dump。
6. 换 Bus Pirate 时用 `-p buspirate_spi:dev=/dev/ttyUSB0,spispeed=1M -c 'GD25Q16(B)'`（固件 ≤6.1 限速 2MHz、较慢）。

## PoC

```bash
# Shikra (FT2232H) — 自动识别芯片
sudo flashrom -p ft2232_spi:type=232H -r spidump.bin
# Found GigaDevice flash chip "GD25Q16(B)" (2048 kB, SPI) on ft2232_spi.
# Reading flash... done.

# Bus Pirate 备选（固件 <=6.1 限速 2MHz）
sudo flashrom -p buspirate_spi:dev=/dev/ttyUSB0,spispeed=1M -c 'GD25Q16(B)' -r cheapo2.bin
```

## 变体与关联

- 同族硬件转储：[[iot-hardware-canon-dryos-firmware-flash-dump-ncfw-deobfuscate]]（SOP8 夹 + CH341A + flashrom）、[[iot-hardware-stm32-firmware-extraction-uart-flash-swd-rdp]]（芯片夹读外部 Flash、SOP8 引脚定义）。
- 逻辑分析仪读 SPI：[[iot-hardware-saleae-spi-four-channel-ascii-flag-decode]]。
- 工具对比：Bus Pirate v3.6 比 v4 稳妥；Shikra 与 Bus Pirate 互为交叉验证。
- 芯片未知：按同型号/相近型号数据手册猜引脚（WP#/HOLD# 常需上拉或按数据手册处理）。

## 检测与防御

- 厂商侧：固件加密/签名、Flash 读保护位、SoC 内置 flash 或封胶、禁用调试接口——增加硬件转储成本。
- 评估侧：仅限授权设备；转储前确认芯片引脚，避免短路/损坏。
