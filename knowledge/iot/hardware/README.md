# 硬件

## 这层是什么

UART/JTAG/SPI、侧信道与故障注入。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [BES2300 智能音响固件提取：UART ROM Bootloader BE 协议 dump Flash](iot-hardware-bes2300-rom-bootloader-uart-dump.md) | verified | high | 2026-11-06 |
| [BMC 存储口令离线解密：UserEncPswd.ini 的 EncryptedPswd 为 Blowfish-ECB 密文，密钥 megarac 明文存于 /conf/pwdEncKey，固件到手即可还原全部本地账号明文](iot-hardware-bmc-userencpswd-blowfish-ecb-hardcoded-key-decrypt.md) | verified | high | 2026-11-21 |
| [CC1310 会议胸牌的 JTAG 片上调试与分段 dump：数据手册 RGZ 引脚（TMS 24 / TCK 25 / TDO 26 / TDI 27）→ 万用表找板上引出点 → FT2232H + OpenOCD（telnet 4444 halt）→ arm-none-eabi-gdb target remote :3333 → dump flash/BootROM/SRAM → IDA 按段重定位](iot-hardware-cc1310-jtag-openocd-gdb-memory-dump-ida.md) | verified | medium | 2026-12-22 |
| [IoT 设备自动挂载 USB 大容量存储的属性命令注入：磁盘标签/iManufacturer/iProduct 拼入 system()，$IFS 绕过空格斜杠过滤以 root 执行](iot-hardware-usb-mass-storage-attribute-command-injection.md) | verified | high | 2026-12-14 |
| [M1 卡 dump 二进制编辑：修复文件头魔数并按小端改写金额字段（0x2710→0x4E20）刷出 200.00 余额](iot-hardware-mifare-dump-header-balance-edit.md) | verified | medium | 2026-11-14 |
| [M1 卡密钥爆破与扇区数据差分解析：识别余额/消费/时间/校验字段（写入受写密钥限制）](iot-hardware-mifare-key-crack-sector-field-diff.md) | verified | medium | 2026-11-18 |
| [nRF51 读保护（APPROTECT）绕过：SWD 单步执行固件内 LDR Rx,[Rx] 寄存器间接取数，经 CPU 核完整 dump 受保护 Flash](iot-hardware-nrf51-swd-readback-protection-ldr-gadget-dump.md) | verified | high | 2026-11-20 |
| [Proxmark3 USB 流量解析：按 PM3a/PM3b 帧格式提取 mf_readblock，按 blockno 还原 M1 卡 64 块数据取 flag](iot-hardware-proxmark3-usb-pcap-mifare-block-recovery.md) | verified | high | 2026-11-07 |
| [Saleae Logic I2C 解码 24C EEPROM 读写时序：SDA/SCL 通道 + 8-bit 地址显示，Setup Write(0xA0) 后首字节为存储地址、Setup Read(0xA1) 返回数据，逐段拼 ASCII](iot-hardware-saleae-i2c-24c-eeprom-read-decode.md) | verified | high | 2026-12-16 |
| [Saleae Logic 分析 .sal 抓包：Async Serial 解码 UART 115200 8N1 还原设备文本](iot-hardware-saleae-logic-uart-decode.md) | verified | high | 2026-11-07 |
| [Saleae Logic 四通道 SPI 解码抓 flag：MOSI/MISO/Clock/Enable 映射 + MSB First/8 bit/CPOL/CPHA，最后按波形改 Enable 极性后把字节转 ASCII](iot-hardware-saleae-spi-four-channel-ascii-flag-decode.md) | verified | high | 2026-12-16 |
| [Saleae Logic 解析 I2C 键盘：CardKB 地址 0x5F，过滤空报告按字节还原输入密码](iot-hardware-saleae-i2c-cardkb-keyboard-decode.md) | verified | high | 2026-11-07 |
| [Saleae Logic 解析 SPI 电子墨水屏：Inky pHAT 2.13 寸，按 0x24/0x26 RAM 命令重建 buf_a/buf_b 渲染图像](iot-hardware-saleae-spi-inky-phat-epaper-frame.md) | verified | high | 2026-11-07 |
| [SLE4428 逻辑加密 IC 卡三字节命令帧解码：写错误计数器控制字 01001111、10110011 校验口令，再按 0x80–0x8F 地址的写/擦除命令还原口令与存储区数据](iot-hardware-sle4428-logic-card-command-frame-password-recovery.md) | verified | high | 2026-12-21 |
| [STM32 固件提取三条路径：UART 引脚定位、外部 Flash 芯片夹读取与 SWD/JTAG 调试接口（含 RDP 读保护分级）](iot-hardware-stm32-firmware-extraction-uart-flash-swd-rdp.md) | verified | medium | 2026-11-11 |
| [Tapo TC60 摄像头硬件入口：定位 Ingenic T31 UART 焊盘 + 逻辑分析仪确认，U-Boot 中断后 setenv bootargs init=/bin/sh 进入 root shell，再用 SD 卡转储固件/配置分区](iot-hardware-tapo-tc60-uart-uboot-init-sh-root-shell-sd-dump.md) | verified | high | 2026-11-13 |
| [Tapo 摄像头配置分区离线解密：型号/固件版本字符串经 Java 风格 hash（h=31h+c mod 0x7fffffff）得 4cfdad81，作 DES-ECB 密钥用 openssl 解密 uc_conf](iot-hardware-tapo-config-des-ecb-model-version-hash-key.md) | verified | high | 2026-11-13 |
| [Titan M UART 控制台接入：fastboot oem citadel suzyq on + SuzyQable，或焊接主板 RX/TX 引脚获得芯片崩溃后仍存活的调试 shell](iot-hardware-titan-m-uart-console-suzyq-solder-pin.md) | verified | high | 2026-11-14 |
| [VHDL 硬件后门识别：固定 16 位 pattern 触发后直接输出密钥](iot-hardware-vhdl-backdoor-pattern-key-output.md) | verified | high | 2026-11-07 |
| [ZKTeco 生物识别终端 eMMC 拆读取固件：binwalk 定位 rootfs，/etc/shadow 破解 SSH 账号](iot-hardware-zkteco-emmc-dump-binwalk-shadow-ssh.md) | verified | high | 2026-11-08 |
| [佳能打印机 DryOS 固件获取与分析：SPI Flash 夹取转储、官方更新包提取 NCFW/NCA 与反混淆加载](iot-hardware-canon-dryos-firmware-flash-dump-ncfw-deobfuscate.md) | verified | high | 2026-11-14 |
| [便携路由器 SPI NOR Flash 免拆在线转储：SOIC-8 夹 + Shikra(FT2232H)/Bus Pirate + flashrom，芯片丝印看不清时按同型数据手册猜引脚](iot-hardware-router-spi-nor-flash-soic-clip-shikra-buspirate-flashrom-dump.md) | verified | high | 2026-12-18 |
| [光波配网光学侧信道：光敏电阻 + Arduino 采集屏幕黑白闪烁脉宽（长亮=1、短亮=0、黑为分隔），解码出 Wi-Fi SSID/密码与 app IP/端口](iot-hardware-optical-provisioning-screen-blink-photoresistor-arduino-pulse-decode.md) | verified | high | 2026-12-22 |
| [安全 USB 盘 PIN 重试锁定策略未生效：声称 20 次失败重置，实测可无限尝试](iot-hardware-usb-pin-retry-lockout-bypass.md) | verified | high | 2026-11-11 |
| [嵌入式数字密码锁 I2C 嗅探：MCU 校验时向 EEPROM 明文取回密码，挂接 SCL/SDA 用 I2C sniffer 直接抓到明文口令](iot-hardware-i2c-sniffer-eeprom-plaintext-password-capture.md) | verified | medium | 2026-12-22 |
| [嵌入式解谜设备的进度篡改：flash 0xe000 状态区（0xe2 字节）运行时载入 SRAM 0x20001060，把偏移 0x14 的关卡计数改成 9 后经「ID 设置」触发 update_flash 写回 0xe014 即通关](iot-hardware-cc1310-badge-sram-level-counter-patch-flash-writeback.md) | verified | medium | 2026-12-22 |
| [硬件加密 USB 盘固件完整性仅 CRC-16：SPI 固件改码重算校验并读出 AES 密钥缓冲](iot-hardware-spi-firmware-crc16-patch-aes-key-extract.md) | verified | medium | 2026-11-11 |
| [硬件加密 USB 盘离线破解：认证 magic 块 + hash32shift2002 密钥派生枚举数字密码](iot-hardware-usb-encrypted-drive-offline-passcode-crack.md) | verified | high | 2026-11-11 |
| [逻辑分析仪解自定义同步串行协议：CLK 高电平期间数据下降沿起始、LSB-first 读 3 字节帧，0x33 口令校验命令的地址 01/02/03 三个数据字节拼出口令](iot-hardware-logic-analyzer-custom-sync-data-frame-password.md) | verified | high | 2026-12-21 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
