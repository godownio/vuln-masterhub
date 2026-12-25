---
id: iot-hardware-saleae-spi-four-channel-ascii-flag-decode
title: Saleae Logic 四通道 SPI 解码抓 flag：MOSI/MISO/Clock/Enable 映射 + MSB First/8 bit/CPOL/CPHA，最后按波形改 Enable 极性后把字节转 ASCII
type: scenario
domain: iot
path: iot/hardware
technique: saleae-spi-four-channel-ascii-protocol-decode
tags:
- iot
- hardware
- saleae
- logic-analyzer
- spi
- protocol-decode
- ascii
- ctf
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1330
  verified_at: '2026-12-16T19:58:25+08:00'
  notes: 已对照原文 saleae 与 usbasp 两节及截图核对：四通道 SPI 映射（第一组 MOSI=Channel 2/MISO=Channel 1/Clock=Channel 0/Enable=Channel 3、Enable Active Low；第二组 MOSI=Channel 0/MISO=Channel 1/Clock=Channel 2/Enable=Channel 3、Enable Active High）、MSB First/8 Bits/CPOL=0/CPHA=0、usbasp 需改最后一条 Enable 极性、解码后转 ASCII。核对后修正了 PoC 说明中两组 MOSI 样例数值的误记：第一组为字符 f/l/a/g/{（0x66/0x6C/0x61/0x67/0x7B），第二组为 97,103,123,56,53,98,...。无 sources/source_url，domain 与 path 首段一致，未含赛事/题目名；无版本声明。
url: /docs/iot/hardware/iot-hardware-saleae-spi-four-channel-ascii-flag-decode/
draft: false
kb_aliases:
- Saleae SPI 解码
- 逻辑分析仪 SPI 抓包
- 四通道 SPI 分析器
- Enable line Active Low
- SPI CPOL CPHA 设置
- MSB First 8 bit 解码
- 逻辑分析仪提取 ASCII flag
---

## 一句话结论

抓到 `.sal`/逻辑分析仪波形且目标是四线 SPI 时，在 Saleae Logic 的 SPI 分析器里把 MOSI/MISO/Clock/Enable 四通道按接线映射好，设 MSB First、8 Bits per Transfer、CPOL/CPHA（常见 CPOL=0、CPHA=0），并特别检查最后一栏 Enable line 的有效电平（Active High/Low，原文提示这一项要按抓包修改）；解码表中 MOSI 列的字节按 ASCII 拼接就是 flag。

## 原理

- **SPI 四线**：MOSI（主机输出从机输入）、MISO（从机输出主机输入）、Clock（SCLK）、Enable（片选/CS，低或高有效均可由从机定义）。SPI 是同步串行协议：主设在 SCLK 的某个边沿按 CPOL（空闲电平）与 CPHA（第一个还是第二个边沿采样）对 MOSI/MISO 采样，每 8 个时钟拼成一个字节；Enable 的有效电平决定一帧数据从哪里开始/结束。
- **Saleae SPI 分析器参数**：`MOSI / MISO / Clock / Enable` 四个通道下拉框对应实际接入的通道号；`Significant Bit` 选 Most Significant Bit First（标准），`Bits per Transfer` 选 8 Bits，`Clock State` 选 Clock is Low when inactive（CPOL=0）或 High（CPOL=1），`Clock Phase` 选 Data is Valid on Clock Leading Edge（CPHA=0）或 Trailing Edge（CPHA=1），`Enable Line` 选 Active Low 或 Active High。
- **为什么最后一栏（Enable 极性）决定成败**：若 Enable 极性选反，分析器会把帧边界取错，输出的字节要么错位（把相邻字节的位拼错/丢位），要么看似合理但转 ASCII 全是乱码。原文在第二个抓包里就是靠修改 Analyzer Settings 最后一条 Enable line（两组截图分别出现 Active High 与 Active Low）后，MOSI 列再转 ASCII 才得到完整 flag。
- **通道号不是固定的**：原文两组抓包一组是 MOSI=Channel 0、MISO=Channel 1、Clock=Channel 2、Enable=Channel 3，另一组是 MOSI=Channel 2、MISO=Channel 1、Clock=Channel 0、Enable=Channel 3；以实际接线/波形为准（时钟通常是规则方波，MOSI 是随数据变化的线）。
- **可取的数据列**：解码后重点是 MOSI 列（主机下发给从机的字节），跳过 MISO 的 0；把可打印 ASCII 范围（0x09/0x20–0x7e）字节按顺序拼接即可读到 flag 格式字符串。

## 触发条件

- 有 Saleae Logic 2 的 `.sal` 抓包或可导入的逻辑分析仪波形文件，包含 SPI 对话。
- 采样率足够（时钟频率明显低于采样率；能看清 Clock 与 Enable 跳变）。
- 知道或能从波形推断四线通道映射与从机的 Enable 极性；抓包期间设备发送/显示的数据中含有 flag 的 ASCII 文本。
- 有 Saleae Logic 2 或等价的 SPI 协议解码工具（也可手工按 CPOL/CPHA 采样）。

## 利用步骤

1. 用 Saleae Logic 打开 `.sal`，数出参与 SPI 的 4 个通道，观察 Clock 是否为规则方波、Enable 在哪条线上。
2. 添加 SPI 分析器（Analyzers → SPI），按下图/接线填写：MOSI、MISO、Clock、Enable 通道。
3. 先按标准设置：Most Significant Bit First (Standard)、8 Bits per Transfer (Standard)、Clock is Low when inactive (CPOL=0)、Data is Valid on Clock Leading Edge (CPHA=0)。
4. 检查最后一栏 Enable line：若解码表为空/帧切错/ASCII 乱码，改为另一极性（Active Low ↔ Active High）再观察；原文提示这一项是第二个抓包的关键。
5. 打开协议结果表/导出 CSV，读取 MOSI 列字节序列，转为 ASCII 拼接；若出现多余 0x00/0xff 或错位字节，复核通道映射与 CPOL/CPHA。
6. 取到 flag 后按题目格式核对；若只有一段，可结合 MISO/后续帧继续拼。

## PoC

Saleae SPI 分析器设置（原文两组抓包的参数格式，通道号按实际改）：

```text
MOSI: 0 - 'Channel 0'
MISO: 1 - 'Channel 1'
Clock: 2 - 'Channel 2'
Enable: 3 - 'Channel 3'
Significant Bit: Most Significant Bit First (Standard)
Bits per Transfer: 8 Bits per Transfer (Standard)
Clock State: Clock is Low when inactive (CPOL = 0)
Clock Phase: Data is Valid on Clock Leading Edge (CPHA = 0)
Enable Line: Active Low（或按波形改为 Active High）
```

把导出的 MOSI 字节转 ASCII（示意）：

```python
# rows 来自 Saleae SPI 协议结果导出（MOSI 列）
data = bytes(b for b in mosi_bytes if 0x20 <= b <= 0x7e)
print(data.decode('ascii'))
```

说明：原文第一组（saleae，MOSI=Channel 2、Enable line Active Low）的解码表以字符显示 `f (0x66), l (0x6C), a (0x61), g (0x67), { (0x7B), ...`；第二组（usbasp，MOSI=Channel 0、Enable line Active High）以数值显示 `97, 103, 123, 56, 53, 98, ...`（即 ASCII `a g { 8 5 b ...`），转 ASCII 后得到 flag。实际内容以目标抓包为准，本卡只给参数与提取方法。

## 变体与关联

- 不同设备：SPI Flash、e-paper、传感器、USBasp 编程器等，SPI 分析器参数相同；有的设备无 Enable/只用作 CS，仍可按波形接线。e-paper 需再用 DC 线分命令/数据，见 [[iot-hardware-saleae-spi-inky-phat-epaper-frame]]。
- 协议变体：CPOL=1/CPHA=1（空闲高、第二边沿采样）、LSB First、16 bit/transfer；先确认从机数据手册。
- 通道反接：MOSI/MISO 互换会得到全 0 或镜像；Clock 与 Enable 互换会无解码输出。
- 关联：[[iot-hardware-saleae-logic-uart-decode]]（UART 异步串口解码）、[[iot-hardware-saleae-i2c-cardkb-keyboard-decode]] 与 [[iot-hardware-saleae-i2c-24c-eeprom-read-decode]]（I2C 解码）。
- 边界：采样率不足、波形噪声大、未抓 Enable 通道时可能无法稳定分帧；此时可只保留 Clock 与 MOSI 手工按边沿取位。

## 检测与防御

- 该场景是抓包/取证型技巧；真实产品中 SPI 明文总线可被逻辑分析仪直接读取，敏感数据（口令、密钥、flag）不应长期经外部可接触的 SPI 传输或显示。
- 硬件侧物理防护：Bus 加保护/封装、限制调试排针/测试点暴露、对关键外设使用加密或安全芯片。
- 开发侧：不要在未防护的 SPI 屏/EEPROM 上明文传输凭证；必要时对总线数据加密并做访问控制。
