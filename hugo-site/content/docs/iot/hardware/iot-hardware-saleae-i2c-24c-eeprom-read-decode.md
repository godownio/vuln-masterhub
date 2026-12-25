---
id: iot-hardware-saleae-i2c-24c-eeprom-read-decode
title: Saleae Logic I2C 解码 24C EEPROM 读写时序：SDA/SCL 通道 + 8-bit 地址显示，Setup Write(0xA0) 后首字节为存储地址、Setup Read(0xA1) 返回数据，逐段拼 ASCII
type: scenario
domain: iot
path: iot/hardware
technique: saleae-i2c-24c-eeprom-address-read-decode
tags:
- iot
- hardware
- saleae
- logic-analyzer
- i2c
- eeprom
- 24c
- protocol-decode
- ctf
cve: []
severity: info
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1330
  verified_at: '2026-12-16T19:58:36+08:00'
  notes: 已对照原文 24c 节与截图核对：SDA=Channel 0/SCL=Channel 1、Address Display 8-bit read/write bit included、Setup Write ['160'](0xA0) 后首字节为 24C 存储首地址、Setup Read ['161'](0xA1) 后数据字节 f/i/a/g…、查 24C 文档的说明及 ord(' ')=32、'0'、ord('\t')=9 等均一致。dedup 复核：与 iot-hardware-saleae-i2c-cardkb-keyboard-decode 虽同为 Saleae I2C 解码，但设备（24C EEPROM vs CardKB 键盘）、地址（0xA0/0xA1 vs 0x5F）、帧语义（存储地址字节 vs 键码）与触发/PoC 均不同，非同一条链，保留合理。无 sources/source_url，domain 与 path 首段一致，未含赛事/题目名；无版本声明。
url: /docs/iot/hardware/iot-hardware-saleae-i2c-24c-eeprom-read-decode/
draft: false
kb_aliases:
- 24C EEPROM I2C 解码
- Saleae I2C 24C
- Setup Write 160 161
- I2C 存储地址字节
- 24C 读写时序解析
- I2C EEPROM flag
---

## 一句话结论

两通道 I2C 抓包（SDA/SCL）用 Saleae Logic 的 I2C 分析器解码时，把 Address Display 设为 8-bit（含读写位）：`Setup Write to ['160']`（0xA0）后紧跟的那个字节是 24C EEPROM 的存储单元首地址，`Setup Read to ['161']`（0xA1）后 ACK 的字节才是读出的数据；按此规则区分各段地址/数据字节并转 ASCII，即可还原写入或读出的 flag。

## 原理

- **I2C 帧结构**：START（SCL 高时 SDA 下降）→ 地址帧（7 位从机地址 + 1 位 R/W，Saleae 以 8-bit 含读写位显示：写为 0xA0=160、读为 0xA1=161）→ ACK → 一个或多个数据字节（每字节 8 位 + ACK）→ STOP（SCL 高时 SDA 上升）或重复 START。SCL 是时钟线，SDA 是数据线；分析器依 SCL/SDA 采样。
- **24C 系列 EEPROM 协议**：写操作 = `START + 设备地址(W) + 存储单元地址(字地址) + 数据... + STOP`；随机读 = `START + 设备地址(W) + 存储单元地址 + 重复 START + 设备地址(R) + 读出数据... + STOP`。因此“Setup Write 后的第一个字节是写入的存储首地址”来自 24C 数据手册，而不是数据本身；原文明确说需查 24C 文档才能区分这个地址字节和真正数据。
- **解码表的读法**（原文截图）：`Setup Write to ['160'] + ACK`、`'0' + ACK`、`Setup Read to ['161'] + ACK`、`f + ACK`、`i + ACK`、`a + ACK`、`g + ACK`… 即先向 0xA0 写存储地址（该段首字节），随后从 0xA1 读回 EEPROM 中的数据字符。遇到多段（不同存储地址起始）时，每段都要先看 Setup Write 后的地址字节，再从 Setup Read 后的数据字节取字符。
- **地址显示格式**：若 Address Display 选成 7-bit（不含读写位），地址会显示 0x50/0x51 而非 160/161；原文使用 8-bit、read/write bit included，所以看到 160/161。两者可互相换算（0xA0>>1 = 0x50），但解析脚本要按实际显示格式处理。
- **原始字节到 flag**：数据字节为 ASCII；原文还提到按字节值解读 `' '`（32）、`'0'`（48）、`'\t'`（9）等（地址/数据中的分隔或写入字符）。把各段有效数据字节转字符后按 EEPROM 存储地址顺序拼接即 flag。

## 触发条件

- Saleae Logic 2 的 `.sal` 抓包（或可导入波形）包含 24C EEPROM 的 I2C 读写；有 SDA/SCL 两通道且采样率足够。
- 知道 24C 的 7 位设备地址（常见 0x50，8-bit 写=0xA0/读=0xA1）。
- 抓包期间 EEPROM 被写入 flag 或被读出 flag；或能从波形中恢复写入的数据序列。
- 可使用 Saleae I2C 分析器或手工按 I2C 帧解析。

## 利用步骤

1. 用 Saleae Logic 打开抓包，确认两通道：SDA 与 SCL（无法确定时看波形：恒定方波为 SCL）。
2. 添加 I2C 分析器：SDA=Channel 0、SCL=Channel 1（按实际），Address Display 选 `8-bit, read/write bit included [default]`。
3. 在 Decoded Protocols 里逐段读：`Setup Write to ['160']` 后第一个数据字节是该段 EEPROM 存储首地址（原文用查 24C 文档得知）；`Setup Read to ['161']` 之后 ACK 的数据字节是读出的内容（例如 f、i、a、g…）。
4. 如果抓的是写入序列：多数段是设备地址(0xA0)+存储地址+data，按 data 字节顺序转 ASCII 并拼接。如果是读出序列：取 0xA1 后的数据字节。
5. 对每段重复，或按重复 START 判断读写切换；把字节转 ASCII，去掉 ACK/地址字节，得到 flag。
6. 若显示地址不是 160/161，检查 Address Display 是否选成 7-bit，或改用 7-bit 解析（0x50/0x51）。

## PoC

Saleae I2C 分析器设置：

```text
SDA: 0 - 'Channel 0'
SCL: 1 - 'Channel 1'
Address Display: 8-bit, read/write bit included [default]
```

按解码表提取（示意，字段名以 Saleae CSV 导出为准）：

```python
# 每条事务：start 记录 addr；addr==0xA0 后第一个数据字节是 24C 存储地址；addr==0xA1 后的数据字节是 EEPROM 数据
# 依据原文截图的 Decoded Protocols 序列：
# Setup Write to ['160'] + ACK, '0' + ACK, Setup Read to ['161'] + ACK, f + ACK, i + ACK, a + ACK, g + ACK ...
segments = []
for txn in transactions:
    if txn.addr == 0xA0:
        mem_addr = txn.data[0]      # 24C 存储首地址（不是 flag 数据）
        payload = txn.data[1:]      # 若写操作，后续字节为写入数据
    elif txn.addr == 0xA1:
        payload = txn.data          # 读操作，全部是 EEPROM 数据
    segments.append((mem_addr, payload))

flag = b''.join(p for _, p in sorted(segments, key=lambda x: x[0]))
print(flag.decode('ascii', errors='ignore'))
```

说明：原文截图中的解码序列含 `'0'`、`f`、`i`、`a`、`g` 等字节；按 24C 协议把 Write 后首字节当存储地址即可正确分段，不能把地址字节混进 flag。

## 变体与关联

- 24C 写/读方向变体：抓包可能只有写（程序写入 flag）或只有随机读（程序读 flag 显示），解析时按 r/w 位与 Setup Read/Write 选择数据字节。
- 地址字节变体：地址高/低字节或页内偏移（不同容量 24C 的 word address 长度不同）；大容量可用两字节地址。
- 7-bit/8-bit 地址显示变体：Address Display 改 7-bit 时地址显示 0x50/0x51，脚本按 `addr << 1` 对齐。
- 关联：[[iot-hardware-saleae-i2c-cardkb-keyboard-decode]]（I2C 键盘，按 0x5F 地址过滤取键码）、[[iot-hardware-saleae-spi-four-channel-ascii-flag-decode]]（SPI 四线解码）、[[iot-hardware-saleae-logic-uart-decode]]。
- 边界：采样率过低导致 ACK/重复 START 漏采、地址与数据位错位；可提高采样或按波形手动核对。

## 检测与防御

- 该场景是抓包/取证型技巧；真实设备中 EEPROM 明文存储的 flag/口令可被逻辑分析仪直接读取。
- 防护：敏感数据加密后写入 EEPROM，或存入安全芯片；对暴露的 I2C 测试点/排针做物理防护或封装内埋。
- 检测/开发：不要在 I2C 总线上明文传输密钥/凭证；量产固件关闭调试接口，避免可供抓包的总线引出。
