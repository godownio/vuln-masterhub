---
id: ctf-misc-disturbed-signal-checksum-crc16-ccitt-false-recover
title: 抓包数据校验位被干扰：按芯片型号 FXTH871x7 线索在 GitHub 找同款 TPMS 开源抓包仓库确认校验为 CRC16_CCITT，用 CRC-16/CCITT-FALSE 对数据段补全校验（注意小端字节序）
type: scenario
domain: ctf
path: ctf/misc
technique: disturbed-signal-crc16-ccitt-false-recover
tags:
- ctf
- misc
- crc16
- ccitt
- crc
- signal
- recovery
- checksum
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1404
  verified_at: '2026-12-20T03:47:46+08:00'
  notes: 已对照原文及图片核对（FXTH871x7 抓包表 CRC16_CCITT、CRC-16/CCITT-FALSE 参数与结果 3F13、高低位提示）；未实测
url: /docs/ctf/misc/ctf-misc-disturbed-signal-checksum-crc16-ccitt-false-recover/
draft: false
kb_aliases:
- 校验位恢复
- CRC16-CCITT-FALSE
- CRC16_CCITT
- FXTH871x7
- TPMS 信号
- 补全 CRC
- 信号数据校验还原
- CRC 参数确认
---

## 一句话结论

题面给一份受干扰的信号数据（十六进制 8 字节）与提示芯片型号 FXTH871x7，说明只有校验部分被干扰、要据剩余信号还原全部数据：在 GitHub 搜芯片型号找到同款 TPMS 胎压抓包的开源仓库（文件表里标注 `CRC16_CCITT`），再用 **CRC-16/CCITT-FALSE**（width 16、poly 0x1021、init 0xFFFF、xorout 0x0000、不反转）对数据段计算得 0x3F13，并按**小端**字节序把 `13 3f` 拼到数据后即得完整十六进制串。

## 原理

- 报文的校验字段是数据段的确定性函数，损坏后可重算；难点是确定**校验模型**（CRC 位宽、多项式、init、xorout、反转）与**字节序**。
- 模型线索来自芯片/设备：hint 给 `FXTH871x7`（NXP 胎压监测 TPMS 芯片）；GitHub 搜该型号能找到同款抓包/工具仓库，其设备表里注明该设备的校验为 `CRC16_CCITT`。
- CRC16_CCITT 常见为 CCITT-FALSE：poly 0x1021、init 0xFFFF、xorout 0x0000、refin/refout=false；用在线 CRC 计算器或脚本对数据段计算得 0x3F13。
- 字节序坑：计算器显示 3F13（高位在左低位在右），拼到报文时按小端写 `13 3f`（原文计算器红字提示注意高低位顺序）。

## 触发条件

- 收到信号/协议数据，校验位缺失或受扰，数据段完好；或需校验既有 CRC 模型。
- 题面/协议有芯片型号、设备名等可用于检索的线索。
- 能联网检索开源仓库或本地有 CRC 计算器/脚本。

## 利用步骤

1. 记录数据段 hex 与提示芯片型号（原文 FXTH871x7）。
2. GitHub 搜型号关键词，找 TPMS 相关仓库/文件列表（如 `LeftUp_TPMS.cfile` 等抓包名），确认其校验标注为 `CRC16_CCITT`。
3. 在 CRC 计算器选 **CRC-16/CCITT-FALSE**（width=16、poly=1021、init=FFFF、xorout=0000、输入/输出不反转），填入数据段，得到 0x3F13。
4. 按小端把 `13 3f` 拼在数据段后（注意别按大端写 3f13）。
5. 拼出的完整 hex 即答案（原文要求十六进制）。

## PoC

```python
import binascii
data = bytes.fromhex("<8字节数据段>")
crc = binascii.crc_hqx(data, 0xFFFF)      # CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, xorout 0, 无反转
full = data + crc.to_bytes(2, "little")   # 小端：原文结果 0x3F13 -> 追加 13 3f
print(full.hex())
```

```text
在线计算器设置（原文截图）：CRC-16/CCITT-FALSE  x16+x12+x5+1
宽度 16 | 多项式 1021 | 初始值 FFFF | 结果异或值 0000 | REFIN/REFOUT 均不勾选
```

## 变体与关联

- 关联：[[ctf-misc-crc32-four-byte-preimage-gf2-linear]]（CRC32 原像）、[[ctf-reverse-telink-tc32-crc-aes-qr]]（CRC-CCITT 约束恢复 AES key）、[[ctf-forensics-plc-firmware-container-nwlp-crc-slot-adjudication]]（校验槽裁决）、[[iot-hardware-spi-firmware-crc16-patch-aes-key-extract]]（CRC16 补丁）。
- 变体：同类算法还有 XMODEM（init 0x0000）、KERMIT（refin/refout=true）、AUG-CCITT 等，参数不同结果不同——用已知完整样本反推/比对；CRC8/CRC32 同理；有多个候选帧时可全算一遍匹配。
- 线索渠道：GitHub 搜芯片型号/设备名/文件名（抓包文件扩展名 .cfile/.cs8 等）、芯片 datasheet、开源 SDR 工具（如 rtl_433/URH）设备定义。
- 边界：若数据段本身也被干扰则无从重算；若只给部分位/多帧需按协议重组；字节序错误会得到「看着像但不对」的结果。

## 检测与防御

- 检测（防御视角）：对协议/射频报文重算校验，发现校验不符的异常帧（干扰或伪造）。
- 防御：CRC 仅检错不防篡改，攻击者可重算——关键协议应加消息认证码（MAC/CMAC）或滚动码/加密；校验字段与数据段一起受完整性保护。
