---
id: ctf-forensics-modbus-register-ascii-md5-pcap-repair
title: Modbus 流量题：修复被篡改的 pcap 文件头尾，按功能码 3 逐帧取寄存器值转 ASCII 拼串解 MD5
type: scenario
domain: ctf
path: ctf/forensics
technique: modbus-register-ascii-md5-pcap-repair
tags:
- ctf
- forensics
- modbus
- ics
- pcap
- file-repair
- md5
- traffic-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1253
  verified_at: '2026-12-14T14:22:11+08:00'
  notes: 已对照原文核对；头尾各删 3 字节修复与原文一致，寄存器逐帧取值、MD5 拼接及重传重复段 d7a 删除说明与原文一致
url: /docs/ctf/forensics/ctf-forensics-modbus-register-ascii-md5-pcap-repair/
draft: false
kb_aliases:
- pcap 文件头尾篡改修复
- 010 Editor 修 pcap
- Modbus 寄存器值转 ASCII
- 功能码 3 逐帧取数
- 工控流量 MD5 拼 flag
- MIME_FILE 异常封装
---

## 一句话结论

工控流量题拿到打不开的 pcap 先查文件头：pcap/pcapng 魔数被改或在头尾插入垃圾字节时，Wireshark 会把整个文件识别成 `MIME_FILE` 等错误封装，对比正常 pcap 后删掉文件头 3 字节、尾 3 字节即可恢复；随后按功能码 3（读保持寄存器）响应逐帧提取同一寄存器的值，把每个 16 位寄存器当 ASCII 码转字符，得到若干 MD5 串，破解并拼接（注意重传造成的重复字符段需删除）即得完整内容。

## 原理

- **pcap 文件结构**：pcap 以魔数 `d4 c3 b2 a1`（或反序 `a1 b2 c3 d4`）开头，pcapng 以块类型 `0a 0d 0d 0a` 开头；解析器按魔数决定封装类型。在文件头前插入或删除字节，会让 Wireshark 把首字节误判成其他封装（原文显示为 `MIME_FILE`，帧长度巨大且数据是乱码）。
- **修复**：用 010 Editor/hexdump 对比正常 pcap 与故障文件，定位被改动的头尾；原文删除文件头 3 字节、尾 3 字节后即可正常解析。本质是把魔数/块头恢复到解析器期望的偏移。
- **Modbus/TCP 帧**：MBAP 头 7 字节（事务号 2 + 协议号 2 + 长度 2 + 单元号 1）+ 功能码 1 字节 + 数据。功能码 3 是读保持寄存器响应，PDU 为“字节数 1 + 寄存器数据 N”，每个寄存器 2 字节。
- **寄存器即字符**：出题人把字符串按字符拆进同一寄存器（原文为寄存器 1）的连续响应帧，每帧一个 16 位值（低字节有效，如 `0x39`='9'、`0x65`='e'）；按抓包顺序取值并转字符即得十六进制字符串。
- **MD5 与重传**：字符串长度为 32 的十六进制串即 MD5，可直接查库/破解；若某串长度不是 32 的倍数或出现重复片段，说明流量里有重传/重复帧（原文首串在第 19–24 位置重复，删掉多余的 `d7a` 后还原为合法 MD5）。
- **为什么先统计功能码**：一个 pcap 里可能混有多种协议和功能码；先按 `modbus.func_code` 计数锁定占主导的功能码（原文只有功能码 3，共 274 条），再定向提取。

## 触发条件

- 题目给出工控/Modbus pcap，且文件无法正常打开或显示为错误封装（文件头尾被篡改）。
- 流量中存在 Modbus/TCP 功能码 3（或 4）响应，寄存器值落在可打印 ASCII 范围且逐帧变化。
- 提取出的字符串符合 MD5 特征（32 位十六进制）或有可破解线索。

## 利用步骤

1. 用 010 Editor/hexdump 查看故障 pcap 头尾，与正常 pcap（`d4 c3 b2 a1` / `0a 0d 0d 0a`）对比。
2. 删除文件头 3 字节、尾 3 字节（按原文实测值），重新用 Wireshark 打开确认可解析。
3. 过滤 `modbus`，导出分组；用 pyshark 脚本按 `func_code` 统计，锁定功能码 3。
4. 按帧顺序提取目标寄存器的值，逐个转 ASCII 字符拼接。
5. 对得到的十六进制串按 MD5 破解；若长度异常/有重复片段，先删掉重传造成的多余字符再解。
6. 拼接各段明文得到完整内容。

## PoC

原文功能码统计脚本（pyshark）：

```python
import pyshark

captures = pyshark.FileCapture("modbus-ics.pcapng")
modbus_func_code = {}
for c in captures:
    for modbus in c:
        if modbus.layer_name == "modbus":
            if hasattr(modbus, "func_code"):
                t = modbus.func_code
                modbus_func_code[t] = modbus_func_code.get(t, 0) + 1
print(modbus_func_code)
# 输出示例：{'3': 274}，只有读保持寄存器
```

寄存器值转字符串（原文做法）：

```python
data = (0x39, 0x65, 0x32, 0x33, 0x32, 0x61, 0x62, 0x39, 0x65, 0x30,
        0x63, 0x32, 0x65, 0x31, 0x37, 0x33, 0x35, 0x39, 0x64, 0x37,
        0x61, 0x64, 0x37, 0x61, 0x64, 0x65, 0x61, 0x30, 0x61, 0x33,
        0x30, 0x37, 0x31, 0x38, 0x65)
s = ''.join(chr(i) for i in data)
# 长度 35 不是 32：第 19-24 位存在重复片段，删除多余的 d7a 后为 32 位 MD5
```

## 变体与关联

- 同为功能码 3 响应，按文件头拼接重建 PDF 的变体见 [[ctf-forensics-modbus-read-register-pdf-carve-password-hidden-text]]；写寄存器异常值与 IEEE754 见 [[ctf-forensics-modbus-write-register-ieee754-abnormal-value]]。
- 变体：功能码 4（读输入寄存器）、16（写多个寄存器）也可承载字符流；值可能是 16 位整数（需 `>H` 解码）而非单字节 ASCII。
- pcap 头修复是通用技巧：pcapng 块结构、TCP 流前置垃圾字节、magic 字节替换均可按同样思路对比修复。
- 关联：[[ctf-forensics-pcap-http-order-vm-opcode-reconstruction]]（pcap 载荷按序重建数据）。

## 检测与防御

- 这是 CTF 取证题的解法；对工控运营的启示是：Modbus 读寄存器流量可被用来隐蔽传输任意字符串/文件，监控需覆盖寄存器值序列的熵与编码特征。
- 检测：对同一寄存器地址的连续读响应做内容基线，出现 ASCII/MD5 样式序列或异常变化频率时告警。
- 防御：工控网络分区与白名单；对寄存器读写做深度包检测；保留原始 pcap 以便审计。
