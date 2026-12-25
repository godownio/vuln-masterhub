---
id: ctf-forensics-s7comm-resp-data-binary-hex-abnormal-filter
title: S7comm 流量题：resp.data 二进制/十六进制提取与按 ROSCTR/返回码过滤异常指令
type: scenario
domain: ctf
path: ctf/forensics
technique: s7comm-resp-data-binary-hex-abnormal-filter
tags:
- ctf
- forensics
- ics
- s7comm
- plc
- pcap
- tshark
- binary
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1018
  verified_at: '2026-12-10T01:16:07+08:00'
  notes: 已对照原文 S7comm_1/2/3 WP 及图34/35/37核对：(s7comm)&&(s7comm.resp.data) 取二进制 01100110 串、param.func==0x05+rosctr==1+!(resp.data==66) 取十六进制、!(rosctr==3)&&(resp.data[0:2]!=ff:ff) 取 ASCII flag，过滤表达式与 tshark -e s7comm.resp.data|uniq 均与原文一致；与 iot-industrial-s7comm-write-var-payload-extraction、ctf-forensics-s7comm-tcp-checksum-valid-packet-filter 为互补子场景非同链。未复跑 pcap。
url: /docs/ctf/forensics/ctf-forensics-s7comm-resp-data-binary-hex-abnormal-filter/
draft: false
kb_aliases:
- S7comm 流量分析
- s7comm.resp.data
- ROSCTR 过滤
- S7 工控流量题
- 西门子 PLC 取证
---

## 一句话结论

S7comm 流量题中，flag 常以二进制位串、十六进制或 ASCII 形式藏在读写数据字段：用 `(s7comm) && (s7comm.resp.data)` 筛出带返回数据的报文，或按 `s7comm.param.func == 0x05`（Write Var）+ `s7comm.header.rosctr == 1`（Job）锁定写入指令，再排除正常填充值（如 0xff/0x00/0x66），用 tshark 提取 `s7comm.resp.data` 并做二进制/十六进制解码即可还原。

## 原理

- **S7comm 报文结构**：Header 含 Protocol Id（0x32）、ROSCTR（0x01 Job / 0x02 Ack / 0x03 Ack_Data / 0x07 Userdata）、PDU Reference、参数长度、数据长度；Parameter 首字节为 function（0x04 Read Var、0x05 Write Var、0x1A-0x1F 下载/上传、0x28 PI-Service、0x29 PLC Stop），Data 段承载读写值。
- **数据藏在 Data 段**：正常读写报文的数据是 PLC 存储区值（BIT/BYTE/WORD 等），出题人把 flag 的二进制 ASCII（如 `01100110`=f）按位或按字节写进 Data；Wireshark 的 `s7comm.resp.data` 字段直接可读，多个报文的字段依次拼接就是完整字符串。
- **过滤异常**：正常批量读写里大量报文返回 0xff（Success）或固定填充（如 Data 全 0x66/0x00），先反选这些值即可突出异常载荷。例：`!(s7comm.data.returncode == 0xff)` 找非成功返回；`!(s7comm.header.rosctr == 3) && (s7comm.resp.data[0:2] != ff:ff)` 找非 Ack_Data 且数据不以 0xff 开头的指令；`s7comm.resp.data == 66` 排除填充帧。
- **tshark 提取**：`tshark -r test.pcap -T fields -e s7comm.resp.data | uniq` 得到逐帧数据（如 `01100110` 二进制串），`uniq` 去重后按顺序转 ASCII；十六进制数据则直接 hex 解码。
- 上传/下载功能（0x1A-0x1F）的 Data 段是 PLC 块内容，也可能直接承载文件/固件，需要按会话 ID（UploadID）串联多个分包。

## 触发条件

- 题目给出 S7comm/S7 协议 pcap，提示西门子 PLC、工控流量。
- 存在携带 Data 的 Job/Ack_Data 报文，数据呈现二进制位串、十六进制或异常 ASCII；正常报文有稳定返回码/填充值可排除。
- 能使用 Wireshark/tshark 的 `s7comm.*` 字段过滤与 `-T fields` 提取。

## 利用步骤

1. 过滤 `s7comm`，观察 ROSCTR 与 Parameter function 分布，确认读写/上传下载类型。
2. 筛带数据报文：`(s7comm) && (s7comm.resp.data)`；若数据在 Job 包，也检查 `s7comm.header.rosctr == 1` 的报文。
3. 排除正常值：按返回码（`s7comm.data.returncode == 0xff` 为成功）、固定填充（如 `s7comm.resp.data == 66`）或数据前缀（`ff:ff`）反选。
4. `tshark -r <pcap> -T fields -e s7comm.resp.data | uniq` 导出数据序列；二进制串每 8 位转字符，十六进制串直接解码，得到 flag。
5. 上传/下载类题目按 UploadID/Download 会话把 Data 分包拼接，再识别文件头（如 PE/ZIP）做后续处理。

## PoC

```text
# 带返回数据的报文
(s7comm) && (s7comm.resp.data)

# Write Var 的 Job 指令，排除填充 0x66
((s7comm) && (s7comm.param.func == 0x05)) && (s7comm.header.rosctr == 1) && !(s7comm.resp.data == 66)

# 非 Ack_Data 且数据不以 ff:ff 开头的异常指令
((s7comm) && !(s7comm.header.rosctr == 3)) && (s7comm.resp.data[0:2] != ff:ff)
```

```text
tshark -r test.pcap -T fields -e s7comm.resp.data | uniq
# 01100110 -> f, 01101100 -> l, 01100001 -> a, 01100111 -> g ...
```

## 变体与关联

- Write Var 写入载荷按数据项/transport size 拼接已有独立卡 `iot-industrial-s7comm-write-var-payload-extraction`；本卡侧重任意带 Data 报文的二进制/十六进制读取方向提取与异常返回码过滤，两者互补。
- 变体：TCP 校验和错误/正确过滤（同一 pcap 中只有校验和正确的分组才可信，库内已有独立卡）；按功能码只保留 Read Var/Write Var；按 PDU Reference 排序还原分包顺序。
- S7comm 上行攻击面（未授权 CPU 启停、写 DB 伪造状态）见库内 iot/industrial 的 S7comm 卡，本卡针对流量取证。
- 下载/上传功能（0x1A-0x1F）与 PI-Service（0x28 _INSE/_MODU/_DELE）可用于 PLC 程序篡改取证，Data 段的块内容需按块类型/块号重组。

## 检测与防御

- 对 S7comm 指令做白名单：正常生产流量不应出现 PLC Stop（0x29）、异常 PI-Service、频繁写 DB/输出区等操作。
- 监控 Data 段内容：出现 ASCII/二进制编码的非常规数据应告警；对上传/下载会话做完整性审计。
- 网络侧限制 102 端口只允许授权工程师站访问，启用 S7 通信保护（如 S7-1500 的访问级别与密码）。
