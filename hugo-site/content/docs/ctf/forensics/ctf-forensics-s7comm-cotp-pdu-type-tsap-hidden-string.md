---
id: ctf-forensics-s7comm-cotp-pdu-type-tsap-hidden-string
title: S7/COTP 流量题：按 COTP PDU 类型分布定位异常连接请求，在 TSAP 参数中找隐藏字符串
type: scenario
domain: ctf
path: ctf/forensics
technique: s7comm-cotp-pdu-type-tsap-hidden-string
tags:
- ctf
- forensics
- s7comm
- cotp
- plc
- pcap
- pyshark
- traffic-analysis
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1253
  verified_at: '2026-12-14T14:22:08+08:00'
  notes: 已对照原文核对；PDU 类型统计 0x0f=3696/0x0e=12/0x0d=8 与截图一致，TSAP 隐藏字符串证据取自原文实例一截图
url: /docs/ctf/forensics/ctf-forensics-s7comm-cotp-pdu-type-tsap-hidden-string/
draft: false
kb_aliases:
- COTP PDU 类型统计
- S7 连接请求 TSAP
- cotp.type 过滤
- S7 流量异常定位
- pyshark 统计 COTP
- TSAP 隐藏字符串
---

## 一句话结论

S7 工控流量题里隐藏内容不一定在 S7 的 Data 段，也可能在下层 COTP：先统计 COTP PDU 类型分布（正常会话绝大多数是 DT Data `0x0f`，CR `0x0e`/CC `0x0d` 只占少数），重点展开低频的连接请求/确认包，检查 `src-tsap`/`dst-tsap` 参数——正常应为 `SIMATIC-ROOT-ES`、`0102` 等标准值，一旦被换成可读 ASCII 字符串（如扫描器名），该字符串就是要找的异常内容。

## 原理

- **封装层次**：S7 协议封装在 TPKT 与 ISO-COTP 之上（TCP 102），Wireshark 依次解析 Ethernet/IP/TCP/TPKT/ISO 8073 COTP/S7 Communication。很多题只盯 `s7comm` 字段，会漏掉 COTP 层承载的异常。
- **COTP PDU 类型**：`DT Data (0x0f)` 承载会话数据，正常通信中占绝对多数；`CR Connect Request (0x0e)`、`CC Connect Confirm (0x0d)` 只在连接建立时出现少量；此外还有 DR/DC 等。
- **为什么先统计类型**：包量大时无法逐包翻找；按 PDU 类型计数即可把少数可疑包圈出来。原文的 pcap 中 DT 出现 3696 次、CR 12 次、CC 8 次，CR/CC 天然成为优先审查对象。
- **异常判据**：连接建立阶段本应是标准 TSAP 值（如 `SIMATIC-ROOT-ES`）；若 `Source TSAP`/`Destination TSAP` 被写成可读字符串（原文为 `NESSUS`），说明有人/出题人把数据塞进了连接参数。连续多次发起 CR 而无对应业务、或 CR 频次异常，也是提示。
- **为什么成立**：COTP 参数是变长可选字段，解析器会按 ASCII/十六进制显示其值；这些字段不参与后续业务读写，平时不会有人检查，适合藏数据。

## 触发条件

- 题目给出 S7/S7comm/工控协议 pcap，提示分析流量异常。
- pcap 中存在 COTP 层（TCP 102 或 TPKT 封装）。
- 隐藏内容位于连接请求/确认的参数（TSAP、TPDU size 等）而非 S7 数据字段。
- 能用 Wireshark/tshark/pyshark 按 `cotp.*` 字段过滤与统计。

## 利用步骤

1. 用 Wireshark 过滤 `cotp`（或 `s7comm`），排除非工控协议噪声流量。
2. 统计 PDU 类型：tshark `-Y "cotp" -T fields -e cotp.type | sort | uniq -c`，或用 pyshark 脚本遍历 `layer_name == "cotp"` 的 `type` 属性计数。
3. 对低频类型（CR/CC）逐包展开，检查 `PDU Type`、`Source TSAP`、`Destination TSAP` 及参数码值，与正常连接（`SIMATIC-ROOT-ES`）对比。
4. 出现非标准可读字符串即为异常内容；若 S7 Data 段无发现，回到 COTP 层继续找。
5. 也可直接 `cotp.type == 0x0e` 只看连接请求，减少干扰。

## PoC

原文统计脚本（pyshark）：

```python
import pyshark

captures = pyshark.FileCapture("cotp.pcapng")
pdu_types = {}
for c in captures:
    for pkt in c:
        if pkt.layer_name == "cotp":
            if hasattr(pkt, "type"):
                t = pkt.type
                pdu_types[t] = pdu_types.get(t, 0) + 1
print(pdu_types)
# 输出示例：{'0x0000000f': 3696, '0x0000000e': 12, '0x0000000d': 8}
```

```text
# Wireshark 过滤器
cotp.type == 0x0e
# 展开 Frame 的 COTP 参数：
#   Parameter code: src-tsap (0xc1)
#   Source TSAP: NESSUS
#   Parameter code: dst-tsap (0xc2)
#   Destination TSAP: NESSUS
```

## 变体与关联

- S7 数据段（`s7comm.resp.data`）的二进制/十六进制/ASCII 提取见 [[ctf-forensics-s7comm-resp-data-binary-hex-abnormal-filter]]；TCP 校验和过滤见 [[ctf-forensics-s7comm-tcp-checksum-valid-packet-filter]]。
- 变体：隐藏数据也可放进 COTP 的 TPDU number、TPDU size 等参数字段，或分散在多个 CR/CC 包中按序拼接。
- 同一思路适用于其他封装协议：异常不在应用层字段而在下层控制参数（TCP 选项、TPKT 长度、会话建立参数）。
- 关联：[[ctf-forensics-modbus-private-pcap-write-register-covert]]（工控协议字段承载隐蔽载荷的同类思路）。

## 检测与防御

- 这是 CTF 取证题的定位方法，不是攻击链；对工控运营的启示是：连接建立参数也可能被用于隐蔽传输，只看应用层数据不够。
- 检测：对 102 端口的 CR/CC 参数建立基线，出现非常规 TSAP、频繁重连或连接参数中的可读字符串时告警。
- 防御：工控网络分区，102 端口仅允许授权工程师站；对 S7 通信做深度包检测与白名单。
