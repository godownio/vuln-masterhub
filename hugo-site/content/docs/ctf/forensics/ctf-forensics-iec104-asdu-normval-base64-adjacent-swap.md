---
id: ctf-forensics-iec104-asdu-normval-base64-adjacent-swap
title: IEC 104 流量题：ASDU normval 中 Base64 相邻字符交换与按流/类型过滤还原 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: iec104-asdu-normval-base64-adjacent-swap
tags:
- ctf
- forensics
- ics
- iec104
- iec60870
- pcap
- base64
- wireshark
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1018
  verified_at: '2026-12-10T01:15:38+08:00'
  notes: 已对照原文 IEC104_1 WP 及图60/61核对：iec60870_asdu+tcp.stream==0+normval+typeid!=34/9 过滤链、mZhx3ZKt...相邻两字符交换还原 ZmxhZ3tK... 均与原文一致；修正 PoC 注释解码结果笔误（原文交换后 Base64 实解为 flag{J92SWGZ6wXIYgQCA}，原卡误写 K92，已改）。IEC104_2/3 明文变体描述一致。未复跑 pcap（原题 pcap 不在本地）。
url: /docs/ctf/forensics/ctf-forensics-iec104-asdu-normval-base64-adjacent-swap/
draft: false
kb_aliases:
- IEC104 流量分析
- iec60870_asdu
- IEC 104 工控流量题
- normval base64
- 相邻字符交换还原
---

## 一句话结论

IEC 104 流量题里，隐藏数据常塞在 ASDU 的归一化值（`iec60870_asdu.normval`）等字段中；先用 `iec60870_asdu && tcp.stream == 0` 聚焦单个连接、排除常见 TypeID（如 34、9）后，若数据以 `==` 结尾且像 Base64 但解码失败，把字符串按两个字符一组交换位置即可还原（如 `mZhx3ZKt...` → `ZmxhZ3tK...`，解出 `flag{...}`）。

## 原理

- **IEC 60870-5-104** 基于 TCP，APDU = APCI + ASDU；ASDU 的数据单元标识符包含 TypeID/COT/公共地址，信息对象里携带归一化值（NVA）、标量值、短浮点等业务数据。工控流量题的出题人会把 flag 的字符编码后藏进这些业务值。
- **连接过滤**：Wireshark 给每个独立 TCP 连接分配从 0 递增的 `tcp.stream` 编号；`tcp.stream == 0` 可把同一会话的数据连起来，避免多个会话混杂。
- **TypeID 过滤**：一条 104 会话中大部分是周期性总召唤/测量值（如 TypeID 34 带时标归一化、9 归一化测量值），量大且正常；把高频 TypeID 排除后，剩下的少量异常 ASDU 就是可疑载荷。
- **相邻字符交换**：题目把 Base64 字符串每两个字符互换（`Zmxh` 变 `mZhx`），保留 `==` 补位，所以直接 Base64 解码失败或得到乱码；按两字符一组交换即恢复标准 Base64 文本。
- 该思路对 IEC104_2/IEC104_3 一类题同样适用：过滤 `iec60870_104` 后跟踪 TCP 流或向下检索，明文 flag（如 `flag{welcome}`）直接出现在报文里。

## 触发条件

- 题目给出 IEC 104/60870 pcap，提示与电力/工控业务数据相关。
- 报文里存在高频正常 ASDU 与少量异常字段值；隐藏数据以 Base64/交换 Base64 形式出现在 normval、标量值或带时标测量值中。
- 能使用 Wireshark/tshark 的显示过滤器与 TCP 流跟踪。

## 利用步骤

1. 过滤应用层：`iec60870_asdu`，同时看 `Protocol` 列确认是否存在 `IEC 60870-5 ASDUP` 之外的多种协议。
2. 聚焦单一连接：`iec60870_asdu && tcp.stream == 0`。
3. 只保留有归一化值的 ASDU：`iec60870_asdu.normval`，再排除高频 TypeID：`&& iec60870_asdu.typeid != 34 && iec60870_asdu.typeid != 9`。
4. 检查剩余数据的结尾是否带 `=`/`==`（Base64 补位），把数据按两字符一组交换后 Base64 解码；若一次解码失败，检查是否还有大小写/换表等变体。
5. 若普通 ASDU 里直接有明文，右键追踪 TCP 流或向下检索关键字即可。

## PoC

```text
# Wireshark 显示过滤器（逐步收敛）
iec60870_asdu && tcp.stream == 0 && iec60870_asdu.normval && iec60870_asdu.typeid != 34 && iec60870_asdu.typeid != 9
```

```python
def swap_pairs(s):
    return ''.join(s[i+1] + s[i] if i + 1 < len(s) else s[i] for i in range(0, len(s), 2))

raw = "mZhx3ZKtTOTJ0VadnNYdVSnlUUBNQf=="
fixed = swap_pairs(raw)      # ZmxhZ3tKOTJTV0daNndYSVlnUUNBfQ==
import base64
print(base64.b64decode(fixed))   # b'flag{J92SWGZ6wXIYgQCA}'
```

## 变体与关联

- 其他工控协议同思路：Modbus 功能码/寄存器值、S7comm data、GOOSE integer 字段都可能承载编码后的 flag，先按协议字段过滤再解码。
- 编码变体：Base32、十六进制、二进制位串、相邻字符交换、整体反转等，可先识别字符集与补位，再尝试对应解码。
- IEC104 攻击面（未授权主站遥控/遥测隐蔽信道）见库内 iot/industrial 的 IEC104 卡，本卡只针对流量题取证。

## 检测与防御

- 工控网络侧对 ASDU 业务值做基线：正常测量值应在物理量程内，出现 ASCII/Base64 字节模式的字段应告警。
- 监控 IEC104 会话中异常 TypeID、异常 COT 与异常信息对象长度；限制 104 端口（2404）只允许授权主站访问。
- CTF 层面：过滤时注意保留 `tcp.stream` 维度，避免多个会话的同名 TypeID 数据混在一起影响判断。
