---
id: ctf-forensics-icmp-data-length-ascii-base64
title: ICMP Echo 数据长度隐写：按抓包顺序把每个包的 data_len 转成字符，拼出 Base64 串再解码
type: scenario
domain: ctf
path: ctf/forensics
technique: icmp-data-length-ascii-base64-covert-channel
tags:
- ctf
- forensics
- pcap
- icmp
- covert-channel
- stego
- base64
- pyshark
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1263
  verified_at: '2026-12-14T17:43:44+08:00'
  notes: 已对照原文核对：pyshark 取 icmp.type!=0 的 data_len、chr 拼接、base64 解码的脚本与原文一致；原文图片托管于不可达图床，按 staging notes 与正文文本核实；长度信道取请求包一侧的说明与原文脚本一致
url: /docs/ctf/forensics/ctf-forensics-icmp-data-length-ascii-base64/
draft: false
kb_aliases:
- ICMP 长度隐写
- data_len 隐写信道
- ICMP 数据长度 Base64
- ping 长度隐蔽信道
- ICMP length covert channel
---

## 一句话结论

当 pcap 中大量 ICMP Echo Request/Reply 的 payload 内容看不出信息时，把每个 ICMP 包的数据部分长度（如 pyshark 的 `icmp.data_len`）按抓包顺序映射为字符，拼出的字符串往往是一段 Base64，解码即得 flag——隐写信息藏在包长度而不是 payload 里。

## 原理

- ICMP Echo 的 payload 长度完全由发送方决定，属于可自由编码的头部/长度字段，每个包可承载 1 个字符的隐蔽信息，且不改变 payload 内容。
- 本题中请求包与响应包都携带内容，payload 直接解密失败；但每个包的 ICMP 数据长度恰好落在可打印 ASCII 范围（如 70-122），把长度值 `chr()` 后按包序拼接，得到形如 Base64 的字符串（字母/数字/+/= 字符集）。
- 对拼出的字符串做 Base64 解码，即还原隐藏的 flag。长度信道的特征是：payload 无意义但长度分布"过于规整"，长度值序列落在可打印字符区间且呈文本编码特征。

## 触发条件

- pcap 以 ICMP Echo（type 8/0）为主，数量较大。
- payload 内容看似随机、按常规方法（异或/直接读取/Base64 payload）无法解出信息。
- ICMP 数据长度取值集中在可打印 ASCII 范围，按序拼接后字符集符合 Base64/文本编码。
- 请求与响应都可能携带长度信息，需确认取哪一侧（原文取 `type != 0` 的请求包）。

## 利用步骤

1. 用 Wireshark/tshark 过滤 `icmp`，观察请求与响应包的 data 部分内容与长度分布。
2. 编写脚本（如 pyshark）按抓包顺序遍历 ICMP 包，取 `type != 0` 的包提取 `icmp.data_len`。
3. 把每个长度值 `chr()` 后拼接成字符串，观察是否为 Base64 字符集。
4. 对拼接串做 Base64 解码，得到 flag；若字符集不符可尝试取响应包、加减固定偏移或换其它编码。

## PoC

```python
#!/usr/bin/env python
# coding=utf8
import pyshark
import base64

L_flag = []
packets = pyshark.FileCapture('fetus_pcap.pcap')
for packet in packets:
    for pkt in packet:
        if pkt.layer_name == "icmp":
            if int(pkt.type) != 0:          # 只取 Echo Request
                L_flag.append(int(pkt.data_len))

c = len(L_flag)
for i in range(0, c):
    L_flag[i] = chr(L_flag[i])

s = ''.join(L_flag)
print(s)                                    # 观察是否 Base64
print(base64.b64decode(s))                  # 解码出 flag
```

## 变体与关联

- 关联：同为 ICMP 隐蔽信道的其它位置——payload 按包序拼接见 [[ctf-forensics-icmp-echo-payload-concatenation]]；TTL 最低位见 [[ctf-forensics-icmp-ttl-bit-stego]]；TTL 高 2 位结合 WAV LSB 见 [[ctf-forensics-wav-lsb-reversed-pcap-icmp-ttl-top2bit]]；双层 PBKDF2 洗牌外带见 [[ctf-forensics-icmp-double-layer-pbkdf2-shuffle-exfil]]。本卡的隐写载体是 ICMP 数据长度字段。
- 变体：长度值可映射为 ASCII/Base64、也可做差值/偏移编码；可取请求包或响应包、或两者的长度差；同理适用于其它带可控长度字段的协议（TCP payload 长度、DNS 查询名长度等）。
- 边界：长度值超出可打印范围、需要先做加减偏移，或长度序列本身是二进制（需按 bit 处理）时，按实际字符集调整。

## 检测与防御

- 检测：统计 ICMP 包长度分布，若长度值高度集中在可打印 ASCII 区间、长度熵异常低或按序拼接呈现文本特征，即可疑；IDS/NDR 对 ICMP 长度序列做熵与字符集检测。
- 防御：限制 ICMP 出网或只允许固定长度 ping；对 ICMP 做归一化（固定 payload/长度）；监控异常 ICMP 会话的包数与长度模式。
