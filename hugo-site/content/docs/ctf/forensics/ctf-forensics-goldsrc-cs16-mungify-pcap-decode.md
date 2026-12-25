---
id: ctf-forensics-goldsrc-cs16-mungify-pcap-decode
title: CS 任务回传中的嵌套 pcap 提取与 GoldSrc/CS1.6 mungify 流量还原
type: scenario
domain: ctf
path: ctf/forensics
technique: goldsrc-mungify-pcap-udp-decode
tags:
- ctf
- forensics
- traffic-analysis
- pcap
- goldsrc
- counter-strike
- mungify
- udp
- scapy
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1076
  verified_at: '2026-12-11T23:06:29+08:00'
  notes: 已对照原文全文与18张图片核对；内层pcapng魔数0A0D0D0A、6C000000分块与红圈封装字节删除（图13-15）、内层UDP 27015/27005流量（图16）、COM_UnMunge2源码与mungify_table2常量、scapy脚本seq取payload[0]且data取payload[8:]（图18）均与原文一致；还原后聊天明文含flag已截图实证；未填affected_versions（原文无版本信息）
url: /docs/ctf/forensics/ctf-forensics-goldsrc-cs16-mungify-pcap-decode/
draft: false
kb_aliases:
- CS1.6 流量分析
- GoldSrc mungify
- COM_UnMunge2
- 嵌套 pcap 提取
- 游戏协议流量还原
- secret.pcapng
---

## 一句话结论

当 C2 任务回传中夹带一个 pcapng（任务输出里出现文件路径、数据以 pcapng 魔数 `0A 0D 0D 0A` 开头、按块尾 `6C 00 00 00` 分块封装）时，先按块边界剥离 CS 任务封装拼回内层 pcap；若内层是 GoldSrc/CS1.6 游戏 UDP 流量，其载荷经 mungify 混淆，用 `COM_UnMunge2` 的 16 字节混合表与包头序号做自反 XOR 还原，即可读出明文聊天/命令（如 `say` 内容）拿到答案。

## 原理

- **嵌套文件的交付方式**：CS 的任务回显会把远端文件内容分块带回，任务数据里带文件路径字符串（如 `...\Desktop\secret.pcapng`），文件本身以 pcapng 魔数 `0A 0D 0D 0A` 起始。原文观察到每个块以 `6C 00 00 00` 收尾，块与块之间夹着 CS 任务封装字节（十六进制视图中的红圈部分）；把这些封装字节删掉、拼接剩余数据即可恢复可被 Wireshark 打开的 pcapng。
- **内层协议识别**：恢复后的流量是 `192.168.184.x` 之间端口 27015/27005 的 UDP，对应 Counter-Strike 1.6（GoldSrc 引擎）客户端-服务器通信。
- **mungify 是可逆混淆不是加密**：GoldSrc 的不可靠数据报在发送前用 `COM_Munge2` 做逐块混淆，接收端用 `COM_UnMunge2` 还原。算法对 4 字节对齐的每个块：先与序号 `seq` 异或；再对块内每字节 `j` 异或 `(0xa5 | (j << j) | j | mungify_table2[(i + j) & 0x0f])`；然后做 `_LongSwap`（32 位字节序翻转）；最后再与 `~seq` 异或。全程只有 XOR 与字节序翻转，均自反，因此同一函数既能 munge 也能 unmunge。
- **参数来源**：按原文脚本，UDP 载荷第 0 字节即 `seq`，游戏数据从第 8 字节开始（`payload[8:]`），按 4 字节块处理（不足一块的尾部不处理）。混合表 `mungify_table2` 为该引擎实现中的固定 16 字节常量（另有 table/table3 对应其他方向/版本，需与样本二进制匹配）。
- **为什么能出答案**：游戏聊天/命令以明文形式存在于 UDP 载荷中，只是被 mungify 打乱；还原后可直接看到 `say` 等文本，CTF 中 flag 常作为聊天内容出现。

## 触发条件

- 已解密 C2 任务，回传数据中出现文件路径字符串与大段二进制，且数据符合 pcapng 魔数/分块特征。
- 内层流量使用 GoldSrc（CS1.6/半条命系）协议，且样本使用的 mungify 表与已知实现一致（不同 mod/版本可能不同）。
- 能取得 `seq`（UDP 载荷首字节）与数据起始偏移（本文样本为第 8 字节）。

## 利用步骤

1. 在解密后的任务回显中定位文件路径与 pcapng 魔数（`0A 0D 0D 0A`），按块尾 `6C 00 00 00` 切块，删除块间 CS 封装字节，拼接并保存为 `secret.pcapng`。
2. Wireshark 打开确认内层流量协议与端口（27015/27005），观察每条 UDP 载荷的长度与结构。
3. 编译/加载含 `COM_UnMunge2` 的共享库（源码公开，含 `mungify_table2` 与 `_LongSwap` 的 bswap 实现），用 ctypes 调用；或按上述公式自己实现。
4. 用 scapy 遍历 UDP 包：取 `seq = payload[0]`、`data = payload[8:]`，对 `data` 调用 `COM_UnMunge2(data, len(data), seq)`。
5. 将还原后的字节按序输出/写入文件，搜索明文文本（聊天、命令、flag）。

## PoC

```python
from scapy.all import rdpcap, UDP
from ctypes import CDLL, create_string_buffer

lib = CDLL('./dll.so')            # 含 COM_UnMunge2 与 mungify_table2
unmunge = lib.COM_UnMunge2

for pkt in rdpcap('secret.pcapng'):
    if not pkt.haslayer(UDP):
        continue
    payload = bytes(pkt[UDP].payload)
    seq, data = payload[0], payload[8:]   # 首字节序号；数据从第 8 字节起
    buf = create_string_buffer(data)
    unmunge(buf, len(data), seq)
    out = bytes(buf)
    if b'say' in out or b'{' in out:
        print(out)
```

mungify 核心（自实现时）：对每个 4 字节块 `c` 依次做 `c ^= seq`、逐字节 `^ (0xa5 | (j<<j) | j | table2[(i+j)&0x0f])`、bswap32、`c ^= ~seq`。

## 变体与关联

- 与 C2 流量解密的衔接：嵌套 pcap 通常出现在解密后的任务回显中，前置步骤参见 `ctf-forensics-cobaltstrike-weak-rsa-metadata-task-decrypt`。
- mungify 也出现在其他 GoldSrc 引擎游戏/服务端实现中，换样本时需确认所用表（table/table2/table3）与方向；表不匹配时可尝试三张表并观察还原结果是否出现可读文本。
- 嵌套 pcap/文件提取思路可复用到其他“C2 任务里夹带文件”的题：先按魔数与块边界切分，再处理协议层混淆。

## 检测与防御

- 该手法是 CTF/取证的协议还原技巧，对防守方的直接意义是：游戏协议或私有协议的“混淆”不构成保密，不能用于传输敏感数据。
- 若在真实 C2 取证中遇到游戏协议承载的隐蔽信道，同样可用协议逆向 + 表/算法还原的方式检查内容。
- 提取嵌套文件时注意保持原始字节与切块依据可复核，避免因偏移假设导致还原失败。
