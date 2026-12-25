---
id: ctf-forensics-udp-payload-length-frequency-anomaly
title: UDP 流量题：统计 payload 长度出现频次找只出现一次的异常包（12/89/104/105/131/137），检查 131/137 包内 hex 串转 ASCII 得 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: udp-length-frequency-anomaly-hex-ascii
tags:
- ctf
- forensics
- udp
- pcap
- traffic-analysis
- length-anomaly
- hex-ascii
- ics
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1283
  verified_at: '2026-12-15T04:11:53+08:00'
  notes: 已对照 content.md 与截图核对：UDP 长度频次分布与 12/89/104/105/131/137 出现一次(图09)、frame 733 长度131 及 hex 串 666c6167..转 ASCII flag{7FoM2StkhePz}(图10/11)、ARP/SSDP 噪声(图08/09)均一致；已修正一处 wikilink 拼写（gose→goose-frame-len-integer-char-extraction）；无比赛名；未本机复现。
url: /docs/ctf/forensics/ctf-forensics-udp-payload-length-frequency-anomaly/
draft: false
kb_aliases:
- UDP 长度异常
- UDP 长度频次
- 只出现一次的 UDP 长度
- 流量长度统计异常
- 工控流量异常包
- hex 转 ASCII flag
---

## 一句话结论

面对 ARP/UDP 混杂、海量重复 UDP 的流量包：先统计 UDP payload 长度的出现频次——正常遥测包长度高度重复（如 16、32、116、524、528 等出现多次），只有 12、89、104、105、131、137 等长度只出现一次；逐一打开这些“孤例”包，其中 131/137 字节的包内出现 hex 字符串 `666c61677b37466f4d3253746b6865507a7d`，转 ASCII 即 `flag{7FoM2StkhePz}`。

## 原理

- **频次即异常**：工控/遥测流量通常是周期性轮询，同样功能的 UDP 包长度会大量重复；人为塞入的隐藏数据包只出现一两次，**按 payload 长度做频次统计**能快速把它们筛出来（比逐包翻看高效）。
- **原文的统计**：UDP 长度分布存在 16 17 12 14 10 18 19 20 22 25 32 89 95 104 105 116 131 137 524 528 等，其中仅 12、89、104、105、131、137 出现一次，其余多次出现。
- 检查这 6 个孤立包：131、137 字节的包（如 frame 733，src 192.168.1.181:11000 → 192.168.1.123:64406，Data Length 131）里带有可读的 hex 字符串（包 hex 末尾 `66 6c 61 67 7b 37 46 6f 4d 32 53 74 6b 68 65 50 7a 7d`），按 ASCII 解码为 `flag{7FoM2StkhePz}`。
- 背景里还有大量 ARP（Who has 192.168.1.181）、SSDP M-SEARCH 等噪声，频次统计前先按协议过滤 UDP。

## 触发条件

- 拿到 pcap/pcapng（工业/网络流量题）。
- 流量中存在大量重复的周期性 UDP 数据和少数人工植入的包。
- 隐藏数据为可读 hex/ASCII 字符串。

## 利用步骤

1. Wireshark 打开，`udp` 过滤，看统计（Statistics → Conversations/Endpoints 可看长度分布）。
2. 统计每个 UDP payload 长度出现次数（脚本/tshark `-e udp.length -e data.len` 后 `sort | uniq -c` 或 Wireshark 列排序）。
3. 找出只出现一次的异常长度（原文 12/89/104/105/131/137）。
4. 逐个查看这些孤立包的 data：找可读 hex 串（如 `666c6167...`）或直接 ASCII。
5. `hex → ASCII`（在线转换器/xxd -r -p/python），得到 flag。
6. 排除：先确认不是 ARP、SSDP 等背景噪声。

## PoC

```text
# 原文统计的 UDP 长度集合（20 种）：
# 16 17 12 14 10 18 19 20 22 25 32 89 95 104 105 116 131 137 524 528
# 仅出现一次：12, 89, 104, 105, 131, 137

# frame 733：192.168.1.181:11000 -> 192.168.1.123:64406, UDP Len=131
#   Data 末尾 hex：66 6c 61 67 7b 37 46 6f 4d 32 53 74 6b 68 65 50 7a 7d
#   转 ASCII → flag{7FoM2StkhePz}
```

```text
# 用 tshark 快速看长度分布（示例）
tshark -r udp.pcap -Y udp -T fields -e udp.length 2>/dev/null | sort | uniq -c | sort -n
```

原文通过统计发现并进行 hex→ASCII 得 `flag{7FoM2StkhePz}`；未在本机复现。

## 变体与关联

- 变体：按 frame.len / IP length 统计同理；找出现次数异常少（或突兀）的长度/大小；隐藏数据也可在 UDP data 内嵌 base64 或直接 HTTP 路径。
- 相关流量取证卡：[[ctf-forensics-goose-frame-len-integer-char-extraction]]（按 frame.len 筛异常帧）、[[ctf-forensics-modbus-private-pcap-write-register-covert]]、[[ctf-forensics-mms-iec61850-fileopen-fileread-invokeid-extract]]。
- 关联：[[ctf-forensics-icmp-ttl-bit-stego]]。

## 检测与防御

- CTF 思路：任何“背景高度重复”的流量题都可以频次统计找异类。
- 防御：异常流量长度/载荷审计、工控白名单。
