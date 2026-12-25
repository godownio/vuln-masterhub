---
id: ctf-forensics-icmp-tunnel-strip-header-inner-ethernet-pcap
title: ICMP Tunnel 解包：剥掉 ICMP payload 前 4 字节后写回以太网帧，dpkt 重写 pcap 还原内层流量（内层下载图片得 flag）
type: scenario
domain: ctf
path: ctf/forensics
technique: icmp-tunnel-payload-strip-4byte-rewrite-inner-ethernet-pcap
tags:
- forensics
- pcap
- icmp
- tunnel
- dpkt
- covert-channel
- exfil
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:47:26+08:00'
  notes: 已对照原文 dpkt 重写脚本与插图核对 ICMP 隧道 4 字节剥离；原文未给受影响版本
url: /docs/ctf/forensics/ctf-forensics-icmp-tunnel-strip-header-inner-ethernet-pcap/
draft: false
kb_aliases:
- ICMP 隧道解包
- ICMP Tunnel 还原内层流量
- dpkt 重写 pcap
- 剥离 4 字节隧道头
- ping 隧道流量分析
---

## 一句话结论

pcap 里大量异常的 ICMP 包其实是 ICMP 隧道：每个 ICMP Echo 载荷的前 4 字节是隧道头，后面才是被封装的内层 IP 包；用 dpkt 遍历每个包，取 `icmp.data` 去掉前 4 字节后赋给原 `eth.data`（复用原以太网头与 IPv4 ethertype），写成新 pcap，Wireshark 就能直接解析内层流量（原文内层通过 FTP 下载了一张图片，flag 在图片里）。

## 原理

- **封装**：ICMP 隧道工具把内层 IP 报文塞进 ICMP Echo 的 payload，前面加固定长度隧道头（原文为 4 字节）；外层看只有一个普通 ICMP 包。
- **剥离与重写**：`eth = Ethernet(buf); ip = eth.data; icmp = ip.data; payload = icmp.data; eth.data = str(payload)[4:]; writer.writepkt(eth)`——把原 Ethernet 对象的 `data` 换成"剥掉 4 字节头后的内层报文"。因为原 eth 的 ethertype 本来就是 IPv4（0x0800），dpkt 重写 pcap 时直接把这段字节当 IP 包序列化，内层报文不必另加以太网头就能被 Wireshark 的 IP/TCP/FTP 解析器识别。
- **为什么要重写 pcap**：重写后交给 Wireshark/tshark 做流重组、导出对象（FTP-DATA/HTTP），比手拆 payload 省事且不易漏。
- **现象识别**：pcap 里 ICMP 包数量异常、payload 长度/内容不像常规 ping，或 payload 以 `0x45` 等 IPv4 头字节开头。
- **边界**：隧道头长度需按工具/协议确认（不一定是 4 字节，可能是 8 字节或 ICMP ID/序列号编码）；外层也可能是 ICMPv6；内层是 raw IP 还是带以太网头取决于隧道实现。

## 触发条件

- pcap 中 ICMP Echo 流量异常集中；
- 判定为 ICMP Tunnel（payload 含内层 IP 包）；
- 内层是可再解析的协议（IP/FTP/HTTP 等）。

## 利用步骤

1. Wireshark 过滤 `icmp`，检查 Echo payload 是否像 IP 头 / 是否带固定长度隧道头。
2. 用 dpkt 读每个包：Ethernet → IP → ICMP → payload，`eth.data = str(payload)[4:]`（可只对 ICMP 包处理），写入新 pcap。
3. 用 Wireshark 打开新 pcap，跟随流 / 导出对象拿到内层传输的文件。
4. 查看下载下来的图片等文件得 flag。

## PoC

```python
import dpkt

fin = open('test.pcap', 'rb')
pcap = dpkt.pcap.Reader(fin)
fout = open('in.pcap', 'wb')
writer = dpkt.pcap.Writer(fout)

for ts, buf in pcap:
    eth = dpkt.ethernet.Ethernet(buf)
    ip = eth.data
    icmp = ip.data
    payload = icmp.data
    eth.data = str(payload)[4:]      # 去掉 4 字节 ICMP 隧道头
    writer.writepkt(eth)

fin.close(); fout.close()
```

## 变体与关联

- 其它 pcap 隐蔽信道卡：[[ctf-forensics-icmp-echo-payload-concatenation]]（payload 直接按序拼接）、[[ctf-forensics-icmp-ttl-bit-stego]]（TTL 位隐写）、[[ctf-forensics-icmp-data-length-ascii-base64]]（长度隐写）、[[ctf-forensics-icmp-double-layer-pbkdf2-shuffle-exfil]]（双层加密 ICMP 外带）、[[ctf-forensics-soc-dns-tunnel-base32-pat-exfil]]（DNS 隧道）。
- 变体：隧道头长度不同（按工具协议跳过对应字节）；用 ICMP ID/序列号承载控制信息；外层 IPv6 ICMPv6；内层 raw IPv6 或需再加以太网头。

## 检测与防御

- 检测：NDR 监控 ICMP 包大小/频率异常、Echo payload 含 IP 协议特征（0x45 开头、内层 TCP/UDP 端口）；对非常规 ICMP 载荷做熵与长度分布告警。
- 防御：出站 ICMP 只允许内部监控主机，终端/服务器默认禁 ping 出网；统一由出口防火墙限制隧道类流量。
