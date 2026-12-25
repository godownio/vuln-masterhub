---
id: ctf-forensics-wav-lsb-reversed-pcap-icmp-ttl-top2bit
title: WAV 第二位 LSB 取出反转 pcap：ICMP TTL 高 2 位每包 2bit 拼出 ASCII
type: scenario
domain: ctf
path: ctf/forensics
technique: wav-lsb-reversed-pcap-icmp-ttl-top2bit
tags:
- ctf
- forensics
- wav
- lsb
- pcap
- icmp
- ttl
- covert-channel
- reversed-file
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:31:15+08:00'
  notes: 已对照原文与图 10/11 核对：WAV 第二位 LSB 提取（(byte>>1)&1、00000000 终止）、字节反转恢复 pcap、ICMP TTL 取高 2 位（bin(ttl)[2:].zfill(8)[:2]，127/63/191/255→01/00/10/11）每 4 包拼 1 字节解出 flag{...}，与原文脚本及图中 TTL 导出值一致；与 64/65 单比特 TTL 卡的解码公式/容量不同且含 WAV 与反转两个前置步骤，独立成立。
url: /docs/ctf/forensics/ctf-forensics-wav-lsb-reversed-pcap-icmp-ttl-top2bit/
draft: false
kb_aliases:
- TTL 高两位隐写
- TTL 每包 2bit 编码
- 反转 pcap
- WAV 第二位 LSB
- ICMP TTL 2-bit stego
- 音频隐写接流量隐写
---

## 一句话结论

音频题给的 WAV 用"每字节第 2 位（bit1）"做 LSB 隐写并以 `0x00` 终止，按 `(byte >> 1) & 1` 取出即得到一个字节序整体反转的 pcap；`data[::-1]` 反转后 Wireshark 正常打开，其中 ICMP 报文的 TTL 不是常见的 64/65 单比特映射，而是**每个 TTL 字节的高 2 位承载 2 bit 数据**（127→01、63→00、191→10、255→11），按包序每 4 个包拼 1 字节即解出 `flag{...}`。

## 原理

- **WAV 第二位 LSB**：PCM 音频帧就是原始采样字节，改最低位或次低位对听感几乎无影响。加密脚本 `frames[i] = (frames[i] & 253) | (bit << 1)` 先清零 bit1 再写入消息位，并在消息末尾追加 8 个 0 作终止符；提取端对每个字节取 `(byte >> 1) & 1`，按 8 位一组转字符，遇到 `00000000` 停止。本案取出的"消息"实际是二进制文件内容（pcap）。
- **反转 pcap**：整个文件按字节逆序保存，pcap 魔数（小端 `d4 c3 b2 a1`）因此出现在错误端/以反序出现，Wireshark/tshark 直接报格式错误。把所有字节反转 `data[::-1]` 即恢复标准 pcap；这类"反转文件"常与音频 LSB、文本逆序等组合出现，看到 `a1 b2 c3 d4` 结尾或文件打不开先怀疑逆序。
- **TTL 高 2 位编码**：IPv4 TTL 是 1 字节字段，正常主机/路由器只用 64、128、255 等少数值。本案把 2 bit 数据放在 TTL 的高 2 位，低 6 位保留成看起来正常的跳数（如 127=0b01111111→`01`、63=0b00111111→`00`、191=0b10111111→`10`、255→`11`），于是每包传 2 bit、4 包拼 1 个 ASCII 字节，TTL 取值表面上仍是常见跳数，比"只在两个相邻值间跳变"的 1 bit/包方案更难一眼识破。
- **为什么可行**：TTL 在发送端可控、沿途路由只减 1 且同一路径稳定；接收/取证端按抓包顺序取高 2 位即可重建数据。容量 2 bit/包，短 flag 只需数百包。

## 触发条件

- 拿到 WAV，题面/脚本提示位级隐写；按 bit1（或尝试各 bit 位）提取出可执行/可解析文件头。
- 取出的文件打不开、魔数反序 → 需整体反转。
- pcap 为 ICMP 流量且 TTL 的高 2 位只有有限组合、其余 6 位变化；包数足够（每字符 4 包）。

## 利用步骤

1. 读 WAV 帧字节，取每字节 bit1，拼 8 位转字符，遇 `00000000` 终止，保存为文件。
2. 检查文件头：若 pcap 魔数反序/无法解析，`open('x','rb').read()[::-1]` 反转后再用 Wireshark/tshark 打开。
3. 用 `tshark -r fixed.pcap -Y icmp -T fields -e frame.number -e ip.ttl` 导出按序 TTL。
4. 对每个 TTL 取 `bin(ttl)[2:].zfill(8)[:2]` 拼 bit 串，8 位一组转 ASCII；尝试 MSB/LSB-first 两种位序与起始偏移。
5. 得到 flag；若 TTL 只在两值间跳变则改用 64/65 单比特映射（见关联卡）。

## PoC

```python
import wave

# 1) WAV 第二位 LSB 提取（0x00 终止）
w = wave.open('333.wav', 'rb')
frames = bytearray(w.readframes(w.getnframes()))
bits = ''.join(str((b >> 1) & 1) for b in frames)
data = bytearray()
for i in range(0, len(bits) - 7, 8):
    byte = bits[i:i+8]
    if byte == '00000000':
        break
    data.append(int(byte, 2))
open('maybe.pcap', 'wb').write(data)
```

```python
# 2) 整体反转 + 3) TTL 高 2 位拼 ASCII
raw = open('maybe.pcap', 'rb').read()
if raw[:4] not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'):
    raw = raw[::-1]
open('fixed.pcap', 'wb').write(raw)

# ttl 列表来自：tshark -r fixed.pcap -Y icmp -T fields -e ip.ttl
ttls = [int(x) for x in open('ttl.txt').read().split()]
bits = ''.join(bin(t)[2:].zfill(8)[:2] for t in ttls)
out = ''
for i in range(0, len(bits), 8):
    b = bits[i:i+8]
    if len(b) == 8:
        out += chr(int(b, 2))
print(out)  # flag{...}
```

## 变体与关联

- TTL 编码变体：64/65 两值映射 1 bit/包见 [[ctf-forensics-icmp-ttl-bit-stego]]；本卡是"高 2 位、2 bit/包、低 6 位伪装正常跳数"，解码公式与容量均不同；同理可用低 2 位、IP ID、TCP seq 等字段。
- 音频侧变体：每 4 字节首字节写文本见 [[ctf-misc-wav-every-fourth-byte-text-length-prefix]]；曼彻斯特编码见 [[ctf-misc-wav-manchester-encoding-waveform-extraction]]；本案是 bit1 + 0x00 终止的经典 LSB。
- 反转文件变体：整个 pcap/压缩包字节逆序在 CTF 中常见（如 [[ctf-forensics-reversed-7z-steghide-timestamp-squared-dynamic-key]] 的逆序 7z），打不开先试 `[::-1]`。
- 局限：TTL 跨路由会被改写，需稳定路径或离线取证；起始偏移/位序不对时会得到乱码，需枚举。

## 检测与防御

- 检测（CTF/取证）：WAV 采样字节 bit1 呈非随机分布；pcap 魔数反序；ICMP TTL 高 2 位分布高度规律而低 6 位随机。
- 防御（真实网络）：在边界统一 TTL（如代理/防火墙归一化），监控 TTL 分布异常作为隐蔽信道信号；对 ICMP 限速与非必要 ICMP 过滤。
