---
id: defense-detection-hzrat-macos-c2-traffic-protocol
title: HZRat macOS 后门流量识别：10 字节首包 4 字节自校验（后 2 字节 xor 0x69a5）＋固定 40 42 42 42 43 43＋XOR 0x42 的 5 字节指令头
type: scenario
domain: defense
path: defense/detection
technique: hzrat-macos-c2-protocol-traffic-detection
tags:
- defense
- detection
- traffic
- c2
- hzrat
- macos
- xor
- protocol
- malware
- threat-hunting
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1179
  verified_at: '2026-12-13T18:33:47+08:00'
  notes: 已对照原文与15张图片核对：首包de4ab7ef404242424343、send_cookie的v9与v9异或0x69a5大端、5字节头0x02加长度加XOR0x42、recv循环解码、switch指令3/8/9/4/5/0xB、popen与fread 0x400上限0xFA000、fwrite上传、fread下载、各帧加密前缀与Suricata规则均一致；已修正外链重试描述(sleep 10在一轮地址全失败后)；协议解码脚本未复跑
url: /docs/defense/detection/defense-detection-hzrat-macos-c2-traffic-protocol/
draft: false
kb_aliases:
- HZRat 后门
- HZRat macOS 检测
- 钉钉微信 macOS 后门
- 0x69a5 上线校验
- XOR 0x42 C2 流量
- HZRat 通信模型
---

## 一句话结论

HZRat 的 macOS 后门用原始 TCP（内置 C2 IP、端口 8081）回连，全流量 XOR 0x42 加密：会话首包固定 10 字节——前 4 字节随机且满足"后 2 字节（16 位大端）xor 0x69a5 = 前 2 字节"，后 6 字节固定为 `40 42 42 42 43 43`；之后每条指令/响应用 5 字节头（1 字节指令号 + 4 字节大端长度）加 XOR 0x42 的载荷，指令 3/8/9 执行 shell、4 上传文件、5 下载文件、11 ping。按首包长度、自校验关系、固定字节和后续帧的 `XX 42 42 42` 前缀即可在流量侧识别并解密整个远控会话。

## 原理

- **外链与重试**：样本把 C2 IP 列表（如 47.100.65.182、10.9.241.235）与端口 8081 编进 `IpPool`，按序循环 `connect`；成功后 `send_cookie` 发送上线数据并进入 `interactive` 接收指令，一轮地址全部失败后 `sleep(10)` 再从池首重试。通信是裸 TCP、无 TLS，便于流量侧直接解析。
- **上线三连（首包 10 字节）**：
  1. 4 字节校验：`rand()` 取 16 位随机数 v9，按网络字节序发送 v9 与 `v9 ^ 0x69A5` 两个 16 位数——即后 2 字节 xor 0x69a5 等于前 2 字节。原文抓包 `de4ab7ef`：`0xb7ef ^ 0x69a5 = 0xde4a`。
  2. 5 字节头：指令号 `0x02` + 载荷长度 `0x00000001`，XOR 0x42 后为 `40 42 42 42 43`。
  3. 1 字节载荷：`0x01` XOR 0x42 为 `0x43`。
  三段拼起来就是固定 10 字节首包：4 字节随机 + `40 42 42 42 43 43`。
- **指令帧结构**：每个远控指令/响应都是 5 字节头（第 1 字节指令号，第 2–5 字节为后续载荷长度，大端）+ 载荷，头与载荷都用 `XorMemory(..., 0x42)` 逐字节异或。因此加密后指令帧总以 `41/4A/4B/46/47/49 42 42` 开头（`0x03/0x08/0x09/0x04/0x05/0x0B ^ 0x42`），响应帧以 `43 42 42` 开头（指令号 `0x01 ^ 0x42`），长度高字节 `00` 加密后变 `0x42`。
- **指令语义**（由样本 switch 还原）：`3/8/9` → `execute_cmdline`（`popen` 执行 shell，`fread` 0x400 循环回传，上限 0xFA000）；`4` → `write_file`（载荷内两段长度：文件名长度+文件名、内容长度+内容，`fopen("wb")`+`fwrite`）；`5` → `download_file`（`fopen("rb")`+`fread` 循环回传文件内容）；`11` → `ping`。响应里再套一层 4 字节子长度，便于客户端定位实际数据。
- **为什么可检测**：正常业务流量很少出现"10 字节首包 + 固定 6 字节 + 自校验数学关系"的组合；后续帧的 `XX 42 42` 前缀是 XOR 0x42 后结构性产物；协议完全固定且未随机化。
- **背景**：该后门针对国内钉钉、微信用户，指令面覆盖命令执行、文件上传/下载与存活探测，攻击目的偏向信息窃取；对 macOS 出口流量与主机进程做联合狩猎命中率最高。

## 触发条件

- 可见目标主机出站流量（pcap、NDR、防火墙/代理连接日志），且后门能连上 C2（默认 TCP 8081，IP 内置于样本）。
- TCP 会话首包为 10 字节且符合"后 2 字节 xor 0x69a5 = 前 2 字节"与固定 6 字节特征；或后续帧解 XOR 后符合 5 字节头结构。
- 主机侧存在可疑 Mach-O 样本（约 57KB）、异常常驻进程或启动项，可作为关联证据（原文样本 SHA256 前缀 d9b0fcd3…）。
- 若样本被改造（换 XOR key、加 TLS/代理），纯流量特征会失效，需转向端点侧检测。

## 利用步骤

1. 在 pcap/NDR 中筛选出站 TCP 8081（或情报中的 C2 IP:port）会话，提取每个会话的 client→server 首段 payload。
2. 首包判定：长度 10；`payload[4:10] == 40 42 42 42 43 43`；`u16be(payload[0:2]) == u16be(payload[2:4]) ^ 0x69a5`。三者同时满足即可高置信标记为 HZRat 上线。
3. 对后续数据按 5 字节头解析：`head = xor42(payload[:5])`，指令号 `head[0]`、长度 `int.from_bytes(head[1:5],'big')`；载荷 `xor42(payload[5:5+len])`。
4. 按指令号还原行为：3/8/9 读出执行的 shell 命令与输出；4 读出上传文件名与内容；5 读出下载的文件路径与内容；11 为存活探测。
5. 提取 IOC：C2 IP:port、会话时间、主机标识、样本 hash，交给封禁与主机排查；对受害主机检查 `~/Library/LaunchAgents` 等 macOS 持久化位置。

## PoC

协议解码脚本（按原文抓包样例自检）：

```python
def xor42(b: bytes) -> bytes:
    return bytes(x ^ 0x42 for x in b)

def u16(b: bytes) -> int:
    return int.from_bytes(b, "big")

# 1) 上线首包：de4ab7ef 404242424343
first = bytes.fromhex("de4ab7ef404242424343")
assert len(first) == 10
assert first[4:] == bytes.fromhex("404242424343")
assert u16(first[0:2]) == u16(first[2:4]) ^ 0x69A5   # 0xde4a == 0xb7ef ^ 0x69a5

# 2) 指令帧：execute_cmdline + ifconfig
frame = bytes.fromhex("414242424a2b24212d2c242b25")
head = xor42(frame[:5])                   # 03 00000008
cmd, ln = head[0], int.from_bytes(head[1:], "big")
print(cmd, ln, xor42(frame[5:]))          # 3 8 b'ifconfig'

# 3) 网络侧固定前缀（加密后的 5 字节头）
#    指令帧: 41/4A/4B/46/47/49 42 42 ...   响应帧: 43 42 42 ...
```

Suricata/IDS 可先匹配固定 6 字节与长度做粗筛，再用脚本做异或自校验：

```text
alert tcp $HOME_NET any -> any any (msg:"Possible HZRat macOS first packet"; content:"|40 42 42 42 43 43|"; offset:4; depth:6; dsize:10; sid:1000137; rev:1;)
```

原文抓包中还能看到 `46 42 42`（上传）、`47 42 42`（下载）、`49 42 42`（ping）等指令帧与 `43 42 42` 响应帧，可用于验证解码脚本。

## 变体与关联

- 变体：C2 IP/端口由样本内置列表决定，可能更换；XOR key 与首包固定值若被改动，需按新样本重新提取特征，但"5 字节头 + 单字节 XOR + 首包自校验"的协议骨架可能保留。
- 变体：同一后门的 Windows 版或后期版本可能复用指令号表（3/8/9、4、5、0xB），可交叉验证。
- 关联：[[defense-detection-blacknet-http-c2-heartbeat-traffic]]（HTTP RAT 心跳识别）、[[defense-detection-quasar-rat-tls-traffic-fingerprint]]（TLS RAT 指纹）、[[defense-forensics-asyncrat-traffic-frame-gzip-msgpack-decrypt-script]]（逐帧解密脚本思路）。
- 边界：全流量 XOR、裸 TCP 是该样本的弱点；一旦攻击者改为 TLS/代理或每次会话变换 key，流量规则失效，需要结合主机侧（启动项、Mach-O 特征、进程树）检测。

## 检测与防御

- 检测：NDR/Suricata/Zeek 对出站 8081 及已知 C2 IP 记录会话；按"10 字节首包 + 固定 `40 42 42 42 43 43` + 自校验关系"告警；对后续帧匹配 `^(41|4A|4B|46|47|49)42 42` 与 `^43 42 42` 前缀并尝试 XOR 0x42 解码。
- 检测：主机侧检查可疑 Mach-O 可执行文件、异常 `LaunchAgents/LaunchDaemons` 项、与 8081 出站的进程；对钉钉/微信数据目录的异常读取可作为窃密证据。
- 防御：阻断已知 C2 IP:port 与非常规出站 8081；macOS 终端安全产品监控异常常驻进程与持久化项；邮件/聊天投递渠道做附件与链接管控。
