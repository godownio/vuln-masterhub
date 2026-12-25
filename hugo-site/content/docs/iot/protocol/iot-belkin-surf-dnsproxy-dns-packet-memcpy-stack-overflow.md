---
id: iot-belkin-surf-dnsproxy-dns-packet-memcpy-stack-overflow
title: Belkin SURF DNS 代理特制 DNS 报文 memcpy 溢出 80 字节栈缓冲区：长度由指针相减算出，覆写 $ra 至 0x42424242
type: scenario
domain: iot
path: iot/protocol
technique: dnsproxy-pointer-diff-memcpy-stack-overflow
tags:
- iot
- router
- belkin
- firmware
- dns
- memcpy
- stack-overflow
- mips
- rce
cve: []
affected_versions: Belkin N150 (F9K1001)、Belkin N300 (F9K1002)；验证于 Belkin N300 (F7D2301v1)
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1290
  verified_at: '2026-12-15T05:38:41+08:00'
  notes: 已对照原文及 12 张截图逐张核对：80 字节栈缓冲区 memcpy、0x80119D44 jal memcpy 与 0x80119D48 延迟槽 subu $a2,$s3 指针相减算长度、特制 DNS 报文十六进制转储、EPC/RA=0x42424242 崩溃日志一致；原文未给完整利用脚本，未独立复现；已把『jal memcpy 前的 subu』修正为延迟槽表述；dedup 无同链候选，dup-scan 无涉及 pair。
url: /docs/iot/protocol/iot-belkin-surf-dnsproxy-dns-packet-memcpy-stack-overflow/
draft: false
kb_aliases:
- Belkin DNS 代理栈溢出
- dnsproxy memcpy 溢出
- 特制 DNS 数据包溢出
- DNS 代理缓冲区溢出
---

## 一句话结论

Belkin SURF 路由器的 DNS 代理在处理特制 DNS 报文时，把攻击者可控数据用 `memcpy()` 拷入 80 字节的栈缓冲区，而拷贝长度由两个指针相减得出（结果可大于目标缓冲区大小），造成栈溢出；用 0x42 填充的 DNS 报文可把 `EPC`/`RA` 覆盖为 0x42424242，固件无 ASLR/canary，可进一步导向代码执行。

## 原理

DNS 代理解析报文后进入拷贝逻辑：`move $a0, $sp` 把 80 字节栈缓冲区作为目标，`jal memcpy`（0x80119D44）的延迟槽指令 `subu $a2, $s3`（0x80119D48）由指针相减计算长度参数。由于长度不是对目标缓冲区做上限约束，而是随报文内容/指针差值变化，攻击者构造超长报文体即可让长度大于 80 字节，`memcpy()` 一路写出栈缓冲区并覆盖保存寄存器与返回地址。

- 原文验证用 0x41 与 0x42 填充的特制 DNS 报文（含超长标签与 `in-addr.arpa` 域名后缀）触发；
- 串口异常日志显示 `EPC -> 0x42424242`、`RA -> 0x42424242`，`S0`–`S4` 均为 0x42424242，证明程序计数器被攻击者数据控制；
- 与同固件其他缺陷一样未观察到 ASLR/栈 canary，PC 可控即意味着可将返回地址换成可执行数据地址。

## 触发条件

- 目标为 Belkin SURF 路由器（Belkin SuperTask! RTOS，原文验证 Belkin N300 F7D2301v1）；
- 向设备的 DNS 代理处理路径发送特制 DNS 报文（原文未给出具体端口与方向，只说“DNS 消息发送到易受攻击的路由器”即可复现崩溃）；
- 无需认证。

## 利用步骤

1. 构造含超长填充（如 0x41 段 + 0x42 段，并以 `in-addr.arpa` 结尾的域名结构）的特制 DNS 报文。
2. 发送到目标 DNS 代理；观察串口日志：出现 General exception 且 `EPC`/`RA` 为 0x42424242，确认溢出与返回地址偏移。
3. 将返回地址替换为 shellcode/可执行数据地址，重新发送触发代码执行（原文未给出完整利用脚本）。

## PoC

原文给出的是崩溃验证用的 DNS 报文十六进制转储，核心结构为超长 0x41/0x42 填充后接 `in-addr.arpa` 域名，无公开可执行的完整 PoC 脚本：

```text
# 报文数据示意（节选）
00000000: 41 41 41 41 41 41 41 41  41 41 41 41 ff 42 42 42  |AAAAAAAAAAAA.BBB|
00000010: 42 42 42 42 42 42 42 42  42 42 42 42 42 42 42 42  |BBBBBBBBBBBBBBBB|
...（0x42 填充至约 0x80）
00000080: 6e 2d 61 64 64 72 2e 61  72 70 61 00 43 43 43 43  |n-addr.arpa.CCCC|
```

## 变体与关联

- 变体：同固件 `dnsproxy` 的同类拷贝缺陷；同根因模式亦出现在 UPnP 服务与 `upgrade.exe`。
- 关联卡片：[[iot-belkin-surf-upnp-addportmapping-newremotehost-strcpy-stack-overflow]]（同固件 UPnP 栈溢出）、[[iot-belkin-surf-firmware-hardcoded-backdoor-accounts-login-cgi]]（同固件后门账户）。

## 检测与防御

- 检测：DNS 报文出现异常长的标签/填充（如大量 0x41、0x42 字节）或畸形 `in-addr.arpa` 域名；设备串口/日志出现 `EPC 0x42424242` 类 General exception。
- 缓解：修复 DNS 代理中对 `memcpy` 长度参数的校验（以目标缓冲区剩余空间为上限，而非指针相减）；启用栈 canary 与 ASLR；设备已停产，建议更换。
