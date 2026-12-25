---
id: binary-pwn-sandbox-escape-virtualbox-nat-dhcp-decline-dhcp-find-option-oob-read-arp-leak
title: VirtualBox NAT DHCP 服务器 dhcp_find_option() 越界读（CVE-2016-5611）：伪造 DHCPDECLINE 把 bp_vend 填满 PAD，越界指针被当 req_ip 经 ARP 请求广播泄漏主机进程字节
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: virtualbox-nat-dhcp-decline-dhcp-find-option-oob-read-arp-leak
tags:
- virtualbox
- nat
- dhcp
- bootp
- slirp
- oob-read
- info-leak
- arp
- sandbox-escape
- vm-escape
cve:
- CVE-2016-5611
severity: medium
confidence: high
status: verified
affected_versions: VirtualBox < 5.0.28 / < 5.1.8
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1295
  verified_at: '2026-12-15T07:19:14+08:00'
  notes: 已对照原文全文核对（原文无图）：dhcp_find_option() 源码与 PAD/END 处理、dhcp_decode() DHCPDECLINE 分支、bootp_cache_lookup_ether_by_ip/slirp_arp_who_has 调用、tcpdump 输出 45.103.99.109、nmap 10.0.2.2:68 均与原文一致；受影响版本原文明确为 5.0.28、5.1.8 之前，已 set-versions。原文对「返回越界指针」表述为『可能』，卡片一句话结论以全 PAD 包触发成功场景叙述属合理简化；利用步骤第 5 步『调整填充重复触发做 oracle 扫描』为原文未明说的合理延伸。dedup 仅自身 duplicate，related 候选（同文件 CVE-2016-5610、VirtualBox TFTP、Windows DHCP 等）CVE/根因不同，dedup_review 成立；dup-scan.json 不涉及本卡。无比赛名，无 sources 字段，domain=binary 与 path 首段一致。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-virtualbox-nat-dhcp-decline-dhcp-find-option-oob-read-arp-leak/
draft: false
kb_aliases:
- CVE-2016-5611
- VirtualBox NAT DHCP 越界读
- dhcp_find_option OOB read
- DHCPDECLINE 信息泄漏
- bootp.c slirp 越界
- VirtualBox 逃逸信息泄漏
---

## 一句话结论

VirtualBox NAT 模式的 host 侧 slirp DHCP 服务器（默认每个 VM 启用，`10.0.2.2`）里，`dhcp_find_option()` 解析 guest 可控的 `bp_vend`（312 字节）时不校验 option 链边界与长度：发一个 `bp_vend` 填满 `RFC1533_PAD`（无 END）的 `DHCPDECLINE` 包，它会返回 DHCP 包缓冲区外的指针；`DHCPDECLINE` 分支把该指针 +2 处的 4 字节当作 `req_ip`，未命中已分配表时调用 `slirp_arp_who_has()` 发 ARP 请求广播（who-has `req_ip`）——guest 收到广播即可读到 host 进程内存的 4 字节（原文示例泄漏出 `45.103.99.109`），可反复利用做越界读 oracle。

## 原理

- **攻击面**：VirtualBox NAT 网络的 guest（默认网络配置）通过内嵌 DHCP 服务器（host 上，`10.0.2.2:68/udp`）获取 IP。DHCP 解析代码在 `src/VBox/Devices/Network/slirp/bootp.c`，`struct bootp_t` 含 `bp_hwaddr[16]`、`bp_sname[64]`、`bp_file[128]`、`bp_vend[DHCP_OPT_LEN=312]` 等字段，整体来自 guest 发来的 UDP 载荷。
- **越界读根因**：`dhcp_find_option(uint8_t *vend, uint8_t tag)` 沿 option 链线性走：
  - `while (*q != RFC1533_END)`（END 标签由 guest 提供，不可信）；
  - `RFC1533_PAD` 时 `q++; continue;`（+1 不校验）；
  - 命中 tag 就 `return q;`；否则 `q++; len = *q; q += 1 + len;` —— len 与指针推进都不校验边界。
  - 于是没有 END 的 `bp_vend`（例如全 PAD）会让 q 越过 `bp_vend` 甚至越过整个 DHCP 包缓冲区：能返回缓冲区外的指针，也可能因走到未映射页而 VM 崩溃（DoS 面）。
- **把越界读变成可观测输出**：`dhcp_decode()` 的 `DHCPDECLINE` 分支：
  `pu8RawDhcpObject = dhcp_find_option(&bp->bp_vend[0], RFC2132_REQ_ADDR); req_ip.s_addr = *(uint32_t *)(pu8RawDhcpObject + 2);`
  随后 `bootp_cache_lookup_ether_by_ip(pData, req_ip.s_addr, NULL)` 查该 IP 是否已分配；未分配则 `bc->addr.s_addr = req_ip.s_addr; slirp_arp_who_has(pData, bc->addr.s_addr);` —— 生成 ARP 请求 who-has `req_ip`，目标 IP 字段就是越界读出的 4 字节；ARP 是广播包，guest 的接口能收到，用 `tcpdump -i eth0 arp` 就能读出这 4 字节（tcpdump 原文输出：`Request who-has 45.103.99.109 (Broadcast) tell 10.0.2.2`）。
- **为什么成立**：DHCP option 解析全程信任 guest 提供的长度与标签序列，`bp_vend` 只是 DHCP 包内的一个字段而非独立缓冲；`DHCPDECLINE` 的错误处理路径又把这个悬空指针直接当 IP 用并向外发了广播，等于把 host 内存读包装成 ARP 通知回给 guest。泄漏可重复（换偏移/重发）做内存扫描。

## 触发条件

- 受影响版本：VirtualBox 5.0.28 之前、5.1.8 之前（原文明确标注）。
- 网卡为 NAT 模式（默认网络配置），guest 可向 `10.0.2.2` DHCP 端口发送自制 BOOTP/DHCP 报文（需 raw socket 或 UDP 广播）。
- 利用该漏洞需要构造无 END 的 `bp_vend`（如全 `RFC1533_PAD`）的 `DHCPDECLINE` 报文。

## 利用步骤

1. guest 内构造 DHCPDECLINE（DHCP message type=4）报文：`bp_vend` 填满 `RFC1533_PAD`（0x00），无 `RFC1533_END`（0xff），以触发 `dhcp_find_option(&bp->bp_vend[0], RFC2132_REQ_ADDR)` 越界。
2. 将报文发往 host slirp 的 DHCP 服务（`10.0.2.2`）。
3. host 端 `dhcp_decode()` 的 `DHCPDECLINE` 分支取越界指针 +2 处 4 字节为 `req_ip`；若不在已分配 cache，则 `slirp_arp_who_has()` 发 ARP 请求，`req_ip` 作为 target IP。
4. guest 用 `sudo tcpdump -vv -i eth0 arp` 捕获广播：输出 `Request who-has <泄漏的 4 字节> (Broadcast) tell 10.0.2.2`，读得 host 进程内存字节。
5. 调整 `bp_vend` 长度/填充（偏移）重复触发，可做越界读 oracle 扫描 host 内存（用于泄漏地址绕过 ASLR）。

## PoC

无完整可执行 PoC 源码（原文提供的是 tcpdump 观察结果与外部仓库名 virtualbox-nat-dhcp-bugs）。最小验证方式：

```bash
# guest 内：发送 bp_vend 全 PAD 的 DHCPDECLINE 包（需自写 raw/udp 构造，略），
# 然后观察 ARP 广播：
sudo tcpdump -vv -i eth0 arp
# 原文输出：
# ARP, Request who-has 45.103.99.109 (Broadcast) tell 10.0.2.2, length 46
# 45.103.99.109 即越界读出的 host 进程内存 4 字节

# 环境探测（原样命令）：
sudo nmap -sU -p 68 10.0.2.2   # 68/udp open|filtered dhcpc
```

## 变体与关联

- **同文件另一漏洞**：CVE-2016-5610 `dhcp_decode_request()` 未校验 `bp_hlen` 的 `memcpy` 堆溢出（见库内对应卡）。
- **同组件其他 NAT 卡**：`binary-pwn-sandbox-escape-virtualbox-nat-tftp-backslash-dir-traversal`（VirtualBox NAT TFTP 目录穿越）；`binary-pwn-sandbox-escape-qemu-slirp-ip-reass-delta-mbuf-len-arbitrary-write-timer-escape`（QEMU slirp 类似 NAT 实现的溢出）。
- **变体**：`DHCPREQUEST/INFORM` 等其它 `dhcp_find_option` 调用点（REQ_ADDR/SRV_ID/MSG_TYPE/PARAM_LIST）也可走越界读，但未必回到 guest；本链用 DHCPDECLINE 是因为它把越界指针当 req_ip 并触发 ARP 广播，形成回显。

## 检测与防御

- 升级 VirtualBox 至 5.0.28 / 5.1.8 及以上（修复 dhcp_find_option 边界校验）。
- 不受信任的 guest 不用 NAT 网络；主机侧对 slirp 启动做最小化（无 NAT 即无攻击面）。
- 检测：guest 发出 `bp_vend` 无 END 标签 / 全 PAD、异常 `bp_hlen` 的 DHCP 报文；guest 接口上出现指向随机 IP 的 ARP 请求（异常 who-has）；slirp 进程崩溃。
