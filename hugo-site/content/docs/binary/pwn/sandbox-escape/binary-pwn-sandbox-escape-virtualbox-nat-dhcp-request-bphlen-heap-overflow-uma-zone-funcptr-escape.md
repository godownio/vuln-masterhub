---
id: binary-pwn-sandbox-escape-virtualbox-nat-dhcp-request-bphlen-heap-overflow-uma-zone-funcptr-escape
title: VirtualBox NAT DHCPREQUEST 未校验 bp_hlen 致 BOOTPClient 数组堆溢出（CVE-2016-5610）：填满 16 个 client 项后溢出相邻 uma_zone 函数指针表，NAT/EMT 线程取 RIP 虚拟机逃逸
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: virtualbox-nat-dhcp-request-bphlen-heap-overflow-uma-zone-funcptr
tags:
- virtualbox
- nat
- dhcp
- bootp
- slirp
- heap-overflow
- uma-zone
- function-pointer
- sandbox-escape
- vm-escape
cve:
- CVE-2016-5610
severity: high
confidence: high
status: verified
affected_versions: VirtualBox < 5.0.28 / < 5.1.8
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1295
  verified_at: '2026-12-15T07:19:34+08:00'
  notes: 已对照原文全文核对（原文无图）：dhcp_decode_request() RENEWING/INIT_REBOOT 分支 Assert 不编译 + memcpy(bc->macaddr, bp->bp_hwaddr, bp->bp_hlen)、NB_ADDR=16 的 BOOTPClient 数组、初始化第 0 项被 guest 占用、另发 14 个 DHCPREQUEST(10.0.2.16-10.0.2.30) 后第 15 个溢出、Ubuntu 16.04 + VirtualBox 5.0.26 相邻 uma_zone 布局及 ZONE_MAGIC 0xdead0002、poc 日志与 gdb SIGSEGV call QWORD PTR [rbx+0x70] / [rbx+0x70]=0xdeadbeef00000000 均与原文一致；受影响版本原文明确为 5.0.28、5.1.8 之前，已 set-versions。原文只到 RIP 控制未给完整逃逸 exp，卡片已如实说明。dedup 仅自身 duplicate，related 候选（CVE-2016-5611、VirtualBox TFTP、VMware UHCI VBoxSCSI 等）CVE/根因不同，dedup_review 成立；dup-scan.json 不涉及本卡。无比赛名，无 sources 字段，domain=binary 与 path 首段一致。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-virtualbox-nat-dhcp-request-bphlen-heap-overflow-uma-zone-funcptr-escape/
draft: false
kb_aliases:
- CVE-2016-5610
- VirtualBox NAT DHCP 堆溢出
- bp_hlen 未校验 memcpy 溢出
- BOOTPClient 数组溢出
- uma_zone 函数指针覆盖
- VirtualBox 虚拟机逃逸
- bootp.c 堆溢出逃逸
---

## 一句话结论

VirtualBox NAT 的 host 侧 slirp DHCP 服务器处理 guest 发来的 `DHCPREQUEST` 时，`RENEWING`/`INIT_REBOOT` 分支直接 `memcpy(bc->macaddr, bp->bp_hwaddr, bp->bp_hlen)` 而未校验 guest 可控的 `bp_hlen`（`Assert(bp_hlen == ETH_ALEN)` 在 release 构建不编译）：bp_hlen 最大 255，从 16 字节的 `bp_hwaddr` 拷入 6 字节的 `BOOTPClient.macaddr`，溢出 16 项 `pbootp_clients` 数组。guest 先发 14 个不同请求填满 15 个可用 client 项，再发第 15 个 DHCPREQUEST 并把 bp_hlen 拉到最大，即可溢出到相邻的 `uma_zone` 结构（`ZONE_MAGIC 0xdead0002`），覆盖其 `pfCtor/pfDtor/pfInit/pfFini/pfAlloc/pfFree` 函数指针，在 NAT 线程或 vCPU EMT 线程中拿到 RIP 控制权（原文 gdb：崩溃在 `call QWORD PTR [rbx+0x70]`，被覆盖值 `0xdeadbeef00000000`）。

## 原理

- **攻击面**：VirtualBox NAT 网络（默认配置）自带 host 侧 slirp DHCP 服务器（`10.0.2.2`），解析逻辑位于 `src/VBox/Devices/Network/slirp/bootp.c`。
- **根因**：`dhcp_decode_request()` 在 `DHCPREQUEST` 的 `RENEWING` / `INIT_REBOOT` 分支：
  ```c
  Assert((bp->bp_hlen == ETH_ALEN));
  memcpy(bc->macaddr, bp->bp_hwaddr, bp->bp_hlen);
  ```
  - `Assert` 在 release 构建中被编译掉（无运行时检查）；
  - `bp_hlen` 是 guest 在 BOOTP 包头里完全可控的 1 字节（最大 255），`bp_hwaddr` 在包内只有 16 字节而 `BOOTPClient.macaddr` 只有 6 字节 → `memcpy` 越写 255 字节。
- **为什么要填满数组**：slirp 用 `pData->pbootp_clients = RTMemAllocZ(sizeof(BOOTPClient) * NB_ADDR)`（`NB_ADDR=16`）跟踪已分配的 IP；`BOOTPClient` 结构体不大（整个数组 > 300 字节），从中间项溢出只会踩到下一项，无意义。VM 初始化时第 0 项已被 guest 自身（`10.0.2.15`）占用；guest 可以再发 14 个带不同信息的 `DHCPREQUEST`（请求 `10.0.2.16 … 10.0.2.30`）把 1..14 项填满；处理第 15 个 DHCPREQUEST 时该 client 落在数组最后一项 15，bp_hlen 拉到最大即可从数组末尾溢出到相邻对象。
- **相邻对象**：在 Ubuntu 16.04 + VirtualBox 5.0.26 上，`pbootp_clients` 之后相邻的是 `zone.h` 定义的 `uma_zone` 结构（`#define ZONE_MAGIC 0xdead0002`）——它带 `PNATState pData; RTCRITSECT csZone; name/size; ctor_t pfCtor; dtor_t pfDtor; zinit_t pfInit; zfini_t pfFini; uma_alloc_t pfAlloc; uma_free_t pfFree; …` 一大批函数指针，被 `misc.c` 的 UMA 模拟函数调用。覆盖这些指针即可让 NAT 线程或 vCPU EMT 线程中的某次 `pfCtor/pfDtor/...` 调用跳到攻击者指定的地址。
- **原文证据**：poc 日志 `Requesting IP address : 10.0.2.16 … 10.0.2.30` → `Overflowing bootp_clients into uma_zone structure…`；gdb 在 `Thread 11 "EMT"` 收到 SIGSEGV，`=> call QWORD PTR [rbx+0x70]`，`rbx` 指向被覆盖的 uma_zone（内容含 `"CCCCCCCC"`、`'BBBB'` 填充），`[rbx+0x70] = 0xdeadbeef00000000`——说明溢出可控地覆盖了函数指针并被 slirp 调用。
- **为什么成立**：guest 对 DHCP 报文（含 bp_hlen/bp_hwaddr）有完全控制权；host slirp 在 release 构建缺乏长度校验，`memcpy` 以不可信长度写入固定小缓冲区；溢出的对象正好是带函数指针表的 `uma_zone`。

## 触发条件

- 受影响版本：VirtualBox 5.0.28 之前、5.1.8 之前（原文明确标注）。
- 网卡为 NAT 模式（默认网络配置），guest 能构造/发送原始 DHCP 报文（raw socket 或 UDP）。
- 触发路径命中 `dhcp_decode_request()` 的 `RENEWING` / `INIT_REBOOT` 分支（DHCPREQUEST 的 ciaddr/状态可控）。
- 溢出后用 UMA zone 的操作（分配/释放）触发被覆盖的函数指针。

## 利用步骤

1. **填满 BOOTPClient 数组**：VM 初始化已占用 index 0（guest IP 10.0.2.15）；guest 依次发 14 个带不同信息（不同 MAC/IP 请求）的 `DHCPREQUEST`，请求 `10.0.2.16 … 10.0.2.30`，把数组项 1..14 填满。
2. **溢出**：发第 15 个 `DHCPREQUEST`（落入数组最后一项 index 15），把 `bp_hlen` 设为最大（255）并构造 `bp_hwaddr` 之后的数据：原文用 `"BBBB"`/`"CCCC"` 标记填充、`0xdeadbeef…` 占位覆盖相邻 `uma_zone` 的函数指针（pfCtor/pfDtor/pfInit/pfFini/pfAlloc/pfFree）。
3. **触发调用**：等待/制造 slirp 对 uma_zone 的 ctor/dtor/alloc/free 调用（NAT 线程或 vCPU EMT 线程），被覆盖的函数指针将被调用。
4. **拿到 RIP**：原文 gdb 显示 `call QWORD PTR [rbx+0x70]` 处 SIGSEGV，`rbx` 为 uma_zone 指针，`[rbx+0x70] = 0xdeadbeef00000000`（可控）。
5. **逃逸**：把函数指针指向 ROP / shellcode（结合泄漏地址）即可从 guest 逃逸到 host（原文只展示到 RIP 控制）。

## PoC

无完整可执行 PoC 源码（原文给出 PoC 程序运行日志与 gdb 崩溃现场）：

```text
$ sudo ./poc enp0s3
poc: [+] Using interface enp0s3...
poc: [+] Sending DHCP requests...
poc: [+] Current IP address : 10.0.2.15
poc: [+] Requesting IP address : 10.0.2.16
...
poc: [+] Requesting IP address : 10.0.2.30
poc: [+] Overflowing bootp_clients into uma_zone structure…
```

```text
Thread 11 "EMT" received signal SIGSEGV, Segmentation fault.
RIP: ... call QWORD PTR [rbx+0x70]
RBX: 0x7fd1f05ea330 ("CCCCCCCC", 'B' , "\b")
RSI: 0x42424242 ('BBBB')
(gdb) x/gx $rbx+0x70
0x7fd1f05ea3a0: 0xdeadbeef00000000
```

## 变体与关联

- **同文件另一漏洞**：CVE-2016-5611 `dhcp_find_option()` 越界读 + ARP 泄漏（见库内对应卡），可为逃逸提供 host 地址泄漏。
- **同组件其他卡**：`binary-pwn-sandbox-escape-virtualbox-nat-tftp-backslash-dir-traversal`（VirtualBox NAT TFTP 目录穿越）；`binary-pwn-sandbox-escape-virtualbox-lsilogic-vboxscsi-hgcm-phgcmport-rop`（VBoxSCSI 设备逃逸）。
- **变体**：其他 guest 可控长度字段的 `memcpy`（bp_hlen 之外）在其他分支/版本；不同版本相邻对象不同（原文为 Ubuntu 16.04 / 5.0.26 的 uma_zone），需要按版本重找相邻指针表。

## 检测与防御

- 升级 VirtualBox 至 5.0.28 / 5.1.8 及以上（修复 bp_hlen 校验）。
- 不受信任 guest 不要用 NAT 网络；或主机侧禁用 slirp DHCP。
- 检测：DHCPREQUEST 中 `bp_hlen != 6`、连续大量来自同一 guest 的 DHCPREQUEST（填表行为）、slirp/VBoxDD 进程/EMT 线程异常崩溃（SIGSEGV 在 UMA zone 相关调用点）。
