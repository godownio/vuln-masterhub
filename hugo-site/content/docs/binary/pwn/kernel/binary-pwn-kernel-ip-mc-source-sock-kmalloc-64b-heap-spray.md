---
id: binary-pwn-kernel-ip-mc-source-sock-kmalloc-64b-heap-spray
title: 内核 64 字节堆喷原语：setsockopt IP_ADD_SOURCE_MEMBERSHIP 触发 ip_mc_source 的 sock_kmalloc(64)，首 8 字节固定 0x000000010000000a 可 mmap 复用为指针
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-ip-mc-source-sock-kmalloc-64-heap-spray
tags:
- kernel
- pwn
- linux-kernel
- heap-spray
- uaf
- sock-kmalloc
- multicast
- exploitation-primitive
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1455
  verified_at: '2026-12-21T04:55:32+08:00'
  notes: 已对照原文核对：setsockopt(IP_ADD_SOURCE_MEMBERSHIP)→ip_mc_source 的 sock_kmalloc(sk, IP_SFLSIZE(count), GFP_KERNEL) 分配 64 字节，gdb x/30gx 显示首 8 字节 0x000000010000000a 其余为 0，可 mmap 当指针用（Heap_Spray_Addr），偏移 0x28 由线程抢写函数指针，均与原文及截图一致；原语不绑定具体漏洞，原文未给出受影响版本，未设 affected_versions 正确；未验证点：仅在 qemu 内核 4.10.6 上由原文确认，其他内核查分需重验
url: /docs/binary/pwn/kernel/binary-pwn-kernel-ip-mc-source-sock-kmalloc-64b-heap-spray/
draft: false
kb_aliases:
- ip_mc_source 堆喷
- IP_ADD_SOURCE_MEMBERSHIP 堆喷
- sock_kmalloc 64 字节堆喷
- 4294967306
- 组播源地址堆喷
- IP_SFLSIZE sock_kmalloc
---

## 一句话结论

需要「64 字节、除首字段外可控」的内核堆喷时，可对大量 socket 执行 `setsockopt(IPPROTO_IP, IP_ADD_SOURCE_MEMBERSHIP, ...)` 触发 `ip_mc_source`：其中的 `sock_kmalloc(sk, IP_SFLSIZE(count), GFP_KERNEL)` 恰好分配 64 字节（kmalloc-64），块内除首 8 字节外全为 0，首 8 字节固定为 `0x000000010000000a`；该固定值是一个可以 `mmap` 的低地址，因此正好可当作指向用户态伪对象的指针使用。

## 原理

- **需求背景**：原文的 UAF 利用要求堆喷块 64 字节、且至少能控制块内前 8 字节、块中无其他干扰内核流程的数据；作者试过 `sendmmsg` 堆喷，始终无法控制前 8 字节而放弃。
- **调用链**：`setsockopt(IP_ADD_SOURCE_MEMBERSHIP)` → `ip_setsockopt` → `do_ip_setsockopt` → `ip_mc_source`；`ip_mc_source` 在新建/扩容源过滤列表时执行 `newpsl = sock_kmalloc(sk, IP_SFLSIZE(count), GFP_KERNEL)`（`count` 以 `IP_SFBLOCK` 为单位递增）。
- **尺寸**：调试确认该路径刚好分配 64 字节（kmalloc-64），满足堆喷的尺寸条件。
- **内容**：gdb `x/30gx` 查看该块：首 8 字节固定为 `0x000000010000000a`，其余全为 0——除首字段外没有会干扰内核执行的杂数据。
- **首字段不可控但可用**：首 8 字节不能由用户选定，但它是已知固定值；`0x000000010000000a` 位于用户可 `mmap` 的低地址空间（0x100000000 附近页），把它映射下来后，UAF 中把块首字段当指针解引用时就会落到攻击者的映射区，可在那里布置受控数据/指针。原文把 `Heap_Spray_Addr` 定义为 `0x000000010000000a`，并让一个线程循环把待劫持的函数指针写到 `Heap_Spray_Addr + 8*5`（偏移 0x28）处。
- **对比旧方案**：原文前一版 exp 用 IPv6 的 `MCAST_JOIN_GROUP`（组播地址 `ff02:abcd:0:0:0:0:0:1` 使首 8 字节携带该地址，`Heap_Spray_Addr=0xcdab02ff`）得到同样效果；改用 IPv4 的 `IP_ADD_SOURCE_MEMBERSHIP` 路径后首值变为 `0x000000010000000a`，思路一致。
- **边界**：这是原语级手法，需要配合具体 UAF（本卡不绑定漏洞）；首 8 字节内容不可选，若被复用对象首字段不是会被解引用的指针、或需要精确的非指针值，则不适用；不同内核版本 `ip_mc_source` 的分配大小与字段布局需重新用 gdb 确认；原文在 qemu + 内核 4.10.6 测试。

## 触发条件

- 需要 64 字节（kmalloc-64）堆喷回收某个 UAF 块，被复用对象允许「首 8 字节为固定的可 mmap 地址」或该字段恰好会被当作指针解引用。
- 进程能创建大量 socket（原文 `SPRAY_SIZE=5000`）并加入组播组。
- 用户态能把 `0x000000010000000a` 所在页 `mmap` 下来（不被 `mmap_min_addr` 等阻断）。

## 利用步骤

1. 准备 `SPRAY_SIZE` 个 `socket(PF_INET6, SOCK_STREAM, 0)` 并以 `setsockopt(SOL_IP, MCAST_JOIN_GROUP, ...)` 加入组播组（原文组地址 10.10.2.224）。
2. 按具体漏洞制造 UAF。
3. 对每个 socket 调 `setsockopt(IPPROTO_IP, IP_ADD_SOURCE_MEMBERSHIP, &ip_mreq_source{imr_multiaddr=10.10.2.224, ...})`，触发 `ip_mc_source` 的 `sock_kmalloc(64)` 大量分配，回收悬空块。
4. 在用户态 `mmap` `0x000000010000000a` 所在页并布置伪对象，在需要被调用的函数指针偏移处（原文偏移 0x28）写入目标 gadget（原文由另一线程持续写入）。
5. 触发 UAF 路径，使内核使用被喷中的 64 字节块。

## PoC

```c
#define SPRAY_SIZE       5000
#define Heap_Spray_Addr  0x000000010000000a   /* 堆喷块首 8 字节的固定值，可 mmap */
int sockfd[SPRAY_SIZE];

void spray_init(void) {
    struct group_req group;
    struct sockaddr_in *psin;
    memset(&group, 0, sizeof(group));
    psin = (struct sockaddr_in *)&group.gr_group;
    psin->sin_family = AF_INET;
    psin->sin_addr.s_addr = htonl(inet_addr("10.10.2.224"));
    for (int i = 0; i < SPRAY_SIZE; i++) {
        sockfd[i] = socket(PF_INET6, SOCK_STREAM, 0);
        setsockopt(sockfd[i], SOL_IP, MCAST_JOIN_GROUP, &group, sizeof(group));
    }
}

void heap_spray(void) {
    struct ip_mreq_source mreqsrc;
    memset(&mreqsrc, 0, sizeof(mreqsrc));
    mreqsrc.imr_multiaddr.s_addr = htonl(inet_addr("10.10.2.224"));
    for (int j = 0; j < SPRAY_SIZE; j++)
        setsockopt(sockfd[j], IPPROTO_IP, IP_ADD_SOURCE_MEMBERSHIP, &mreqsrc, sizeof(mreqsrc));
}
```

## 变体与关联

- 同文的 SMEP 绕过整链（CVE-2017-8890）见 [[binary-pwn-kernel-cve-2017-8890-uaf-xchg-eax-esp-pivot-cr4-ret2usr]]，本原语是其中的 UAF 回收手段。
- 其他内核堆喷原语：msgsnd/msg_msg（0x30 头不可控）[[binary-pwn-kernel-msgsnd-msg-msg-heap-spray-primitive]]、sendmsg msg_control、userfaultfd+setxattr [[binary-pwn-kernel-userfaultfd-setxattr-heap-spray-primitive]]、timer_list add_key [[binary-pwn-kernel-timer-list-function-hijack-add-key-spray]]、buddy page spray [[binary-pwn-kernel-buddy-page-spray-packet-tx-ring]]。
- 变体：IPv6 `MCAST_JOIN_GROUP` 路径（原文旧 exp，首值编码自组播地址）；原文的 `sock_kalloc` 调用图里另有 `ip_mc_msfilter`、`ip6_mc_source`、`ipv6_sock_mc_join`、`hash_alloc_result`、`ipv6_dup_options` 等可分配同族块，可按目标内核挑选固定首值不同的路径。

## 检测与防御

- 检测：单进程创建数千 socket 并批量 `IP_ADD_SOURCE_MEMBERSHIP`/`MCAST_JOIN_GROUP`；进程 `mmap` 固定低地址（0x100000000 附近）且带执行权限的页。
- 防御：及时修复被利用的内核 UAF；开启 kmalloc 随机化/FREELIST 加固等缓解；限制低地址 `mmap` 与异常大批量的组播 `setsockopt`。
