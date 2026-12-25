---
id: binary-pwn-kernel-timer-list-function-hijack-add-key-spray
title: timer_list 函数指针劫持提权原语：UAF 后 add_key user_key_payload 堆喷覆盖 packet_sock 内 timer_list.function/data（偏移 0x35E），定时器到期经 call_timer_fn 调任意内核函数
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-timer-list-function-pointer-hijack-add-key-spray
tags:
- linux-kernel
- heap
- uaf
- timer-list
- function-pointer
- add-key
- user-key-payload
- packet-sock
- smep-bypass
- privilege-escalation
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1390
  verified_at: '2026-12-19T17:50:24+08:00'
  notes: 已对照原文与全部25张截图核对：timer_list 结构/偏移0x370、add_key user_key_payload 24字节头与数据偏移0x12、0x35E+0x12=0x370、gdb 地址与函数值（set_memory_rw/register_sysctl_table/native_write_cr4,0x406e0）均与原文一致；已修正两处 gdb 结构体地址与前缀。原文未明确给出受影响内核版本，未设 affected_versions。dedup 复查仅命中自身与同文兄弟卡，无重复。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-timer-list-function-hijack-add-key-spray/
draft: false
kb_aliases:
- timer_list 函数指针覆盖
- 覆盖 timer_list.function
- packet_sock retire_blk_timer
- add_key 堆喷 1408
- call_timer_fn 任意调用
- timer_list 提权
---

# 一句话结论

内核 UAF 利用中，被释放对象若含 `struct timer_list`（典型为 `packet_sock` 的 `retire_blk_timer`，在 packet_sock 内偏移 0x370），可用 `add_key("user", ...)` 分配的 `user_key_payload` 堆喷回收该 kmalloc-2048 槽，覆盖 `timer_list.function` 为任意内核函数、`data` 为参数；定时器到期时定时器 softirq 的 `call_timer_fn(timer, fn, data)` 就以 `data` 调用该函数，等价「单参数任意内核函数调用」——常用 `set_memory_rw(VSYSCALL页)`、`register_sysctl_table(ctl_table)`、`native_write_cr4(0x406e0)`（一次关 SMEP+SMAP）。

# 原理

- **timer_list 结构**：`hlist_node entry; unsigned long expires; void (*function)(unsigned long); unsigned long data; u32 flags; int slack; ...`。定时器到期时内核执行 `function(data)`——function 与 data 都是普通成员，被 UAF 改写即被控制。
- **被覆盖的对象与偏移**：`packet_sock` 结构体（约 1920 字节，走 kmalloc-2048）里的 `rx_ring.prb_bdq` 等包含 `retire_blk_timer`（TPACKET_V3 时经 `prb_setup_retire_blk_timer → init_timer` 初始化）。`timer_list` 相对 `packet_sock` 的偏移是 0x370（gdb：`print *(struct timer_list*)0xffff8800783cab70` 可见 `function=set_memory_rw, data=0xfffffffff600000（vsyscall 页）, expires=0xfffffa280, flags=0x1`）。
- **add_key 堆喷布局**：`add_key("user", "wtf", buf, datalen, -2)` 走 `user_preparse`，先 `kmalloc(sizeof(*upayload) + datalen)`，头部 `user_key_payload` 为 24 字节（`rcu_head` 16 + `unsigned short datalen` + 数据从偏移 0x12 起：`0x35E + 0x12 = 0x370`）。因此 exploitbuf 1408 字节、传 `datalen = 1408 - 24`，在数据区偏移 0x35E 放 `timer_list`（`function` / `data` / `flags=1` / 合适的 `expires`）即可与 packet_sock 的 2048 缓存对齐覆盖。
- **触发**：`__run_timers → call_timer_fn(timer, fn, data)`，gdb trace 可见 `call_timer_fn(fn=<set_memory_rw>, data=0xfffffffff600000) → set_memory_rw(addr=0xfffffffff600000, ...)`；对 `native_write_cr4` 则 `function=native_write_cr4, data=0x406e0`（CR4 置位写入，清除 SMEP/SMAP 位）。
- **为什么能当“任意调用”**：`call_timer_fn` 以 `data` 作为唯一参数调用 `function`；选用的内核函数同样只吃一个参数（页地址 / 结构体指针 / CR4 值）即可。攻击者需绕过 KASLR 才知道函数地址（由其它泄漏步骤提供）。
- **为什么优于纯 ROP 禁 SMEP**：`native_write_cr4` 一次可同时关闭 SMEP 与 SMAP，之后即可 ret2usr 直接调用户态提权函数（`commit_creds(prepare_kernel_cred(0))`），比 stack pivot + ROP 仅关 SMEP 更稳定。

# 触发条件

- 存在含 timer_list 的对象被释放后定时器仍留在内核队列（或悬空指针可再触发）的 UAF；漏洞可让攻击者在这个窗口做堆喷。
- 目标内核可创建 AF_PACKET / 触发 TPACKET_V3 定时器（或其它可控 timer_list 对象），且该对象来自攻击者可喷的 kmalloc 档（如 packet_sock → kmalloc-2048）。
- `add_key` 可用（CONFIG_KEYS，user key type 普通用户可建）；`datalen` 上限内可控数据。
- 已获得（或可泄漏）KASLR 基址与目标内核函数地址。

# 利用步骤

1. 触发 UAF，使含 `timer_list` 的 packet_sock 被释放而定时器仍在队列（如 CVE-2016-8655 的版本切换竞态）。
2. 构造 1408 字节 spray buffer：`data[0x35E]` 处放 `struct timer_list`（`expires`、`function=目标内核函数`、`data=参数`、`flags=1`），其余填充。
3. 循环 `syscall(__NR_add_key, "user", "wtf", exploitbuf, 1408-24, -2)` 喷 key payload（24 字节头 + 1384 数据 → 2048 档）回收悬空 slot、覆盖 timer_list。
4. 等待定时器到期：softirq `call_timer_fn` 调 `function(data)`。
5. 用法一（CVE-2016-8655）：`function=set_memory_rw, data=VSYSCALL` 把 vsyscall 页改可写，写入伪造 `ctl_table`；再次触发把 `function=register_sysctl_table, data=VSYSCALL+0x850`，注册 `/proc/sys/hack`，写 `/proc/sys/hack` 改 `modprobe_path`，触发 `socket(AF_INET,SOCK_STREAM,132)` 走 `request_module` 以 root 执行本程序。
6. 用法二（CVE-2017-6074/7308）：`function=native_write_cr4, data=0x406e0` 关闭 SMEP/SMAP，再经其它可控函数指针（skb_shared_info 回调 / packet_sock->xmit）ret2usr 调用户态提权函数。

# PoC

```c
#define BUFSIZE 1408
char exploitbuf[BUFSIZE];

void kmalloc(void) {                    /* add_key 堆喷：user_key_payload 头 24 字节 */
    while (1)
        syscall(__NR_add_key, "user", "wtf", exploitbuf, BUFSIZE - 24, -2);
}

/* exploitbuf 内偏移 0x35E 即 timer_list（0x35E + 0x12(data 偏移) = 0x370） */
struct timer_list *t = (struct timer_list *)(exploitbuf + 0x35E);
t->expires  = <合适的 jiffies>;
t->function = <set_memory_rw | register_sysctl_table | native_write_cr4>;
t->data     = <VSYSCALL | ctl_table 指针 | 0x406e0>;
t->flags    = 1;
```

```text
gdb 证据：
(gdb) print *(struct timer_list*)0xffff8800783cab70
function = 0xffffffff8106f370 <set_memory_rw>, data = 0xfffffffff600000
(gdb) print *(struct timer_list*)0xffff8800936b7370
function = 0xffffffff81064550 <native_write_cr4>, data = 0x406e0
trace: call_timer_fn(timer, fn=<set_memory_rw>, data=0xfffffffff600000) -> set_memory_rw(...)
```

# 变体与关联

- 关联：[[binary-pwn-kernel-cve-2016-8655-packet-v3-timer-race-uaf-vsyscall-ctl-table-modprobe]]（TPACKET_V3 定时器竞态 UAF + 本原语两次调用 set_memory_rw/register_sysctl_table）、[[binary-pwn-kernel-cve-2017-6074-dccp-skb-double-free-uaf-cr4-skb-shared-info]]、[[binary-pwn-kernel-cve-2017-7308-packet-ring-tp-sizeof-priv-int-overflow-oob-write-timer-list-xmit]]（后两者用本原语调 `native_write_cr4(0x406e0)` 关 SMEP/SMAP）。
- 关联：[[binary-pwn-kernel-uaf-sendmsg-msg-control-call-hijack-cr4-ret2usr]]（同为 UAF 覆盖函数指针 + native_write_cr4 关 SMEP/SMAP 后 ret2usr，但对象是驱动 chunk 的 call_func 字段、喷法是 sendmsg msg_control）、[[binary-pwn-kernel-smep-bypass-kernel-rop-commit-creds]]（SMEP 未关时的 ROP 替代路线）、[[binary-pwn-kernel-user-key-payload-datalen-oob-read-kaslr-leak]]（user_key_payload 做重叠/泄漏的同族用法）、[[binary-pwn-kernel-buddy-page-spray-packet-tx-ring]]。
- 变体：其它可放 fake timer_list 的喷法（msg_msg、setxattr、sendmsg 等）与其它含 timer_list 的内核对象；被调函数也可换 `modprobe_path` 写、`commit_creds` 包装等单参数函数。
- 边界：内核开启 `CONFIG_TIMER_STATS`/锁依赖会改变 timer_list 大小与偏移需重算；`call_timer_fn` 调用前若 `flags` 不正确会异常；加 KASLR 未泄露则找不到函数地址；timer 调试（debugobjects）可能检测被破坏的 timer 链表。

# 检测与防御

- 修复：及时打补丁堵住 UAF（timer 必须在对象释放前 `del_timer_sync`）；将 `timer_list` 的 function 指针放到只读/校验数据结构或使用更安全的定时器封装。
- 加固：内核开启 KASLR + 不泄漏地址；限制 unprivileged user namespace / 禁用非特权 AF_PACKET；`CONFIG_KEYS` 权限收敛。
- 检测：内核日志中的 timer 异常（`ODEBUG: free active (active state 0) object type: timer_list`、`kernel BUG at kernel/time/timer.c`）、同一进程大量 `add_key` 调用（user key 配额）、softirq 栈异常 `call_timer_fn` 调用非预期地址。
