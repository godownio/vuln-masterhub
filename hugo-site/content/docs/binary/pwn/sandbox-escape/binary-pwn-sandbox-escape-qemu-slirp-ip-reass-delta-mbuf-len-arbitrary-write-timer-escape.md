---
id: binary-pwn-sandbox-escape-qemu-slirp-ip-reass-delta-mbuf-len-arbitrary-write-timer-escape
title: QEMU SLiRP 分片重组指针错算（CVE-2019-14378）：ip_reass 的 m_ext/delta 偏移错位写 m_len 得任意写，伪造 QEMUTimer 回调实现虚拟机逃逸
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: qemu-slirp-ip-reass-delta-mbuf-len-arbitrary-write-timer-escape
tags:
- qemu
- virtualization
- escape
- slirp
- ip-fragmentation
- ip-reass
- mbuf
- heap
- arbitrary-write
- qemu-timer
- cve-2019-14378
cve:
- CVE-2019-14378
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1281
  verified_at: '2026-12-15T01:42:10+08:00'
  notes: 已对照原文核对：CVE-2019-14378、ip_reass delta 错算、m_cat m_len 任意写、ICMP 泄漏、QEMUTimer/main_loop_tlg 回调链均与原文一致；原文无受影响版本区间、无完整 PoC（引用公开 exploit），卡内已注明。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-qemu-slirp-ip-reass-delta-mbuf-len-arbitrary-write-timer-escape/
draft: false
kb_aliases:
- CVE-2019-14378
- SLiRP 虚拟机逃逸
- ip_reass delta
- mbuf m_ext m_dat
- m_cat m_len 任意写
- QEMUTimer 回调劫持
- main_loop_tlg
- QEMU IP 分片重组漏洞
- QEMU 网络后端逃逸
---

## 一句话结论

QEMU 默认用户网络后端 SLiRP 在重组大型 IPv4 分片时，`ip_reass()` 用 `delta = (char *)q - m->m_dat` 把第一片的指针换算到 `m_ext` 外部缓冲区；若第一片因数据过大被分到 `m_ext`（`q` 本来就在 `m_ext` 里），这个偏移算错，`q = m->m_ext + delta` 落到错误地址，随后 `ip->ip_src = fp->ipq_src; ip->ip_dst = fp->ipq_dst;` 以受控的源/目的 IP 在该处写入 8 字节。借助堆布局控制 `delta`，可先改写其它 `mbuf` 的 `m_len`，用 `m_cat()` 里未做检查的 `memcpy(m->m_data + m->m_len, ...)` 升级为任意写；再用 SLiRP 会原样回应 ICMP echo 的特点泄漏宿主数据绕过 ASLR，最后伪造 `QEMUTimer`（cb=system，opaque=参数）并覆盖 bss 中的 `main_loop_tlg` 定时器列表指针，让 QEMU 主循环调用伪造回调，从 guest 逃逸到宿主执行代码。

## 原理

- **QEMU 网络分层**：虚拟网卡（如 e1000 PCI）与前端的网络后端（默认 SLiRP 用户网络）交互；对分片 IP 包，SLiRP 需先重组再处理，重组由 `ip_reass(Slirp *slirp, struct ip *ip, struct ipq *fp)` 完成。
- **mbuf 结构**：`struct mbuf` 头部有 `m_next/m_prev/...`、`m_size`、`m_data`、`m_len`、`m_ext`、内联的 `m_dat[]`。`m_get` 分配 mbuf（约 0x670，内部 `g_malloc(0x668)`）；数据放不下 `m_dat` 时（`pkt_len + TCPIPHDR_DELTA + 2 > 0x608`）由 `m_inc`/`g_realloc` 分配外部缓冲区 `m_ext` 并把数据搬过去；`m_cat(m, n)` 把后续分片 `memcpy(m->m_data + m->m_len, n->m_data, n->m_len)` 拼进第一片并 `m_free(n)`。
- **漏洞点**：重组完成后：
  ```c
  if (m->m_flags & M_EXT) {
      int delta = (char *)q - m->m_dat;
      q = (struct ipasfrag *)(m->m_ext + delta);
  }
  ```
  代码假定第一片的 `q`（`frag_link.next`，指向第一片数据区内嵌的 `ipasfrag` 头）位于 `m_dat` 内，所以 `q - m_dat` 是它在 mbuf 内的偏移。若第一片很大、`q` 实际在 `m_ext` 里，`delta` 变成 `某个堆地址 - &mbuf.m_dat`，`m_ext + delta` 指向别处。
- **受控 8 字节写**：随后的
  ```c
  ip = fragtoip(q); ip->ip_len = next; ip->ip_tos &= ~1;
  ip->ip_src = fp->ipq_src; ip->ip_dst = fp->ipq_dst;
  ```
  把第一片的源/目的 IP（攻击者可控的 4+4 字节）写到算错的 `ip` 结构对应字段；地址落在未映射区就崩。
- **控制堆与 delta**：分片包每次分配一个 mbuf（+0x670），第一个分片再分配一个重组队列 mbuf（`ip_off & IP_MF` → 另 malloc 0x670），大包再 malloc `pkt_len + TCPIPHDR_DELTA + 2` 的 `m_ext`。通过堆喷/排布 padding 让 `delta = -padding`，则 `q = m_ext - padding` 精确指向目标（如另一 mbuf 的字段）。
- **升级为任意写**：直接覆盖 `m_data` 会遇对齐/偏移问题，改为覆盖另一个 `mbuf` 的 `m_len`：`m_cat` 的 `memcpy(m->m_data + m->m_len, n->m_data, n->m_len)` 不做边界检查，`m_data + m_len` 可指向「目标 mbuf 的 `m_data` 字段」；再触发该目标 mbuf 的重组，把它的 `m_data` 改写成任意地址，最后由它的分片数据向该地址写入 → 任意写。
- **泄漏（绕 ASLR/PIE）**：SLiRP 网关会对 ICMP echo 请求原样回显 payload。用任意写在堆上伪造 ICMP 报头，发送带 MF 位的 ICMP 请求并部分覆盖某 mbuf 的 `m_data` 指向伪造报头，再发 MF=0 的分片结束请求，宿主回显的数据即泄漏的宿主内存。
- **代码执行**：`QEMUTimer { expire_time; timer_list; cb; opaque; next; scale; }`，QEMU 主循环遍历 `main_loop_tlg`（bss 中的 `QEMUTimerList *` 数组），到期即调用 `cb(opaque)`。伪造 `QEMUTimer`（cb=system、opaque=命令串）→ 放进伪造的 `QEMUTimerList` → 任意写把 `main_loop_tlg` 的条目改成指向伪造 List，等定时器到期即执行。
- **为什么成立**：根因是把「指向重组数据头的指针」与「mbuf 内联缓冲区基址」相减得到的偏移当作布局不变量，而 `m_ext` 分配破坏了这一前提；攻击者以堆布局控制差值，再借 `m_cat` 无检查的指针+长度 memcpy 放大为任意读写，最终落到定时器函数指针。

## 触发条件

- QEMU 使用 SLiRP 用户网络后端（默认 `-net`/`-nic user` 等，guest 通过虚拟网卡发包）且未打 CVE-2019-14378 补丁。
- guest 可向网络后端发送任意 IPv4 分片（能控制分片内容、ID、MF/offset 与源/目的 IP）。
- 攻击者能观察/推算 SLiRP 的堆分配（本地同版本 QEMU 复现或堆喷稳定布局）。
- 目标 QEMU 进程 ASLR 下需先泄漏（用 ICMP 回显）；可写 bss 中的 `main_loop_tlg`。

## 利用步骤

1. 信息收集与本地复现：确认 QEMU 版本与 SLiRP 后端，按 `ip_reass` 错位点在同版本 QEMU 上调试确认 `m_ext`/`m_dat` 布局。
2. 堆布局控制：用分片包/大包触发 `m_get`（0x670）、`m_ext`（`pkt_len + TCPIPHDR_DELTA + 2`）与重组队列 mbuf 分配，堆喷后让 `delta` 可预测（`delta = -padding`）。
3. 受控写：用大分片使第一片落入 `m_ext` 触发漏洞，把 `ip_src`/`ip_dst` 精确写到目标（先改写另一 mbuf 的 `m_len`）。
4. 任意写：按原文的 0xdead / 0xcafe 两路分片流程——`0xdead`(MF=1)、`0xcafe`(MF=1) → 漏洞覆盖 `0xcafe` 的 `m_len` 使其 `m_data + m_len` 指向 `0xdead` 的 `m_data` → 发 `0xcafe`(MF=0) 触发 `m_cat` 改写 `0xdead` 的 `m_data` 为任意地址 → 发 `0xdead`(MF=0) 把内容写到该地址。
5. 泄漏：用任意写堆上伪造 ICMP 报头，按原文字段部分覆盖 `m_data`，以 MF 位分片的 ICMP echo 诱使 SLiRP 回显宿主数据，推出 ASLR/PIE 基址。
6. 代码执行：在已知地址伪造 `QEMUTimer`（`cb=system`，`opaque=命令`）与 `QEMUTimerList`，用任意写替换 `main_loop_tlg` 中对应项，等待定时器到期触发 `system(opaque)`，完成虚拟机逃逸。

## PoC

漏洞核心代码（slirp `ip_reass`）：

```c
if (m->m_flags & M_EXT) {
    int delta = (char *)q - m->m_dat;
    q = (struct ipasfrag *)(m->m_ext + delta);
}
...
ip = fragtoip(q);
ip->ip_len = next;
ip->ip_tos &= ~1;
ip->ip_src = fp->ipq_src;
ip->ip_dst = fp->ipq_dst;
```

任意写升级（slirp `m_cat`，`m_len` 无边界检查）：

```c
memcpy(m->m_data + m->m_len, n->m_data, n->m_len);
```

定时器伪造结构：

```c
struct QEMUTimer { int64_t expire_time; QEMUTimerList *timer_list; QEMUTimerCB *cb; void *opaque; QEMUTimer *next; int scale; };
```

分片操作流程（原文，0xdead / 0xcafe 为两个 IP 分片的 ID）：

1. 发 `0xdead`、MF=1 的分片；2. 发 `0xcafe`、MF=1 的分片；3. 触发漏洞覆盖 `0xcafe` 的 `m_len`，使 `m_data + m_len` 指向 `0xdead` 的 `m_data`；4. 发 `0xcafe`、MF=0 分片触发 `m_cat`，用目标地址覆盖 `0xdead` 的 `m_data`；5. 发 `0xdead`、MF=0 分片，其内容写入目标地址。

（原文只给出思路与关键代码，完整 exploit 见原文引用的公开仓库；本卡不含完整 PoC。）

## 变体与关联

- 关联：[[binary-pwn-sandbox-escape-qemu-vexx-cmb-offset-oob-timer-callback-escape]]（同为 QEMU 逃逸并最终劫持 QEMUTimer 回调，但入口是越界 MMIO）、[[binary-pwn-sandbox-escape-bhyve-e82545-udp-tso-checksum-oob-stack-rop]]（网卡模拟校验和 OOB）等网络设备/后端类逃逸卡；QEMU 逃逸卡均归 binary/pwn/sandbox-escape。
- 变体：`m_cat` 无检查的 `m_data + m_len` 也可不覆盖 `m_data` 而组合其它相对写目标；泄漏通道也可换 ICMP 之外由 SLiRP 原样回显的协议。
- 边界：QEMU 已修复该 `delta` 计算后不再有错位原语；`-net none` 或非 SLiRP 后端（tap/bridge 由宿主内核处理）不经过 slirp `ip_reass`；无泄漏则 ASLR 下难以完成 `main_loop_tlg` 覆写。

## 检测与防御

- 升级 QEMU 到修复 CVE-2019-14378 的版本；或避免使用 SLiRP 用户网络（改用 tap/bridge，或按需禁用分片重组相关路径）。
- 对 guest 侧异常分片（超大第一片、伪造源/目的 IP、大量同 ID 分片喷堆）做监控；宿主机对 QEMU 进程开启 ASLR + 只读/最小权限。
- 防御逆向角度：审计 slirp 中 `m_ext`/`m_dat` 指针算术（`delta = q - m_dat` 这类偏移换算）与 `m_cat` 的 `memcpy` 缺边界检查；对 mbuf 长度字段做不变量校验。
- 检测：QEMU 主循环调用 `system`/异常 `cb(opaque)`、`main_loop_tlg` 内存被改写、SLiRP 大量 ICMP echo 泄漏包可作为线索。
