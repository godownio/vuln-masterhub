---
id: crypto-side-channel-spectre-v1-ebpf-progmap-tailcall-kernel-read
title: Spectre v1（CVE-2017-5753）经 eBPF 读内核内存：prog_map tail_call 投机越界定位地址 + user_mapping_area 2^31 字节别名映射 + 位编码 tail_call 索引缓存时序外泄
type: scenario
domain: crypto
path: crypto/side-channel
technique: spectre-v1-ebpf-progmap-tailcall-kernel-read
tags:
- crypto
- side-channel
- spectre
- cve-2017-5753
- ebpf
- linux-kernel
- speculative-execution
- cache-timing
- tail-call
- bpf-map
cve:
- CVE-2017-5753
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1466
  verified_at: '2026-12-21T09:47:24+08:00'
  notes: 已对照原文与图 01/02 核对：Spectre v1 两数组原语代码、eBPF 载体（Linux 3.18 起、非特权、socket filter 触发、JIT 开/关均可、无 SMAP 依赖）、程序一 prog_map tail_call 投机越界定位（界内索引 tail_call + 长度缓存行弹核）、user_mapping_area 2^15×2^4 页同物理页别名（图 01）、命中后高 33/低 16 位 + 二分 15 位、图 02 地址划分 17/16/15/4/12 位、程序二伪代码（bitmask/bitshift/<<7/base_offset/tail_call）、约 4 秒后 2000 字节/秒 均一致。cve CVE-2017-5753 原文明确提及。dedup 仅自身自比，余为 related（CVE-2019-7308 缓解缺口、v4 SSB、下篇 KVM 攻击卡）非同链，与下篇卡互补不重复；卡内无厂商/团队/作者名。未实测。
url: /docs/crypto/side-channel/crypto-side-channel-spectre-v1-ebpf-progmap-tailcall-kernel-read/
draft: false
kb_aliases:
- eBPF Spectre v1 内核读
- prog_map tail_call 地址探测
- user_mapping_area 别名映射
- bpf_tail_call 投机越界
- eBPF 缓存侧信道读内核
- Spectre 变体1 内核攻击
---

## 一句话结论

Spectre v1（边界检查旁路，CVE-2017-5753）落在 Linux 非特权 eBPF 上可组成"用户态读内核内存"攻击：把 eBPF 字节码作为 socket filter 交内核解释器/JIT 在内核态执行，先用函数指针数组 prog_map 的 bpf_tail_call 投机越界调用加 2^31 字节同物理页别名映射（user_mapping_area）定位 prog_map 地址，再用第二个 eBPF 程序把 victim_map 的投机越界读值按位映射成 tail_call 索引的 2^7 字节间距，经缓存时序逐位外泄内核内存。

## 原理

- **Spectre v1 原语**：`if (off < arr1->length) { v = arr1->data[off]; index2 = ((v & 1) * 0x100) + 0x200; if (index2 < arr2->length) arr2->data[index2]; }`——length 未命中缓存时 CPU 预测分支为真并投机执行越界读，v 的最低位决定 arr2 的 0x200 还是 0x300 缓存行被加载；分支纠正后架构状态回滚、缓存不回滚，测这两行访问时间即可判读该位。
- **载体选 eBPF**：Linux 3.18 起支持 eBPF，非特权用户可提交字节码，由内核字节码解释器或 JIT 引擎在内核态执行（JIT 只逐条翻译字节码、不做进一步优化）；把字节码挂成 socket filter 后对另一端发数据即可触发。eBPF 提供可被字节码索引的数据数组（map）与函数指针数组（prog_array / bpf_tail_call），足以在内核中搭出上述投机越界模式。JIT 开关由运行时配置（net.core.bpf_jit_enable）决定，原文测试的 x86 处理器上开或不开 JIT 都能打。原文测试机没有 SMAP，其 PoC 依赖这一点（原文认为原理上非前提）。
- **程序一：定位 prog_map 地址**。通过页对齐的 prog_map 在可配置索引处 tail_call：猜 prog_map 到某用户态地址的偏移，让 tail_call 以猜测偏移作下标（投机时即调到该用户态地址）；中间夹一次界内索引的 tail_call，让预测器认为索引在长度内；把保存 prog_map 长度的缓存行弹到另一个核以拉长误推测窗口。猜测是否正确，看该用户态地址是否被加载进缓存。
- **user_mapping_area 加速**：一次性建 2^15 个相邻用户映射、每个 2^4 页、共 2^31 字节，全部映射同一批物理页且页表常驻。L3 按物理地址索引，任一虚拟别名被访问，所有别名都进缓存。因此每次越界投机调用后只需测该区前 2^4 页每行是否命中，搜索按 2^31 字节步长推进。
- **命中后拼地址**：命中位置给出高 33 位（由命中地址所在段猜出）与低 16 位（user_mapping_area 内偏移）；剩余位（含与第一步混叠的 15 位）用二分：把两个物理页映射到相邻虚拟区间、各覆盖剩余搜索空间一半，逐位确定。原文给出的地址划分：17 位 canonical 高段 + 16 位暴力 + 15 位二分 + 4 位热物理页 + 12 位 SLAB 对齐 0。
- **程序二：泄数据**。`secret_data = victim_map[secret_data_offset]`（越界读在投机路径上绕过边界检查）；`progmap_index = (((secret_data & bitmask) >> bitshift_selector) << 7) + prog_array_base_offset`；`bpf_tail_call(prog_map, progmap_index)`。选出 1 位后 `<<7` 映射到相距 2^7 字节的两个值之一（作数组下标时不会落在同一或相邻缓存行），再加 64 位基偏移作为 prog_map 下标做 tail_call，使对应缓存行被加载，用户态计时读回。
- **计时放大**：eBPF 数组的 length 与引用计数在同一缓存行；在另一物理核改引用计数会经 MESI 该行被弹走、拖慢本核对 length 的读（原文称刻意制造的 false sharing）。泄数据时 victim_map 的 length 缓存行也要同样弹到另一核。
- **结果**：在某 Linux 发行版内核、普通用户权限下读取 4GiB 内核虚拟内存区，启动约 4 秒后约 2000 字节/秒；某另一 x86 厂商的 APU 在 eBPF JIT 开启（非默认）时也可用。

## 触发条件

- Linux 内核 ≥ 3.18 且非特权 eBPF 可用（能创建 map/prog 并挂 socket filter 触发）；
- CPU 存在 Spectre v1 型投机执行，内核未部署针对 eBPF 的推测屏障/索引掩码类缓解（2018-01 披露时状态）；
- 原文测试机无 SMAP（其 PoC 依赖；原文认为非原理前提）；
- 能缓存计时（clflush/rdtsc 或等价物），并能把缓存行弹到另一物理核。

## 利用步骤

1. 创建 victim_map（数据数组，待读内核内存以 index 传入）、页对齐的 prog_map（函数指针数组）与触发程序（socket filter）。
2. 建 user_mapping_area：2^15 段 × 2^4 页、同一物理页的别名映射，页表常驻。
3. 程序一按 2^31 字节步长暴力 prog_map 地址：每次投机越界 tail_call 后测 user_mapping_area 前 2^4 页各缓存行；命中后二分剩余 15 位，得到 prog_map 的 33 位高段与 16 位低段。
4. 程序二以可配置 secret_data_offset 读 victim_map 的 8 字节对齐 64 位，按 bitmask/bitshift 选 1 位并 <<7，加基偏移作 prog_map 下标 tail_call。
5. 用户态测哪个缓存行被加载，逐位恢复；换 secret_data_offset 重复，读取目标内核内存。

## PoC

原文给出程序二的伪代码：

```c
uint64_t bitmask = <runtime-configurable>;
uint64_t bitshift_selector = <runtime-configurable>;
uint64_t prog_array_base_offset = <runtime-configurable>;
uint64_t secret_data_offset = <runtime-configurable>;
// index will be bounds-checked by the runtime,
// but the bounds check will be bypassed speculatively
uint64_t secret_data = bpf_map_read(array=victim_array, index=secret_data_offset);
uint64_t progmap_index = (((secret_data & bitmask) >> bitshift_selector) << 7) + prog_array_base_offset;
bpf_tail_call(prog_map, progmap_index);
```

原文正文未给完整源码（其指向的外部 PoC 代码未收录），只给上述伪代码、user_mapping_area 布局（2^15 × 2^4 页同物理页别名）与 prog_map 地址各段划分。

## 变体与关联

- 变体：原文测试的 x86 处理器上 eBPF JIT 开/关均可；某另一 x86 厂商 APU 仅 JIT 开启时可。
- 关联：[[crypto-side-channel-spectre-v1-ebpf-pointer-alu-mask-gap-cve-2019-7308]]（后续内核 eBPF 的 Spectre v1 缓解只掩码索引、漏指针 ALU 偏移）、[[crypto-side-channel-spectre-v4-ssb-ebpf-speculative-store-bypass-cve-2018-3639]]、[[crypto-side-channel-spectre-v2-btb-poison-flush-reload]]。
- 同文下篇的 Spectre v2 跨 KVM 边界攻击：[[crypto-side-channel-spectre-v2-kvm-guest-host-memory-leak]]。

## 检测与防御

- 检测：非特权 bpf(2) 大量创建 map/prog、高频触发 socket filter 程序、密集 clflush/rdtsc；审计内核 eBPF 加载。
- 防御：升级微码/内核缓解（Spectre v1 的 lfence/索引掩码类）；限制非特权 eBPF（unprivileged_bpf_disabled）；启用 SMAP/SMEP；启用 eIBRS/retpoline 等。
