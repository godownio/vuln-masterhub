---
id: binary-pwn-kernel-bpf-queue-stack-maxentries-intwrap-vtable-rop-lpe
title: Linux 4.20 BPF queue_stack_map 整数溢出：max_entries=0xffffffff 使 size 回绕为 0 只分配 0x100，map_update_elem 堆溢出改相邻 map 的 ops 虚表，close 触发 map_free 走内核 ROP 提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: bpf-queue-stack-maxentries-intwrap-heap-overflow-vtable-rop-lpe
tags:
- linux-kernel
- bpf
- queue-stack
- integer-overflow
- heap-overflow
- vtable-hijack
- kernel-rop
- smep-bypass
- privilege-escalation
cve: []
affected_versions: Linux Kernel 4.20rc1-4.20rc4
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1275
  verified_at: '2026-12-14T22:08:06+08:00'
  notes: 已对照原文及 4 张图核对：queue_stack_map_alloc 中 size=max_entries+1 的 32 位回绕（图 01/02 RAX=0xffffffff、add eax,1 后为 0，imul rdx,rax 为 0）、只分配 0x100（图 03 rdi=0x100）、map_update_elem 经 queue_stack_map_push_elem memcpy 堆溢出、改相邻 bpf_map ops 虚表、close 触发 map_free、native_write_cr4/commit_creds/swapgs/iretq ROP 提权（图 04 uid=0）均与原文 exp 一致；affected_versions 取自原文“影响 Linux Kernel 4.20rc1-4.20rc4”；原文未给 CVE 编号，cve 留空；无来源字段，路径合法。未验证点：PoC 未在本机复跑，exp 为概率性命中。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-bpf-queue-stack-maxentries-intwrap-vtable-rop-lpe/
draft: false
kb_aliases:
- BPF queue_stack_map 整数溢出
- bpf_queue_stack 堆溢出
- max_entries 回绕 size=0
- bpf_map_ops 虚表劫持
- close 触发 map_free ROP
- Linux 4.20 BPF 提权
---

## 一句话结论

Linux 4.20-rc1～rc4 的 BPF `queue_stack_map_alloc` 里 `size = attr->max_entries + 1` 是 32 位无符号加法，传入 `max_entries=0xffffffff` 时回绕成 0，`queue_size = sizeof(*qs) + value_size * size` 只剩结构体头部的 0x100 字节；随后 `map_update_elem` 走 `queue_stack_map_push_elem`，按用户给的 `value_size` 从 `qs->elements` 起 `memcpy`，直接溢出到物理相邻的 `bpf_queue_stack`，改写其 `bpf_map_ops` 虚表指针指向用户态 mmap 的假虚表；`close()` 该 map 时 `map->ops->map_free(map)` 调到伪造项（栈迁移 gadget），在伪造栈上执行内核 ROP：`native_write_cr4` 关 SMEP/SMAP、`commit_creds(prepare_kernel_cred(0))`、`swapgs; iretq` 返回用户态拿 root。

## 原理

- **触发路径**：`SYSCALL_DEFINE3(bpf, BPF_MAP_CREATE, ...)` → `map_create()` → `find_and_alloc_map()`（按 `map_type` 取 `bpf_map_types[type]` 虚表）→ `queue_stack_map_alloc()`。`BPF_MAP_TYPE_QUEUE/STACK` 对应 `queue_map_ops/stack_map_ops`，其 `map_alloc` 就是 `queue_stack_map_alloc`。
- **整数溢出点**：`u32 size = attr->max_entries + 1;`，`max_entries` 由用户经 `union bpf_attr` 传入且无上界校验。`0xffffffff + 1` 在 32 位内回绕为 0；`queue_size = sizeof(struct bpf_queue_stack) + (u64)value_size * size` 中乘法项归零，只剩 `sizeof(*qs)=0x100`，而 `cost` 校验（`cost >= U32_MAX - PAGE_SIZE`）针对的是这个很小的值，不会拦截。
- **分配与记录不一致**：`bpf_map_area_alloc(queue_size)` 只分配 0x100 字节，但 `qs->size = size` 被写成 0；`value_size` 仍是用户传入的值（示例 0x40）。结构体 `bpf_queue_stack { struct bpf_map map; raw_spinlock_t lock; u32 head, tail, size; char elements[] __aligned(8); }` 的 `elements` 位于结构体非柔性部分之后，在 0x100 分配内只剩末尾一小段，后续字节落在下一个堆对象上。
- **堆溢出**：`BPF_MAP_UPDATE_ELEM` → `queue_stack_map_push_elem`：`dst = &qs->elements[qs->head * qs->map.value_size]; memcpy(dst, value, qs->map.value_size);`。`value` 是用户态 0x40 字节缓冲；由于 `size` 记录为 0，边界判断失效，`memcpy` 从 `elements` 起写满 `value_size` 字节，越过 0x100 块尾部进入相邻 `bpf_queue_stack`。
- **喷射与布局**：先创建 1 个“坏”map（max_entries=0xffffffff），再连续创建多个正常 `queue_stack` map（示例 14 个）填满同尺寸 slab；坏 map 的 `elements` 末尾正好覆盖下一个 map 的 `struct bpf_map` 开头，payload 在对应偏移写入 `0xa000000000` 覆盖其 `ops` 指针（`bpf_map` 第一个字段），其余字段填小值避免中途校验。
- **虚表劫持与触发**：`ops` 指向用户态 mmap 的固定地址，假 `bpf_map_ops` 表中 `map_free` 槽位填栈迁移 gadget。`close()` 关闭该 map 时引用计数归零，`bpf_map_free_deferred` 执行 `map->ops->map_free(map)`，控制流进入伪造函数指针，栈被迁移到用户态伪造栈。
- **内核 ROP**：假栈上的链先调用 `native_write_cr4(0x6f0)` 清掉 CR4 的 SMEP/SMAP 位，使内核可执行/访问用户页；再用 `prepare_kernel_cred(0)` + `commit_creds(rax)`（借 `push rax; push rsi; ret` 一类 gadget 传参）把当前进程提为 root；最后 `swapgs; iretq` 恢复到保存的用户态 `cs/ss/rflags/rsp/rip`，执行 `get_shell()`。
- **为什么可行**：内核完全信任 `attr->max_entries/value_size` 与结构体里记录的 `size`，整数回绕后“分配大小”与“拷贝长度”脱钩；`bpf_map_ops` 位于对象首部，一次线性溢出即可改写；4.20 时代 `bpf_map_area_alloc` 对 0x100 走 kmalloc，相邻对象可预测；关闭 SMEP/SMAP 的 CR4 写 gadget 在镜像中可用。
- **边界**：需要非特权 BPF 可用（`sysctl_unprivileged_bpf_disabled=0`）或 CAP_SYS_ADMIN；`queue_stack` map 类型在 4.20-rc 才引入，4.20-rc4 后修复（`size = attr->max_entries + 1` 改为带溢出检查的 `check_add_overflow` 一类）；主要发行版内核未受影响；KASLR 下 exp 依赖镜像固定偏移（题目环境通常关闭或可推算）。

## 触发条件

- Linux Kernel 4.20rc1-4.20rc4（含 `BPF_MAP_TYPE_QUEUE/STACK` 且 `queue_stack_map_alloc` 未做加法溢出检查）。
- 非特权用户可调用 `bpf(BPF_MAP_CREATE/UPDATE_ELEM)`，或攻击者已有 CAP_SYS_ADMIN。
- 能 mmap 固定低地址（示例 0xa000000000、0x81954000）放置假虚表/假栈，且内核未开启 SMAP 或可在 ROP 中关闭。
- 同尺寸（0x100）BPF map 可批量喷射，使溢出目标相邻块可控。

## 利用步骤

1. 构造 `union bpf_attr`：`map_type = BPF_MAP_TYPE_QUEUE`（0x17），`max_entries = 0xffffffff`，`value_size = 0x40`，调用 `bpf(BPF_MAP_CREATE)`；返回的 fd 即“坏”map。
2. 连续创建若干正常 queue/stack map 作为喷射对象（示例 14 个），占住 0x100 slab 槽位。
3. 准备用户态假虚表与假栈：在固定地址 mmap 内存，假 `bpf_map_ops` 的 `map_free` 槽写栈迁移 gadget；假栈上布置 ROP 链（`native_write_cr4(0x6f0)` → `prepare_kernel_cred(0)` → `commit_creds` → `swapgs; iretq` → `get_shell`），并保存用户态 `cs/ss/rflags/rsp`。
4. 调用 `bpf(BPF_MAP_UPDATE_ELEM)`，value 为 0x40 字节精心排布的 qword：在越过 0x100 块的偏移处写入假虚表地址 `0xa000000000`，覆盖相邻 map 的 `ops`。
5. 依次 `close()` 所有喷射的 map fd；命中被改写对象时触发 `map->ops->map_free(map)`，栈迁移并执行内核 ROP。
6. ROP 完成后回到用户态 `get_shell()`，检查 `id`/`getuid()==0`；exp 概率性命中，未成功可重复运行/调整喷射数量。

## PoC

```c
// 关键步骤（完整 exp 见原文；地址/偏移对应目标 4.20 内核）
long victim[14];
// 1) 坏 map：max_entries 回绕
*(uint32_t*)attr = 0x17;        // BPF_MAP_TYPE_QUEUE
*(uint32_t*)(attr+8) = 0x40;    // value_size
*(uint32_t*)(attr+12) = -1;     // max_entries = 0xffffffff
long bad = syscall(__NR_bpf, BPF_MAP_CREATE, attr, 0x2c);
// 2) 喷射正常 queue_stack map
for (int i = 0; i < 14; i++) victim[i] = syscall(__NR_bpf, BPF_MAP_CREATE, attr2, 0x2c);
// 3) 假虚表/假栈：mmap 固定地址，假 ops.map_free = stack pivot gadget
//    假栈 ROP: native_write_cr4(0x6f0); prepare_kernel_cred(0); commit_creds;
//              swapgs; iretq -> get_shell
// 4) 溢出：value 0x40 字节，越过 0x100 块的偏移处写 ops = 0xa000000000
uint64_t val[8] = {1,2,3,4,5,6,0xa000000000,8};
bpf(BPF_MAP_UPDATE_ELEM, update_attr(bad, val, 0x40), 0x20);
// 5) close 触发 map_free
for (int i = 0; i < 14; i++) close(victim[i]);
```

## 变体与关联

- **同类整数回绕**：[[binary-pwn-kernel-kqueue-maxentries-intwrap-seqops-ret2usr]]（自定义队列驱动 max_entries+1 回绕 + seq_operations 堆喷 + ret2usr，同为“分配大小与记录尺寸脱钩”，但子系统、喷射对象与提权方式不同）；[[binary-pwn-kernel-cve-2016-0165-rgnmemobj-vcreate-integer-overflow-bitmap-lpe]]（Windows 内核乘法溢出）。
- **BPF 相关**：[[binary-pwn-kernel-ebpf-verifier-inconsistent-register-arbitrary-rw]]、[[binary-pwn-kernel-ebpf-scalar-min-max-add-overflow-lsm-poweroff]] 等为 verifier 逻辑漏洞，本卡是 map 管理路径的整数溢出，利用面不同。
- **落点变体**：改 `ops` 可换成改 `map->ops` 后调用其他虚函数（lookup/update）；SMEP/SMAP 开启时可改用纯内核 ROP（不执行用户页）或数据面（`modprobe_path`/`core_pattern`）；新版内核可用 `check_add_overflow` 修复思路识别同类 bug。
- **喷射对象变体**：同尺寸 slab 对象（`seq_operations`、`tty_struct`、`msg_msg` 等）可替换 `bpf_queue_stack`。

## 检测与防御

- **代码审计**：所有来自用户的 `max_entries`、`value_size`、元素计数在做加法/乘法与分配前必须用 `check_add_overflow`/`check_mul_overflow` 检查；分配大小与后续 `memcpy` 长度必须来自同一个已验证变量。
- **内核加固**：升级到修复版本（4.20-rc4 之后）；开启 SMEP/SMAP/KPTI/KASLR；限制非特权 BPF（`kernel.unprivileged_bpf_disabled=1`）；开启 `CONFIG_BPF_JIT_ALWAYS_ON` 等不影响本漏洞根因，核心是修复尺寸校验。
- **运行检测**：审计日志/EDR 监控非特权进程调用 `bpf(BPF_MAP_CREATE)` 且 `max_entries` 接近 `0xffffffff`、随后 `BPF_MAP_UPDATE_ELEM` 大 `value_size` 的行为；关注内核态 RIP 落到用户页或 CR4 被写、`commit_creds` 调用链等提权特征。
