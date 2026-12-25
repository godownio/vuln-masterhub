---
id: mobile-ios-voucher-swap-mach-voucher-refcount-uaf-tfp0
title: iOS 12 voucher_swap：task_swap_mach_voucher 引用计数 UAF 经 OOL 端口堆喷与 fake port 获取 tfp0 内核读写
type: scenario
domain: mobile
path: mobile/ios
technique: ios-xnu-mach-voucher-refcount-uaf-tfp0
tags:
- ios
- xnu
- kernel
- mach
- uaf
- refcount
- heap-spray
- pipe-buffer
- tfp0
- jailbreak
cve: []
severity: critical
confidence: medium
affected_versions: iOS 12（xnu-4903.221.2）
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V963
  verified_at: '2026-11-18T08:12:15+08:00'
  notes: 已对照原文全文并补读关键图(07/11/12/15/18/25/27/31/37/42/46/49/52)核对：task.c 占位实现与 4839-4857 行 MIG 引用计数语义(图07/15)、thread.h ith_voucher(图18)、EXP 不启动线程(图27)、BLOCK_SIZE=0x4000/voucher 0x50/80个(图33+原文)、iv_refs +0x8/iv_port +0x38(图37)、OOL端口 kalloc(图25)、管道 write_size-1(图31)、thread_get_mach_voucher(图42)、mach_port_kobject IKOT_TYPE 下标(图46)、MACH_NOTIFY_DEAD_NAME 通知(图49)、stage0_read32(图52)均一致；已把 mach_port_request_notification 第二个参数由 MACH_PORT_DEAD 修正为 MACH_NOTIFY_DEAD_NAME。链完整到 tfp0 内核读写，非 DoS/半链；dedup 判定 new 成立(库内无 iOS/XNU voucher 卡)。affected_versions 收窄为 iOS 12（xnu-4903.221.2）：原文明确 iOS12 与 xnu-4903.221.2 源码；iPhone11,8 16C50 是决定 BLOCK_SIZE 的示例环境设备，已保留在触发条件而未计入受影响区间。公开 EXP 未在本机复现。
url: /docs/mobile/ios/mobile-ios-voucher-swap-mach-voucher-refcount-uaf-tfp0/
draft: false
kb_aliases:
- voucher_swap
- tfp0
- task_swap_mach_voucher
- Mach voucher UAF
- OOL 端口描述符堆喷
- pid_for_task 内核读
- iOS 越狱提权链
---

# 一句话结论

XNU 的 `task_swap_mach_voucher()` 只是占位实现——直接 `*in_out_old_voucher = new_voucher`，而 MIG 生成的 `_Xtask_swap_mach_voucher` 却按「交换」语义对新旧 voucher 各加一次引用、随后释放 new 并只转换返回的 old；攻击者把同一 voucher 反复作为 new（old 传 `MACH_PORT_NULL`）即可将其 `iv_refs` 减到 0、在 `thread->ith_voucher` 留下悬空指针，再用 OOL 端口描述符堆喷 kalloc.32768、管道缓冲区标记 IKOT_TYPE、voucher zone GC 占住释放页，经 `thread_get_mach_voucher()` 重获 voucher 端口、改 `iv_refs` 指向管道中的 fake port，借 `pid_for_task()` 建立内核读原语，最终用 `vm_map` 与 `ipc_space_kernel` 伪造内核任务端口（tfp0）实现完整内核读写。

# 原理

- **引用计数上限**：voucher 的 `iv_refs` 是 `os_refcnt_t`，`OS_REF_CNT_MAX_COUNT=0x0FFFFFFF`；`os_ref_check_overflow/underflow` 越界即内核 panic，因此「加爆 32 位整数」不可行，但可以把计数加到 7 个 f 或减到 0。
- **漏洞**：`task_swap_mach_voucher()` 在 task.c 中是占位符（`if (TASK_NULL == task) return KERN_INVALID_TASK; *in_out_old_voucher = new_voucher;`），并不会真正交换或更新任务。MIG 生成的 `_Xtask_swap_mach_voucher` 却按交换语义执行：`new_voucher = convert_port_to_voucher(new_name)`（+1）、`old_voucher = convert_port_to_voucher(old_name)`（+1）、`task_swap_mach_voucher(task, new, &old)`（此时局部 old 被改写成 new）、`ipc_voucher_release(new_voucher)`（-1）、最后 `convert_voucher_to_port(old_voucher)`（再 -1）。
- **两种利用语义**：voucher 作为 new、old 传 `MACH_PORT_NULL` 时，net 效果 = +1-1-1 = **-1**；voucher 作为 old、new 传 `MACH_PORT_NULL` 时，local old 被 swap 成 NULL，最后的 `convert_voucher_to_port(NULL)` 不动作，net 效果 = **+1**。因此可以任意释放/增加指定 voucher 的引用计数。
- **UAF 形成**：先用 `thread_set_mach_voucher()` 把 voucher 指针存进独立线程的 `ith_voucher`（线程用 `thread_create()` 创建但不启动，避免 write 等路径访问 ith_voucher 时 panic），再反复用「release」语义把 `iv_refs` 减到 0 释放对象——线程字段仍指向已释放内存，形成悬空指针。
- **zone 约束**：voucher 在独立的 ipc voucher zone 中分配，释放后回到 zone freelist；只有当 zone 触发垃圾回收时，整页内存才会回到 zone map 供 kalloc 复用。因此要大量分配/释放 voucher 触发 GC；示例块大小 `BLOCK_SIZE(ipc_voucher)=0x4000`、voucher 大小 0x50（每块 80 个），目标 voucher 放在第 7-10 块、前后各留 6 个过渡块。
- **OOL 端口描述符堆喷**：`MACH_MSG_OOL_PORTS_DESCRIPTOR` 经 `ipc_kmsg_copyin_ool_ports_descriptor()` 用 `kalloc(ports_length)` 分配并填端口指针数组，可以按任意 8 字节粒度填充 kalloc zone（端口指针、`MACH_PORT_DEAD`、0）。选 kalloc.32768 让释放的 voucher 块被 OOL 数组回收；数组 8 字节槽位与 voucher 字段重叠：`iv_refs` 位于 +0x8（槽 1）填 base port 指针（低 32 位看起来是合法正数，且后续可当假引用指针用），`iv_port` 位于 +0x38（槽 7）填 `MACH_PORT_NULL`，使 `convert_voucher_to_port()` 为它新分配一个 IKOT_VOUCHER 端口并返回。
- **管道缓冲区**：管道缓冲区默认 16384 字节、总量上限 16MB（最多 1024 个管道），占内核虚拟地址空间，可堆喷且能从用户态读写。喷射时向每个缓冲区写入伪造的 ipc_port：`ip_bits=io_makebits(1, IOT_PORT, pipe_index)`（IKOT_TYPE 12 位存管道下标）、`ip_references=ip_mscount=ip_srights=1`；之后 `mach_port_kobject(fake_port)` 返回的小整数就是重叠管道的下标，从而拿到可读写该 fake port 的管道 fd。
- **fake port 与地址泄漏**：对 fake port 调 `mach_port_request_notification(..., MACH_NOTIFY_DEAD_NAME, base_port)`，其 `ip_requests` 指向包含 base port 指针的数组；回读管道找到非零 `ip_requests` 就定位了 fake port 在缓冲区内的偏移并泄漏内核指针，再由 `base_port_to_fake_port_offset=4MB` 推算 fake port 地址。
- **pid_for_task 内核读**：`stage0_read32(addr)` 先把 fake port 初始化成普通端口（`IKOT_NONE`），假定要读的是 `proc.p_pid`，在 `addr-OFFSET(proc,p_pid)` 处放置伪造 proc 并发送伪造 task 消息；回读管道从 `ip_messages.imq_message` 得到 ipc_kmsg 地址，随后把 fake port 改写成 `IKOT_TASK`、`ip_kobject=fake task`，调用 `pid_for_task(fake_port)` 返回该 32 位值。之后用 stage1 读原语找自身任务端口、host 端口、经 host 端口 `ip_receiver` 得到 `ipc_space_kernel`、在内存中找 pid=0 的内核任务端口，读 `task.map` 得到 `vm_map`。
- **tfp0 构建**：在管道缓冲区中伪造内核任务端口，让伪造 task 的 `map=vm_map`、`receiver=ipc_space_kernel`，即可用 Mach API 读写任意内核内存；再用 `mach_vm_allocate` 在管道缓冲区之外分配稳定版本，清理资源后得到可长期使用的 tfp0。
- **为什么成立**：MIG 包装层与内核占位实现之间的语义不一致导致引用计数与对象生命周期脱节；内核把「端口名 → 对象指针」的转换信任地交给 `iv_refs>0` 和 `ip_kobject`/`IKOT_TYPE` 判断，而堆喷让攻击者能用任意 8 字节数据伪造这些字段，最终把 fake port 的读写变成任意内核读写。

# 触发条件

- 目标为 iOS 12 / xnu-4903.221.2（原文示例 iPhone11,8 16C50），存在 `task_swap_mach_voucher` 占位实现与对应 MIG 包装。
- 攻击者已在用户态代码执行（应用/沙箱内），可调用 Mach IPC：创建端口、发送带 OOL 端口描述符的复杂消息、创建管道、`thread_create`/`thread_set_mach_voucher`、`task_swap_mach_voucher`、`pid_for_task` 等。
- 64 位内核；需能喷射约 8000 个端口、16MB 管道缓冲区与大量 voucher（原文以内存容量约 17% 的喷射量完成布局）。
- 推理/布局依赖堆地址随机性与 zone 大小，需要重试；后续 iOS 版本若修复该函数或增加 PAC/zone 校验则不适用。

# 利用步骤

1. `thread_create()` 创建一个不启动的线程，用于存放 `ith_voucher`；创建用于喷射的管道与 8000 个端口（最后一个记为 base port，前 2000 个提高 queue limit 作为 holding ports）。
2. 喷射管道缓冲区（每个 16384 字节，写满前 16383 字节），在缓冲区中写入伪造 ipc_port，`IKOT_TYPE` 记录管道下标。
3. 喷射 voucher：300 个填充 + 16 个块（目标块 4 个、前后各 6 个过渡块），记下 `uaf_voucher_port`。
4. 用端口再喷射内存后释放，触发 zone 垃圾回收；随后释放全部 voucher，使 `uaf_voucher_port` 的 `ith_voucher` 变成悬空指针（此时直接 get/set 会 panic）。
5. 用 OOL 端口描述符喷雾 kalloc.32768（每消息 32768/8 个端口指针），让 `iv_refs` 槽指向 base port、`iv_port` 槽为 `MACH_PORT_NULL`，占住释放的 voucher。
6. 调 `thread_get_mach_voucher(thread)`：若 base port 地址低 32 位使 `iv_refs` 看起来有效，则 `iv_port` 为空会新分配 IKOT_VOUCHER 端口并返回 `uaf_voucher_port`。
7. 用「reference」语义循环 4MB 次，把 `iv_refs` 从 base port 指针增加到指向管道缓冲区内的 fake port；接收 OOL 消息，找到槽 7（iv_port）非空的 voucher 起点，读槽 1 得到 fake port 句柄并置空。
8. `mach_port_kobject(fake_port)` 得到管道下标，替换 `pipefds` 拿到可控制 fake port 的管道；用 `mach_port_request_notification` 让 `ip_requests` 指向 base port，回读管道定位 fake port 偏移并泄漏 base port 地址，计算 fake port 地址。
9. `stage0_read32` 建立 4 字节内核读；升级为 stage1 读后，依次找自身任务端口、host 端口、`ipc_space_kernel`、内核任务端口与 `vm_map`。
10. 在管道内伪造内核任务端口（伪造 task 的 `map=vm_map`、`receiver=ipc_space_kernel`）→ 用 `mach_vm_allocate` 制作稳定内核任务端口 → 清理喷射资源，得到 tfp0（完整内核读写）。

# PoC

无独立可运行 PoC（原文为对公开 EXP 的逐步讲解）。核心原语的最小伪代码：

```c
// 释放一个 voucher 引用：voucher 作为 new，old 传 MACH_PORT_NULL → iv_refs 净 -1
task_swap_mach_voucher(mach_task_self(), victim_voucher_port, MACH_PORT_NULL);

// 增加一个 voucher 引用：voucher 作为 old，new 传 MACH_PORT_NULL → iv_refs 净 +1
task_swap_mach_voucher(mach_task_self(), MACH_PORT_NULL, victim_voucher_port);
```

实现中的关键常量/尺寸：`OS_REF_CNT_MAX_COUNT=0x0FFFFFFF`；`BLOCK_SIZE(ipc_voucher)=0x4000`；voucher 大小 0x50（0x4000/0x50=80 个/块）；`iv_refs` 偏移 +0x8、`iv_port` 偏移 +0x38；OOL 喷射 zone 32768 字节；管道缓冲区 16384 字节、总量 16MB；`base_port_to_fake_port_offset=4MB`；伪造端口时 `io_makebits(1, IOT_PORT, pipe_index)` 把管道下标写进 12 位 IKOT_TYPE。

# 变体与关联

- 同类 iOS 内核链：该 EXP 的前置知识（Mach port、task port、pid_for_task 读原语）见原文第一部分的「从 0 到 tfp0」方法；本卡聚焦 voucher_swap 的第二部分完整链。
- 通用内核利用对照：[[binary-pwn-kernel-self-writing-pipe-arbitrary-rw]]（管道缓冲区任意读写，Linux）、[[binary-pwn-kernel-page-level-uaf-pipe-buffer-off-by-null]]（页级 UAF + 管道占位），与 iOS 的「管道缓冲区承载伪造内核对象」思路同族。
- 变体：`iv_refs` 增加量可调（改变 fake port 在管道喷射范围内的落点）；伪造内核任务端口可放在管道缓冲区或 `mach_vm_allocate` 内存；读原语可换成其他 Mach trap 驱动的 32/64 位读。
- 边界：函数被修复（真正交换/更新任务）、`iv_refs` 校验改为带类型/签名、zone 隔离或 PAC 保护内核对象后失效；需要用户态执行与大量可控内核分配，受设备内存与沙箱限制。

# 检测与防御

- 修复：升级 iOS 到修复该 MIG/task_swap_mach_voucher 语义不一致的版本；内核侧让占位函数真正执行交换并保持引用计数一致。
- 检测（越狱/利用迹象）：进程大量创建 Mach 端口与管道（接近 8000 端口、1024 管道/16MB 上限）、发送带 OOL 端口描述符的复杂消息、频繁触发 voucher zone GC、`thread_create` 后不启动线程并调用 voucher 接口、`pid_for_task` 调用失败/异常密集。
- 加固：内核对象字段做完整性与类型校验（iv_port 与 IKOT_TYPE 一致性）、限制单进程端口/管道配额、降低 zone GC 的可控性；应用层越狱检测可监控端口与管道数量异常、Mach 消息模式与 tfp0 相关 API 调用。
