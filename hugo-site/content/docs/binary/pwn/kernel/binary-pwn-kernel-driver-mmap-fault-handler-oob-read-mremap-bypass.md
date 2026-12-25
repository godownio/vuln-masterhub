---
id: binary-pwn-kernel-driver-mmap-fault-handler-oob-read-mremap-bypass
title: 内核驱动 mmap fault 处理程序越界读内核内存：fault 中 offset 上限（0x10000）大于私有缓冲区（0x1000），只读映射即可 hexDump 内核内存；未注册 vm_mremap 时用 mremap 扩容可绕过 mmap 阶段的 size 校验
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-driver-vm-fault-offset-check-oob-read-mremap-size-bypass
tags:
- kernel
- linux
- mmap
- vm-fault
- oob-read
- infoleak
- mremap
- vm-operations
- driver
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1476
  verified_at: '2026-12-21T15:11:20+08:00'
  notes: 已对照原文（译文）核对：kzalloc(0x1000) 私有缓冲区与 offset > PAGE_SIZE << 4（0x10000）检查阈值不匹配导致只读映射越界读内核内存、原文 0x2000 偏移处内核指针输出、版本二加 size>0x1000 校验后用 mmap(0x1000)+mremap(0x10000) 扩容绕过均与原文一致（未注册 vm_mremap 回调为提炼者补充的机理解释）；示例设备名与日志前缀中的出处标识已移除（改为 /dev/vuln_device 与 simple_vma_fault）；原文未给受影响版本，未设 affected_versions，cve 留空恰当；dedup=new（top related 为 d3kshrm 卡，缺陷与利用链不同）
url: /docs/binary/pwn/kernel/binary-pwn-kernel-driver-mmap-fault-handler-oob-read-mremap-bypass/
draft: false
kb_aliases:
- vm_fault 越界读取内核内存
- mmap fault handler 信息泄露
- simple_vma_fault offset 校验过宽
- mremap 绕过 mmap size 校验
- 未注册 vm_mremap 扩容
- 只读 mmap 泄露内核内存
- 驱动 fault handler 越界 dump
---

## 一句话结论

内核驱动在 `mmap` 里只设置 `vma->vm_ops`（含 `fault` 回调）而不做 `remap_pfn_range`；当 `fault` 回调按 `offset = (vmf->virtual_address - vma->vm_start) + (vma->vm_pgoff << PAGE_SHIFT)` 取页，却用大于实际私有缓冲区大小的上限做检查（原文：缓冲区 `kzalloc(0x1000)`，检查 `offset > PAGE_SIZE << 4` 即 0x10000），普通用户只读 `mmap` 该设备 0x10000 字节并读取，就会触发 fault 把缓冲区之后的相邻物理页 `virt_to_page(vm_private_data + offset)` 映射进用户态，hexDump 即可泄露内核内存；若驱动后来在 `mmap` 处理程序中加上了 `size > 0x1000` 的长度校验，由于 `vm_operations_struct` 未注册 `vm_mremap`，攻击者可先 `mmap(0x1000)` 再 `mremap(扩大到 0x10000)` 绕过该检查，fault 回调仍按同样逻辑越界映射。

## 原理

- **fault 式映射**：与 `remap_pfn_range` 不同，驱动可在 `mmap` 里仅 `vma->vm_private_data = filp->private_data; vma->vm_ops = &simple_remap_vm_ops;` 返回 0——VMA 建立时并不映射任何物理页。用户访问映射地址触发缺页时，内核调用 `vm_ops->fault(vma, vmf)`，由回调决定把哪一物理页挂到该地址（`vmf->page = page; get_page(page); return 0;`）。
- **sink 与缺陷**：原文 fault 回调：`offset = ((unsigned long)vmf->virtual_address - vma->vm_start) + (vma->vm_pgoff << PAGE_SHIFT); if (offset > PAGE_SIZE << 4) goto nopage_out; page = virt_to_page(vma->vm_private_data + offset); vmf->page = page; get_page(page);`。缓冲区只有 `kzalloc(0x1000)`（1 页），而允许的最大 offset 是 `PAGE_SIZE << 4 = 0x10000`；`virt_to_page()` 对直接映射区地址只按物理页边界换算，对 `private_data + 0x2000` 之类的越界偏移不会报错，而是返回缓冲区所在 slab 页之后的相邻物理页。
- **为什么能读内核内存**：映射页由 fault 回调以只读 `PROT_READ` 方式挂入用户态，读取 `addr + 0x1000` ~ `addr + 0xf000` 每页各触发一次 fault，分别得到缓冲区后面连续 15 页物理内存的内容（可能是 slab/页表/内核数据与指针）。
- **为什么只读设备也能泄露**：设备节点权限可为 `c rw-r--r--`（root 所有、普通用户 O_RDONLY 打开），mmap 用 `PROT_READ, MAP_SHARED` 即可；写入被设备权限/页权限禁止，但泄漏成立。
- **版本二（加了 size 校验之后）**：开发者在 `simple_vma_ops_mmap` 开头加 `unsigned long size = vma->vm_end - vma->vm_start; ... if (size > 0x1000) return -EAGAIN;`。绕过方式是拆分两步：① `mmap(0x1000)` 通过校验；② 对同一地址调用 `mremap(addr, 0x1000, 0x10000, 0)` 扩大 VMA。`mremap` 扩容时内核若发现 `vm_ops` 未注册 `mremap` 回调（`simple_remap_vm_ops` 只有 open/close/fault），就直接完成 VMA 扩容而不再回驱动做长度校验；随后访问新增页，fault 回调仍以它自己的 0x10000 上限放行，越界泄露照旧。
- **offset 里含 vma->vm_pgoff**：`mmap` 的 offset 参数（`vm_pgoff`）也被加进 offset，受 0x10000 上限约束，属于可利用的窗口内偏移输入，不是主要漏洞点。

## 触发条件

- 可打开某驱动设备（`open("/dev/XXX", O_RDONLY)` 或 O_RDWR），其 `mmap` 使用 `vm_operations_struct.fault` 回调返回页。
- fault 回调的 offset 上限、`vm_private_data` 偏移计算与私有缓冲区实际大小不一致（`offset_lim > buf_size`，或对 `private_data + offset` 未做上界/下界检查）。
- 未注册 `vm_mremap`（或 `mremap` 时未重新校验新长度），使得 `mremap` 能把 VMA 扩过驱动在 `mmap` 阶段限制的 size。
- 普通用户可发起 `mmap`/`mremap` 并读取映射（无需写权限）。

## 利用步骤

1. 审计驱动的 `mmap` 与 `vm_ops->fault`：确认缓冲区分配大小（如 0x1000）、fault 的 `offset` 计算公式与检查阈值（如 `offset > PAGE_SIZE << 4`）、以及 `vm_operations_struct` 是否有 `mremap`。
2. 打开设备（只读即可），按阈值大小请求映射：`mmap((void*)0x42424000, 0x10000, PROT_READ, MAP_SHARED, fd, 0)`。
3. 依次访问/hexDump 每一页（如 dump 0x8000 字节），每页访问触发一次 `simple_vma_fault`（dmesg 可见每次 fault 的 `vmf->pgoff` 递增 1）。
4. 在输出中定位缓冲区之后的页（原文在偏移 0x2000 起看到 `08 00 76 97 ae 90 ff ff` 一类内核指针数据），完成内核内存泄露。
5. 若驱动已在 mmap 限制 size ≤ 0x1000：先 `mmap(..., 0x1000, ...)`，再 `mremap(addr, 0x1000, 0x10000, 0)`（或 `MREMAP_MAYMOVE`）扩大 VMA，再访问页触发越界 fault。

## PoC

```c
int fd = open("/dev/vuln_device", O_RDONLY);
unsigned long size = 0x10000, mmapStart = 0x42424000;
unsigned int *addr = mmap((void*)mmapStart, size, PROT_READ, MAP_SHARED, fd, 0);
hexDump(NULL, addr, 0x8000);   /* 逐页 fault，0x1000 之后为越界物理页内容 */
```

```c
/* 版本二：mmap 阶段校验 size <= 0x1000 时，用 mremap 扩容绕过 */
unsigned int *addr = mmap((void*)0x42424000, 0x1000, PROT_READ, MAP_SHARED, fd, 0);
addr = (unsigned int *)mremap(addr, 0x1000, 0x10000, 0);   /* vm_ops 无 mremap → 扩容无人校验 */
hexDump(NULL, addr, 0x8000);
```

原文输出在偏移 0x2000 起出现内核指针数据（`08 00 76 97 ae 90 ff ff ...`）；dmesg 中可见故障处理函数 `simple_vma_fault` 对 `vmf->pgoff` 1..7 依次触发。

## 变体与关联

- 与「mremap 绕过」同族的已有卡：[[binary-pwn-kernel-d3kshrm-vm-fault-pgoff-offbyone-mremap-cross-cache]]（vm_fault 判界 `pgoff <= page_num` off-by-one + 无 `vm_mremap` 的 mremap 扩容，再用跨缓存把 `pipe_buffer.page` 接上来改写只读文件页）；本卡是其上位的通用手法：`mremap` 扩容绕过的是「mmap 阶段 size 校验」，随后在 fault 回调的固有越界窗口内直接读内核内存。
- 相关机制：即使注册了 `vm_mremap`，若只校验新长度而不校验 `pgoff`/偏移，同样可越界（d3kshrm 卡的变体说明）；`mremap` 的 `MREMAP_FIXED`、先收缩再扩张也可用来制造越界。
- 同类可被滥用的映射函数与注册面：`vm_insert_page`、`vm_insert_pfn`、`vm_iomap_memory`、`io_remap_pfn_range`、`remap_vmalloc_range*`，以及 proc/sysfs/debugfs/自定义文件系统/socket 等所有文件描述符来源；`remap_pfn_range` 等也可能出现在 ioctl 中。
- 另一利用方向：[[binary-pwn-kernel-driver-mmap-handler-remap-pfn-range-cred-scan-lpe]]（同一白皮书的 mmap handler 任意物理内存映射 cred 提权场景）。
- 边界：若 fault 回调用 `vmf->pgoff` 计算页号并对 `vm_private_data` 做了 `offset < buf_size` 的完整校验，或者注册了正确的 `vm_mremap`/设置 `VM_DONTEXPAND` 禁止扩容，则越界读/扩容均不成立。

## 检测与防御

- 驱动侧：fault 回调必须按 `private_data` 实际分配的页数校验 offset（`offset + PAGE_SIZE <= buf_size`，用 `<` 而非 `<=` 防 off-by-one）；在 `mmap` 时把允许长度固化进 per-VMA 私有结构，并在 `vm_operations_struct` 注册 `mremap` 回调校验扩容后的长度（或不注册 `VM_MAYEXPAND` / 设置 `VM_DONTEXPAND` 阻止 mremap 扩大）。
- 通用：复用内核 `vm_insert_page` 等带边界检查的接口，避免 `virt_to_page(private_data + user_offset)` 直接换算；对 ioctl 中调用 remap 类函数的路径同样审计。
- 检测：设备被 `mmap` 从小长度（如 0x1000）立即 `mremap` 到更大长度，随后逐页读取并 dump 内存的模式；fault 日志中 `pgoff`/offset 超过缓冲区页数的记录；进程频繁 hexDump 内核指针数据。
