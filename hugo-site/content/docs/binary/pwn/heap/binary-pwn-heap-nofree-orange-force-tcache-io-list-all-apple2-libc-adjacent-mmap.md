---
id: binary-pwn-heap-nofree-orange-force-tcache-io-list-all-apple2-libc-adjacent-mmap
title: 无 free 且 hook 不可用的 2.27 堆题：House of Orange 泄 libc + Force 负向申请到 tcache 头，毒化 _IO_list_all 并用 libc 邻接 mmap 大块布置 Apple2 fake FILE
type: scenario
domain: binary
path: binary/pwn/heap
technique: nofree-orange-force-tcache-io-list-all-apple2-libc-adjacent-mmap
tags:
- pwn
- heap
- glibc
- glibc227
- no-free
- house-of-orange
- house-of-force
- tcache
- io-list-all
- house-of-apple2
- fsop
- mmap
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1164
  verified_at: '2026-12-13T14:48:35+08:00'
  notes: 已对照原文及全部11张截图核对：add为scanf-int控制的malloc(可负)、free菜单实为RC4加解密、show为printf%s、edit按用户长度read形成堆溢出均与截图一致；工具链截图确认glibc 2.27-3ubuntu1、unsorted chunk 0xd71泄露libc、Force负向申请后chunklist指向0x7ffff7ef6010的mmap大块、tcachebins各项指向_IO_list_all、fake _IO_FILE_plus(_wide_data与_IO_wfile_jumps)及最终shell与whoami回显均符合；验证时修正了top size描述（0xd91非页对齐，为带PREV_INUSE的小chunk值），已同步staging；EXP偏移与原文逐字一致，为环境示例需按目标校准；原文未标注受影响版本区间，未设versions；标题别名正文无出处泄漏字段
url: /docs/binary/pwn/heap/binary-pwn-heap-nofree-orange-force-tcache-io-list-all-apple2-libc-adjacent-mmap/
draft: false
kb_aliases:
- 无 free 堆题 House of Force 进阶打 IO
- tcache 毒化 _IO_list_all + House of Apple2
- 大块 mmap 邻接 libc 布置 fake FILE
- 无 heap 泄露的 Apple2
- 加密 free 掩盖的无 free 堆题
---

## 一句话结论

在 glibc 2.27 的无 free 堆题（free 功能实为加密过程）中，可用 House of Orange 思路把旧 top 释放进 unsorted bin 泄露 libc，再把 top size 改为 -1 并提交负数 size 把 top 移到 tcache 头，借堆溢出污染 tcache entries 指向 `_IO_list_all`；取得 `_IO_list_all` 的写入机会后，把 fake `_IO_FILE` 地址写进去，fake FILE 及其 `_wide_data`、伪 wide vtable（`system`）全部布置在首个大块分配得到的、与 libc 地址相邻的 mmap 区（地址可由 libc 基址推算，无需 heap 泄露），程序 `exit` 时经 `_IO_flush_all_lockp` 走 House of Apple 2 调用 `system("  sh;")`。

## 原理

- **漏洞面**：add 的 `malloc` 大小由用户输入直接决定（可传负数）；edit 用用户输入的长度 `read` 到堆块中，形成任意长度堆溢出；show 用 `printf("%s")` 输出堆内容；看似 free 的菜单项实际是 RC4 类加解密函数，并不真正释放内存。
- **House of Orange 泄露 libc**：溢出改写 top chunk 的 size 为比申请量小、又满足 sysmalloc 释放条件的 chunk 值（示例 `0xd91`，非页对齐，末位为 PREV_INUSE 标志），再申请大于该 top 的块（示例 `0x1008`），`sysmalloc` 在扩展前把满足条件的旧 top 释放进 unsorted bin；随后一次同尺寸申请（示例 `0xd60`）从该块切分，`show` 读出残留的 `fd`/`bk`（示例 libc 偏移 `0x3ebca0`），得到 libc 基址。
- **House of Force 负向申请**：把当前 top 的 size 溢出改成 `0xffffffffffffffff`（-1），再调用 `malloc(-0x22010)`——负数按 `size_t` 解释为超大值，2.27 的 top 分支只检查 `nb + MINSIZE <= top->size`，检查恒过，`victim = top`、新 top 回绕到低地址，正好落在 tcache 头 `tcache_perthread_struct`。这段距离只取决于程序固定的分配序列（示例 `0x22010`），不含 ASLR 随机量，因此不需要 heap 泄露。
- **tcache 头污染 + _IO_list_all**：在 tcache 头块上写入 `counts`（如 `0x07` 重复）与 `entries`（示例指向 `_IO_list_all`）；之后一次对应尺寸的 `malloc(0x90)` 即返回 `_IO_list_all` 地址作为“堆块”，edit 该块即可把 `_IO_list_all` 改写为指向 fake FILE 的指针。
- **fake FILE 放在 libc 邻接的 mmap 大块**：第一个 `add(0x100000)` 远超 mmap 阈值，落在 mmap 区且紧邻 libc 映射，其用户地址可由 libc 基址推算（示例 `libc+0x6f6010`）；在该块内依次布置 fake `_IO_FILE`（`_wide_data` 指向 +0x500 的第二块、`vtable` 用 libc 的 `_IO_wfile_jumps`）、fake `_IO_wide_data`（其 wide vtable 指针指向 +0x1000 的第三块）与伪 wide vtable（在 `__doallocate` 对应槽写入 `system`）。
- **House of Apple 2 触发**：`exit(0)` → `__run_exit_handlers` → `_IO_cleanup` → `_IO_flush_all_lockp` 遍历 `_IO_list_all`；fake FILE 满足 `_IO_wfile_overflow`/`_IO_wdoallocbuf` 路径条件，最终调用 `_IO_WDOALLOCATE(fp)`，即以 fake FILE 首部（原文写入 `"  sh;"`）为参数调用 `system`，拿到 shell。
- **为什么选 Apple2 而不是 hook**：原文该题环境封禁了可利用的 hook 路径；且该链只依赖 libc 泄露（mmap 邻接地址与 tcache 头距离均为固定偏移），不需要 heap 泄露，是“无 free + 无 hook + 无 heap 泄露”条件下可行的完整 FSOP 路线。

## 触发条件

- glibc 2.27（原文环境 `2.27-3ubuntu1`），tcache 存在且 top size 尚无非 -1 合理性检查（2.29+ 会拒绝）。
- 程序无真实 free，但有 show/打印泄露、可控长度的 edit 堆溢出、用户可控的 malloc 大小（可传负数）。
- 首个超大分配（示例 `0x100000`）走 mmap 且映射紧邻 libc；该偏移与 tcache 头距离需按目标环境本地校准。
- 有可达的 `exit` 或等价 FSOP 触发点。
- 目标环境 hook 不可用（被禁用）或攻击者主动选择不依赖 hook 的 IO 链。

## 利用步骤

1. `add(0x100000)` 申请大块，作为 fake FILE/wide data/wide vtable 的落点（地址随 libc 基址可算）。
2. `add(0x18)` 后 edit 溢出覆盖 top size 为较小的 chunk 值（示例 `0xd91`），`add(0x1008)` 触发 sysmalloc 把旧 top 释放进 unsorted bin，`add(0xd60)` 后再 `show` 泄露 libc 指针，算出 libc 基址与 mmap 大块地址（示例 `libc+0x6f6010`）。
3. edit 溢出把当前 top size 改为 `-1`，`add(-0x22010)` 使 top 落到 tcache 头，`add(0x100)` 取得该块。
4. edit 该块写入 counts/entries，把对应尺寸的 tcache entry 指向 `_IO_list_all`；`add(0x90)` 返回 `_IO_list_all` 后 edit 写入 fake FILE 指针。
5. 对第 1 步的大块 edit，按偏移布置 fake `_IO_FILE`（`_IO_wfile_jumps`、`_wide_data`）、fake `_IO_wide_data` 与写入 `system` 的伪 wide vtable。
6. 触发 `exit(0)`，`_IO_flush_all_lockp` 处理 fake FILE，House of Apple 2 调用 `system("  sh;")` 拿 shell。

## PoC

```python
# 关键步骤（偏移为原文 glibc 2.27-3ubuntu1 环境示例，需按目标校准）
add(0x100000)                                   # 1. 大块 -> mmap 紧邻 libc，fake 结构落点
add(0x18)
edit(1, b'a'*0x18 + p64(0xd91))                 # 2. 改 top size 为小值（带 PREV_INUSE）
add(0x1008)                                     #    sysmalloc 将旧 top 释放进 unsorted bin
add(0xd60)
show(3)                                         #    泄露 fd/bk
libcbase = leak - 0x3ebca0
chunk_addr = libcbase + 0x6f6010                #    大块用户地址 = libc 偏移
edit(2, b'\x00'*0x1008 + p64(0xffffffffffffffff))  # 3. top size = -1
add(-0x22010)                                   #    Force：top 回绕到 tcache 头
add(0x100)
edit(5, b'\x07'*0x30 + p64(libcbase + libc.sym['_IO_list_all'])*0x10)  # 4. 毒化 tcache
add(0x90)                                       #    分配到 _IO_list_all
edit(6, p64(chunk_addr))                        #    _IO_list_all = fake FILE
# 5. 在大块内布置 fake FILE / _IO_wide_data / 伪 wide vtable(system)，再 exit(0) 触发
```

（完整布局中 fake FILE 的 `_flags` 写入 `"  sh;"`、`vtable=_IO_wfile_jumps`；第二块在 +0x500 处提供 `_wide_data`，第三块在 +0x1000 处把 `system` 填到 `__doallocate` 槽位。）

## 变体与关联

- **同题另一写法（hook 可用时）**：同样用 House of Orange + Force 负向申请到 tcache 头，但毒化目标是 `__malloc_hook-8`，用 `realloc+2` 调栈帧触发 one_gadget，见 `[[binary-pwn-heap-house-of-force-negative-alloc-tcache-header-poison-malloc-hook]]`；本卡是其 hook 被封禁后的 IO 替代路线，终端手法与 PoC 不同。
- **无 heap 泄露的 Apple2 另一实现**：用 largebin attack 把 fake FILE 块地址写入 `_IO_list_all`、`_wide_data` 放已知 mmap 区，见 `[[binary-pwn-heap-house-of-apple2-known-mmap-wide-data-no-heap-leak]]`；本卡改用 tcache 毒化写 `_IO_list_all`，且 fake 结构整体放在 libc 邻接 mmap 大块。
- **House of Orange 的其他落点**：top chunk FSOP、unsortedbin + `_IO_list_all` 等见 `[[binary-pwn-heap-house-of-orange-topchunk-fsop-io-list-all-system]]`、`[[binary-pwn-heap-house-of-orange-unsortedbin-io-list-all-fsop-system]]`。
- **经典 Force**：需要 heap+libc 双泄露、把 top 抬到 `__malloc_hook` 的版本见 `[[binary-pwn-heap-house-of-force-topchunk-to-malloc-hook]]`。

## 检测与防御

- 防御（针对此类题/程序）：升级 glibc 到 2.29+（top size 合理性检查阻断 -1 覆盖）并保持 2.34+（移除 malloc hook 减小攻击面，但 Apple2 仍可能，需要额外的 FSOP 防护）；malloc 大小做上下界校验（拒绝负数/超大值并按 `size_t` 安全转换）；edit 的读取长度不超过块实际大小；避免把已释放/未初始化指针暴露给 `%s` 打印；对退出时的 `_IO_list_all` 完整性做检查（如 glibc 较新的 `_IO_vtable_check` 与指针校验）。
- 检测：堆管理器状态异常（top size 为超大值、tcache counts/entries 指向 libc 地址）；`_IO_list_all` 指向非正常 FILE 结构；进程退出阶段出现 `system`/`/bin/sh` 调用链。
