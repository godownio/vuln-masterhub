---
id: binary-pwn-heap-backward-alloc-size-check-overflow-tcache-io-list-all-apple2
title: 从后往前分割记录页的堆题：空闲检查少算头部可通过改块头 size 造溢出，tcache fd 毒化 _IO_list_all 打 House of Apple2
type: scenario
domain: binary
path: binary/pwn/heap
technique: backward-alloc-size-check-overflow-tcache-io-list-all-apple2
tags:
- heap
- pwn
- ctf
- heap-overflow
- tcache
- io-list-all
- house-of-apple2
- fsop
- safe-linking
- glibc
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1051
  verified_at: '2026-12-10T19:03:56+08:00'
  notes: 已对照原文 ez_db 题解核对：主函数记录页0x400从后往前分配、GetFreeSpaceSize 与 Size+4 比较导致 Size 最大 0x400-3 可踩 size 字段、memcpy 溢出、从后往前 free 泄 libc/heap、tcache fd 毒化 _IO_list_all、House of Apple2 全部与原文一致；EXP 偏移 system +0x50d70、_IO_wfile_jumps +0x2170c0、_IO_list_all +0x21b680、泄露偏移 0x21ace0 与原文逐字一致；未复跑 EXP；无来源泄漏字段
url: /docs/binary/pwn/heap/binary-pwn-heap-backward-alloc-size-check-overflow-tcache-io-list-all-apple2/
draft: false
kb_aliases:
- ez_db
- ez_db
- 空闲空间检查边界
- 从后往前分配记录
- 反向 free 泄露 libc/heap
- tcache 毒化 io_list_all
- _IO_wfile_jumps wide_data system
---

## 一句话结论

记录管理类堆题把每个 0x400 主块从后往前切成「4 字节 id/size 头 + 数据」，插入时的空闲空间检查只和 `Size+4` 比较但返回值最大只有 0x400，攻击者可取 `Size=0x400-3`，让 `memcpy(end-Size, ...)` 恰好覆盖到本条记录的 size 字段并把数值改大，后续 edit 按被改大的 size 写即形成堆溢出；随后从后往前 free 复用已释放记录读出 libc/heap 指针，用溢出改写 tcache fd 毒化 `_IO_list_all`，在堆上布置 House of Apple2 的 fake FILE（`_IO_wfile_jumps` + `_wide_data->__doallocate=system`），退出时 `_IO_flush_all_lockp` 触发 `system("  sh")`。

## 原理

- **数据布局**：程序申请 0x400 主块作为记录页，InsertRecord 从页尾向前分配；每条记录前面有 4 字节元数据（id 与本条 size），数据区紧随其后。
- **边界漏洞**：插入前的空闲检查是 `GetFreeSpaceSize() < Size + 4` 才拒绝，而 `GetFreeSpaceSize()` 返回 `end - pos + 1`，最大值就是 0x400。于是 `Size` 最大可取 `0x400 - 3`，此时 `memcpy(this->end - Size, mid->addr, Size)` 的写入范围与记录头（含 size 字段）重叠——原描述为「end-Size 后最多只剩 3 字节，而 size 信息存在第 4 个字节处」，即少算的头部使写入踩进自己的 size 字段。
- **溢出成型**：把该 size 字段改成比剩余空间大的值后，该记录被视为一个更大的块；对同一记录执行 edit 时 memcpy 按新 size 写出原块范围，直接覆盖相邻/页外堆数据，形成堆溢出。
- **泄露**：由于记录按页尾向页头方向分配，从后往前依次 free 后，已释放的 0x400 块（进 unsorted/tcache）里留有 libc 与 heap 指针；再用 get 读取仍被记录引用的已释放区域，即可同时拿到 libc 基址（如 `libc = 泄露值 - 0x21ace0`）与 heap 基址（`heap = (泄露值<<12) - 0x12000`，页对齐指针还原）。
- **tcache 毒化**：溢出编辑可覆盖 tcache 元数据，把某个 tcache bin 的 fd 改成 `(heap>>12) ^ (_IO_list_all)`（glibc 2.35 safe-linking 编码），之后连续两次申请同尺寸块：第一次返回 tcache 中原块，第二次即返回 `_IO_list_all` 地址，把假 FILE 指针写进去。
- **House of Apple2 收尾**：假 FILE 布局为 `_flags` 处直接放命令字符串 `"  sh"`（system 的第一个参数就是 FILE*），`_wide_data` 指向堆上受控区，vtable 指向 `_IO_wfile_jumps`；`_wide_data->_wide_vtable->__doallocate` 槽位填 `system`。程序返回/exit 时 `_IO_flush_all_lockp` 遍历 `_IO_list_all`，经 `_IO_wfile_overflow → _IO_wdoallocbuf → _IO_WDOALLOCATE` 调到 system，从而以 `"  sh"` 起 shell。
- **本质**：长度/空间校验与实际写入布局差了一个头部长度，属于「校验口径与内存布局不一致」；后续三段（泄露、tcache 毒化、FSOP）是 glibc 2.35 下无 `__free_hook` 时的标准替代链。

## 触发条件

- 目标为 glibc 2.35 左右（`_IO_wfile_jumps`、safe-linking、无可用 `__free_hook`）。
- 程序使用「大页 + 从头/从尾切分记录」的数据结构，插入时的空间检查存在少算头部或边界差一。
- 存在按记录保存的 size 做再次写入（edit）的接口，且记录释放后仍可通过 get 等方式读取内容（UAF 读或重叠读）。
- 能执行两次同尺寸申请以命中毒化后的 tcache 项。

## 利用步骤

1. 创建足够多的记录页（用于后续批量 free 制造 unsorted/tcache 环境并保留可用页索引）。
2. 从后往前释放记录页，让页块进入 bin 并在页内留下 libc/heap 指针。
3. 对保留页插入 `Size = 页大小 - 3` 的记录，利用边界少算踩到本记录 size 字段并将其改大。
4. 通过 get 读取已释放/重叠区域，泄露 libc 与 heap 基址。
5. 用 edit 的超大写入覆盖 tcache 元数据，把 fd 毒化为 safe-linking 编码后的 `_IO_list_all`；在堆上同步布置 fake FILE、wide_data、wide_vtable（`__doallocate=system`，`_flags=" sh"`）。
6. 连续两次申请同尺寸块：第二次拿到 `_IO_list_all`，写入 fake FILE 指针。
7. 触发程序正常退出（如菜单退出/return），`_IO_flush_all_lockp` 走到 House of Apple2，执行 `system("  sh")` 拿 shell。

## PoC

```python
# 边界：GetFreeSpaceSize() 最大 0x400，检查为 < Size+4
insert(0, 0x400-3, b'\x0f')      # 踩本记录 size 字段并改大
get(0, 0)                        # 读已释放记录：heap=(u64(rv(8))<<12)-0x12000; libc=u64(rv(8))-0x21ace0
# 溢出编辑：覆盖 tcache fd（safe-linking）与堆上 fake FILE
edit(0, 0, 0xf00, payload)
add(1); add(2)                   # 第二次申请返回 _IO_list_all，写入 fake FILE 指针
insert(2, 0x10, p64(addr)); insert(2, 0x10, p64(addr))
菜单退出 → _IO_flush_all_lockp → House of Apple2 → system("  sh")
# fake FILE: _flags="  sh"；_wide_data→堆；vtable=_IO_wfile_jumps；wide_vtable->__doallocate=system
```

## 变体与关联

- 同为 tcache fd 毒化 + `_IO_list_all` + Apple2 的既有链：binary-pwn-heap-glibc235-botcake-malloc-consolidate-io-list-all-apple2（用双 free/合并构造同一 tcache 项，属 UAF 路线）；本卡溢出路线无需调用 free 制造重复块，靠「改 size 后 edit」制造溢出。
- 另一种 `_IO_list_all` 写法：largebin attack 写 `_IO_list_all-0x20`（见 binary-pwn-heap-glibc235-overflow-largebin-io-list-all-wide-file-orw、binary-pwn-heap-aes-key-known-then-largebin-io-list-all-house-of-apple2-orw），适合能伪造 largebin 指针的场景。
- Apple2 的通用变体（stdout/stderr、wide_data 上 setcontext/leave 转 ORW）可与本链组合；glibc 更高版本需处理 tcache 加密与指针保护。
- 泄露侧思路与「free 后从记录读残留指针」一族堆题一致（见 heap 目录其它 UAF/重叠读卡）。

## 检测与防御

- 防御（程序侧）：空间检查与实际写入按同一口径计算（把 4 字节头计入并在分配后复核），对 size 字段做一致性校验；记录释放后清除引用，禁止 release 后读取。
- 缓解：glibc 开启 safe-linking（已用仍可绕过）、指针保护；CTF 外的真实程序避免在堆上保存可被溢出的 FILE 结构依赖。
