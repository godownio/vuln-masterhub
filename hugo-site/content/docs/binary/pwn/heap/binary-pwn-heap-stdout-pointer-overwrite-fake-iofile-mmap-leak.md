---
id: binary-pwn-heap-stdout-pointer-overwrite-fake-iofile-mmap-leak
title: 覆盖 libc stdout 指针指向 mmap 上伪造 _IO_2_1_stdout：字段沿用残留 libc 指针改低 2 字节（1/16），菜单打印即泄 libc
type: scenario
domain: binary
path: binary/pwn/heap
technique: stdout-pointer-overwrite-fake-iofile-mmap-leak
tags:
- binary
- pwn
- heap
- glibc-2.23
- stdout
- io-leak
- fastbin
- global-max-fast
- partial-overwrite
- mmap
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1316
  verified_at: '2026-12-16T00:23:37+08:00'
  notes: 已对照原文核对：覆盖 libc stdout 指针指向 mmap 伪造 _IO_2_1_stdout、0x91 块 free 后取回残留 libc 指针改低 2 字节 1/16 爆破、unsorted bin attack 放大 global_max_fast 后 fastbin_index 越界写 stdout、libc_base=data-3946208 均与原文及 EXP1 一致。glibc 2.23 为原文测试环境，未 set-versions。
url: /docs/binary/pwn/heap/binary-pwn-heap-stdout-pointer-overwrite-fake-iofile-mmap-leak/
draft: false
kb_aliases:
- stdout 指针覆盖
- 覆盖 stdout 变量
- stdout 指向 mmap 伪造 FILE
- 伪造 _IO_2_1_stdout 低两字节 1/16
- fastbin_index 越界写 stdout
- stdout 指针替换泄漏
---

## 一句话结论

在无 show 的堆题里，先在可控 mmap/堆区按 `_IO_2_1_stdout_` 布局伪造一个 FILE（其中需要 libc 地址的字段来自释放又取回的 0x91 块残留 `main_arena` 指针，只改低 2 字节、约 1/16 概率撞中），再借「unsorted bin attack 放大 `global_max_fast` → fastbin_index 越界写」把 libc 里的 `stdout` 指针变量改成这块 mmap 地址；程序下一次用 stdout 打印菜单前就按伪造 FILE 的输出窗口泄漏 libc 中段地址，得到 libc 基址。

## 原理

- **stdout 是 libc 里的全局指针**：`FILE *stdout` 是 libc 数据区的指针变量，`printf/puts` 通过它取 `_IO_FILE`。覆盖这个指针把输出重定向到攻击者的伪造 FILE，就无需改写真正的 `_IO_2_1_stdout_`，也不需要事先知道 libc 基址。
- **不知 libc 基址也能伪造 FILE 字段**：预先构造 0x91 的 chunk，free（进 unsorted bin）后再 add 回来，块内残留 `main_arena` 附近的 libc 指针；把残留指针的低 2 字节改成真实 `_IO_2_1_stdout_` 对应字段的低位。libc 基址页对齐使低 12 位固定、第 12–15 位随机，2 字节部分覆盖成功率约 1/16（失败重启重试）。
- **为什么打印菜单就泄漏**：伪造 FILE 设 `_flags=0xfbad1800`、读指针清零并设置 `write_base`/`write_ptr` 等，使 stdout 写出区间覆盖 libc 地址；下一次 `printf/puts` 触发写出即打印 libc 指针（原文 6 字节，随后 `libc_base = leak - 3946208`）。
- **把 stdout 指针写成 mmap 地址的原语**：先用 unsorted bin attack 把 `global_max_fast` 放大成 libc 指针（如把 unsorted 块的 `bk` 低 2 字节改成 `global_max_fast - 0x10` 后 malloc），普通大块也会进 fastbin；超大 chunk 的 `fastbin_index(size)` 越出 `main_arena.fastbinsY` 数组，free 时 `fastbinsY[idx] = chunk` 就把该 chunk 的堆/mmap 地址写到 `stdout` 变量处（按 `stdout` 与 `main_arena` 的距离反推 size）。
- **原文环境**：堆被放在 mmap 区域（程序在 mmap 区上对堆增删改），fake FILE 构造在 mmap 偏移 0x100 起（图 02 gdb：`p stdout` → `0x57e5c100` 指向的即是构造好的 `_IO_2_1_stdout`）。

## 触发条件

- glibc 2.23 菜单堆题，无 show；有 UAF/编辑与构造 unsorted bin 的能力。
- 可控 mmap/堆区能放下伪造 `_IO_2_1_stdout_` 布局；可不依赖 libc 基址用低 2 字节爆破命中（1/16 概率，可重试）。
- 能执行 unsorted bin attack 放大 `global_max_fast`，并 free 指定大小 chunk 让 `fastbin_index` 越界写到 `stdout` 变量。
- 程序会用 stdout 打印菜单/提示（`printf/puts`）。

## 利用步骤

1. 在可控 mmap 区构造 fake `_IO_2_1_stdout_`：先造 0x91 块 free 后取回得到残留 libc 指针，把各指针字段低 2 字节改成 `_IO_2_1_stdout_` 对应字段的低位（1/16 爆破）；`_flags=0xfbad1800`、读指针等按泄漏窗口设置。
2. unsorted bin attack：把 unsorted chunk 的 `bk` 低 2 字节指向 `global_max_fast - 0x10`，触发一次 malloc 让 `global_max_fast` 被写成 `main_arena+0x58`（巨大值）。
3. 把落在 fake FILE 起始处的 chunk 的 size 改成反推出的大小（原文 `0x17e1`，使 `fastbin_index` 正好落在 `stdout` 变量），free 该 chunk：`fastbinsY[idx] = chunk` 把 `stdout` 改成该 mmap 地址。
4. 程序下一次打印菜单时，响应中带出伪造 FILE 输出窗口里的 libc 指针（原文取 6 字节），算出 libc 基址。
5. 若输出不是预期 libc 指针（1/16 未命中），重启进程重试；拿到 libc_base 后继续 FSOP 等劫持。

## PoC

```python
# 构造 fake _IO_2_1_stdout（mmap 偏移 0x100 起；各 low-2 字节按目标 libc 填，1/16 爆破）
edit(0x100, p64(0xfbad1800) + p16(0x26a3))
edit(0x110, p16(0x26a3)); edit(0x118, p16(0x26a3)); edit(0x120, p16(0x2618))
edit(0x128, p16(0x26a3)); edit(0x130, p16(0x26a3)); edit(0x138, p16(0x26a3))
edit(0x140, p16(0x26a3)); edit(0x148, p64(0)*4 + p16(0x18e0))
edit(0x170, p64(1) + p64(0xffffffffffffffff) + p64(0xa000000) + p16(0x3780))
edit(0x190, p64(0xffffffffffffffff) + p64(0) + p16(0x17a0))
edit(0x1a8, p64(0)*3 + p64(0xffffffff) + p64(0)*2 + p16(0x06e0))

# unsorted bin attack 放大 global_max_fast
edit(0x1008, p64(0x91)); edit(0x1098, p64(0x21)); edit(0x10b8, p64(0x21))
delete(0x1010)
edit(0x1018, p16(0x37f8 - 0x10))       # bk -> global_max_fast - 0x10（原文 libc 低16位）
add(0x80)

# fastbin_index 越界写，把 chunk 地址（fake FILE 起点）写入 stdout 指针
edit(0x108, p64(0x17e1))
edit(0x18e8, p64(0x21)); edit(0x1908, p64(0x21))
delete(0x110)
data = u64(p.recv(6).ljust(8, b'\x00'))
libc_base = data - 3946208
```

## 变体与关联

- 与既有 stdout 泄漏卡 [[binary-pwn-heap-stdout-partial-overwrite-libc-leak]] 的差异：该卡是改写 `_IO_2_1_stdout_` 结构体本身；本卡是覆盖 libc 的 `stdout` 指针变量指向可控 mmap 上的伪造 FILE（无需先知道 libc 基址改写真 FILE）。
- 写 `stdout` 指针的原语（global_max_fast 放大 + fastbin_index 越界写）见 [[binary-pwn-heap-house-of-corrosion-fastbiny-oob-io-list-all-null-fp]]、[[binary-pwn-heap-unsorted-bin-global-max-fast-bss-fake-fastbin-free-hook]]。
- largebin-attack 版本的 stdout 泄漏见 [[binary-pwn-heap-largebin-stdout-flags-heap-addr-writebase-nullbyte-leak]]；同文章后续控制流劫持见 [[binary-pwn-heap-io-str-overflow-allocate-buffer-rdi-newsize-setcontext-pivot]]、[[binary-pwn-heap-dl-open-hook-double-deref-setcontext-pivot]]。
- 边界：需要 stdout 被程序使用且伪造字段 1/16 命中；`global_max_fast` 放大与目标 libc 偏移需按实际 libc 重算；glibc 2.24+ 布局/校验变化需适配。

## 检测与防御

- 检测：libc 的 `stdout` 指针变量值落在堆/mmap 区（非 `_IO_2_1_stdout_`）；`global_max_fast` 被写成 libc 地址级别的大值；释放超大 chunk 后 `main_arena.fastbinsY` 越界区域（如 `stdout` 变量附近）被写入堆地址；菜单输出出现异常指针数据；进程重启重试频率高（1/16 爆破）。
- 防御：修复 UAF/堆越界；升级 glibc；加固堆元数据校验；对 `main_arena` 邻接数据区（含 stdout 指针）异常写入做运行时完整性检查。
