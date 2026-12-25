---
id: binary-pwn-heap-largebin-stdout-flags-heap-addr-writebase-nullbyte-leak
title: Largebin Attack 泄漏 stdout：一次把堆地址写进 _IO_2_1_stdout_._flags，再一次错位用堆地址最高字节 0x00 清 _IO_write_base 低字节
type: scenario
domain: binary
path: binary/pwn/heap
technique: largebin-stdout-flags-heap-address-writebase-lowbyte-leak
tags:
- binary
- pwn
- heap
- glibc-2.23
- largebin-attack
- stdout
- libc-leak
- io-file
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1316
  verified_at: '2026-12-16T00:23:29+08:00'
  notes: 已对照原文核对：延伸点2 用 largebin attack 把堆地址写进 _IO_2_1_stdout_._flags（随机位概率命中泄漏条件）再错位用堆地址最高字节 0x00 清 _IO_write_base 最低字节；EXP3 的 p16(0x2610)/p16(0x2629)、heap_base=data1-3584、libc_base=data2-3954339 与原文一致。glibc 2.23 为原文测试环境，未 set-versions。
url: /docs/binary/pwn/heap/binary-pwn-heap-largebin-stdout-flags-heap-addr-writebase-nullbyte-leak/
draft: false
kb_aliases:
- largebin attack 打 stdout 泄漏
- largebin 改 _flags 泄 libc
- 错位覆盖 io_write_base 低字节
- largebin attack stdout leak
- 堆地址写 _flags
- io_write_base_one_byte
---

## 一句话结论

当唯一写原语是 `largebin attack`（每次只能把一个 victim 堆地址写到目标）且无 show 时，可以做 stdout 泄漏：第一次 largebin attack 把堆地址写进 `_IO_2_1_stdout_._flags`（堆地址的随机位有概率满足泄漏所需 flags 条件），第二次把 `bk` 指向 `_IO_write_base - 7 - 0x10`，让写入的堆地址（高位字节为 `0x00`）错位落到 `_IO_write_base` 最低字节把它清零，`[_IO_write_base, _IO_write_ptr)` 输出窗口随之展开，下一次菜单打印即带出 heap 与 libc 地址。

## 原理

- **largebin attack 只能写堆地址**：插入 largebin 时 `fwd->bk_nextsize->fd_nextsize = victim; fwd->bk->fd = victim;`，实际生效的第二条把 victim chunk 的堆地址写到 `bk+0x10`；值不是任意可控值而是堆地址，但目标位置可由 `bk` 低 2 字节（从 libc 指针部分覆写）指定。
- **用堆地址当 `_flags`**：`_IO_FILE` 输出时按 `[_IO_write_base, _IO_write_ptr)` 写出数据。原文给出了触发泄漏的 `_flags` 条件（其表示 `_flags & 0xa00`、`_flags & 0x1000` 两处位模式满足，且 `write_base != write_ptr`）；把 `_flags` 整个覆盖成堆地址后，这些位由堆地址中的随机位决定，因此只有一定概率命中（失败就重跑）。
- **错位覆盖一字节清零**：第二次 largebin attack 把 `bk` 设到 `_IO_write_base - 7 - 0x10`，于是 8 字节的 victim 堆地址从 `_IO_write_base - 7` 开始写；小端序下地址最高字节（堆/mmap 地址 < 2^48，最高字节恒为 `0x00`）落在 `_IO_write_base` 的最低字节上，等价于把 `_IO_write_base` 最低字节清 `0`（原文注释 `modify io_write_base_one_byte --> '\x00'`）。`_IO_write_base` 向低地址页对齐移动后，输出窗口把 stdout 周边内存（含 libc/heap 指针）打印出来。
- **两处修改后的状态**（原文 gdb）：`_IO_2_1_stdout_` 的 `_flags` 变成小数值的堆地址，`_IO_write_base` 被错位清零低字节；下一次程序打印菜单/提示时泄漏 8 字节堆地址 + 6 字节 libc 地址（原文随后 `heap_base = data1 - 3584`、`libc_base = data2 - 3954339`）。
- **适用场景**：没有 show、没有可控内容写到 stdout 结构体的能力，但能反复制造 largebin attack（UAF + 伪造 largebin chunk）的 glibc 2.23 堆题。

## 触发条件

- glibc 2.23 堆题，无 show，UAF/编辑能力足以反复构造 largebin attack。
- 能从已释放 chunk 的 libc 指针（bk/fd 或残留 main_arena 地址）部分覆写低 2 字节把 `bk` 指向 `_IO_2_1_stdout_._flags - 0x10`、以及 `_IO_write_base - 7 - 0x10`（原文 libc 偏移按目标 libc 重新计算）。
- `_IO_2_1_stdout_._flags` 被改后需要命中泄漏位条件，按原文属概率事件（配合进程重启重试）。

## 利用步骤

1. 准备第一个假 largebin chunk（size 0x401/0x411 等），进入 largebin 前通过 UAF 改 `bk` 低 2 字节为 `(addr_of_flags - 0x10) & 0xffff`，触发插入后 largebin 把 victim 堆地址写到 `_IO_2_1_stdout_._flags`。
2. 准备第二个假 largebin chunk，把 `bk` 低 2 字节改成 `(addr_of_write_base - 7 - 0x10) & 0xffff`，触发插入后 8 字节堆地址错位写入，最高字节 `0x00` 把 `_IO_write_base` 最低字节清零。
3. 等程序下一次打印菜单/提示（`puts`/`printf` 走 stdout），从输出中的 8 字节堆地址与 6 字节 libc 地址解出 `heap_base` 与 `libc_base`。
4. 若第一次未命中（泄漏失败/程序退出），重跑进程重试。

## PoC

```python
# 两次 largebin attack（偏移为原文 libc 示例，实际按目标 libc 重算）
# 第一次：bk 低 2 字节 -> (_IO_2_1_stdout_._flags - 0x10) 低 16 位
edit(0x108, p64(0x401))        # fake first large chunk (size)
edit(0x508, p64(0x21)); edit(0x528, p64(0x21))
delete(0x110); add(0x400)
edit(0x608, p64(0x411))
edit(0x608+0x410, p64(0x21)); edit(0x608+0x430, p64(0x21))
delete(0x610)
edit(0x118, p16(0x2610))       # bk -> stdout._flags - 0x10 (原文 libc 低16位)
add(0x410)                     # largebin insert: stdout._flags = victim 堆地址

# 第二次：bk -> (_IO_write_base - 7 - 0x10) 低 16 位
edit(0x1008, p64(0x451))       # fake second large chunk
edit(0x1458, p64(0x21)); edit(0x1478, p64(0x21))
delete(0x1010); add(0x450)
edit(0x1508, p64(0x461))
edit(0x1968, p64(0x21)); edit(0x1988, p64(0x21))
delete(0x1510)
edit(0x1018, p16(0x2629))      # 错位地址：写 8 字节，最高字节 0x00 落到 write_base 最低字节
add(0x460)
# 之后 recv 菜单输出，拆出 heap/libc 指针
```

## 变体与关联

- 与既有 stdout 泄漏卡 [[binary-pwn-heap-stdout-partial-overwrite-libc-leak]] 的差异：该卡把 `_flags` 直接写成 `0xfbad1800` 并覆盖 `_IO_write_base` 低字节；本卡写原语只有 largebin attack（值只能是堆地址），用两次 attack 分别完成 `_flags` 与 `_IO_write_base` 的处理。
- 同一原语的利用：[[binary-pwn-heap-largebin-attack-version-diff-smaller-insert-bypass]]、[[binary-pwn-heap-house-of-husk-largebin-global-max-fast-printf-spec-trigger]]。
- 同一文章中的其他用法：写 `global_max_fast` 走 fastbin 越界（见 House of Corrosion 卡）、写 `_dl_open_hook` 劫持控制流。
- 边界：`_flags` 位条件靠堆地址随机位命中，存在失败概率；glibc 2.24+ vtable/IO 检查与布局变化需重新验证；无 largebin 可反复触发的场景不适用。

## 检测与防御

- 检测：`_IO_2_1_stdout_._flags` 变成堆地址样式（非 0xfbadxxxx）；`_IO_write_base` 最低字节异常为 0；连续两次 largebin 插入后程序打印出额外指针；进程重连/重启频率异常（爆破特征）。
- 防御：升级 glibc；对 stdout 结构做完整性校验；限制可反复触发的堆漏洞（修复 UAF）。
