---
id: binary-pwn-heap-unsortedbin-attack-stdin-buf-end-scanf-malloc-hook-onegadget
title: unsorted bin attack 改写 _IO_2_1_stdin_._IO_buf_end 为 main_arena+0x58：下一次 scanf 从 _shortbuf 起大块读入覆盖 __malloc_hook 写 one_gadget
type: scenario
domain: binary
path: binary/pwn/heap
technique: unsortedbin-attack-stdin-io-buf-end-scanf-malloc-hook
tags:
- pwn
- glibc
- heap
- unsorted-bin-attack
- stdin
- io-file
- malloc-hook
- scanf
- onegadget
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1454
  verified_at: '2026-12-21T04:34:07+08:00'
  notes: 已对照原文核对：unsorted bin attack 固定写 main_arena+0x58 到 _IO_2_1_stdin_._IO_buf_end，scanf 经 _IO_SYSREAD 从 _shortbuf 大块读入覆盖 __malloc_hook 写 one_gadget；PoC payload 与原文代码一致。
url: /docs/binary/pwn/heap/binary-pwn-heap-unsortedbin-attack-stdin-buf-end-scanf-malloc-hook-onegadget/
draft: false
kb_aliases:
- unsorted bin attack 打 stdin
- _IO_buf_end 改 main_arena+0x58
- scanf 覆写 __malloc_hook
- stdin _shortbuf 缓冲扩展
- glibc 2.24 vtable check 之外的写法
---

## 一句话结论

glibc 2.24 的 vtable 校验让 House of Orange 的假 vtable 失效时，还有一条不经 FSOP 的路：用 unsorted bin attack 把 `_IO_2_1_stdin_._IO_buf_end` 改成它固定写入的 `main_arena+0x58`；stdin 无缓冲时 `_IO_buf_base` 指向 `_shortbuf`（`_IO_2_1_stdin_+0x83`），于是下一次 `scanf` 的 `_IO_SYSREAD` 会从该处一直读到 main_arena+0x58，途中覆盖 `__malloc_hook`（= main_arena-0x10）；payload 里保好 `_lock` 与 vtable 后把 one_gadget 放到 `__malloc_hook`，下一次 malloc 即得 shell。

## 原理

- unsorted bin attack 的写值是固定的：把 unsorted chunk 的 `bk` 设为 `target-0x10`，malloc 摘链时会把 unsorted bin 头地址（原文记作 `main_arena+0x58`）写到 `target`。
- 选 `target = &_IO_2_1_stdin_._IO_buf_end`（`_IO_2_1_stdin_ + 0x40`）：改写后 `_IO_buf_end = main_arena+0x58`。
- 若 stdin 是无缓冲（`_IO_UNBUFFERED`，pwn 题里常见 `setvbuf(stdin, NULL, _IONBF, 0)`），首次 underflow 后 `_IO_doallocbuf` 会走 `_IO_setb(fp, fp->_shortbuf, fp->_shortbuf+1, 0)`，即 `_IO_buf_base = &_shortbuf = _IO_2_1_stdin_+0x83`、`_IO_buf_end = _shortbuf+1`。
- 下一次 `scanf` → `_IO_file_underflow` → `_IO_SYSREAD(fp, _IO_buf_base, _IO_buf_end - _IO_buf_base)`：上界被改到 main_arena+0x58 后，read 区间变成 `[_IO_2_1_stdin_+0x83, main_arena+0x58)`。glibc 2.24 的布局里 `__malloc_hook = main_arena - 0x10`，落在该区间内 → 攻击者发送的数据被整段 read 进 libc 数据段，`__malloc_hook` 被覆盖（原文："在 `_IO_buf_base` 和 `_IO_buf_end`(`main_arena+0x58`) 之间存在 `__malloc_hook`"）。
- 写入从 `_shortbuf` 开始，会经过 `_IO_2_1_stdin_` 的多个字段：payload 需在 `+0x88` 写回原 `_lock` 指针（`u64(_IO_2_1_stdin_+0x88)`）、在 `+0xd8` 写回合法 `_IO_file_jumps`，其余填零；到 `__malloc_hook` 写完 one_gadget 即停，不能再往后写坏 main_arena 的数据（原文："注意尽量不要破坏已有数据"）。
- 由此不需要伪造 vtable、也不进入 `_IO_flush_all_lockp`，绕开了 glibc 2.24 `IO_validate_vtable` 对 vtable 指针的范围校验。

## 触发条件

- glibc 2.24（原文环境；`__malloc_hook = main_arena - 0x10`、`_shortbuf` 偏移 0x83 等布局随版本/发行版需核对）。
- 有 unsorted bin attack 能力（能改 unsorted chunk 的 `bk` 并触发 malloc 摘链）。
- stdin 为无缓冲，`_IO_buf_base` 指向 `_shortbuf`；已泄露 libc 基址，能选一个 one_gadget。

## 利用步骤

1. 泄露 libc 基址；确认 stdin 无缓冲（`_IO_buf_base` 为 `_shortbuf`）。
2. 把 unsorted chunk 的 `bk` 设为 `&_IO_2_1_stdin_._IO_buf_end - 0x10`，触发一次 malloc 完成 unsorted bin attack，得到 `_IO_2_1_stdin_._IO_buf_end = main_arena+0x58`。
3. 构造 payload（从 `_shortbuf` 起）：`b"\x00"*5`（_shortbuf 加填充）、`p64(lock)`（原 `_lock` 指针）、`p64(0)*9`（_offset/_codecvt/_wide_data/.../_mode 区）、`p64(_IO_file_jumps)`（+0xd8，vtable 还原为合法表）、`b"\x00" * (__malloc_hook - _IO_2_1_stdin_ - 0xe0)`、`p64(one_gadget)`（写到 `__malloc_hook`）。
4. 让程序再次从 stdin 读（`scanf` 等）：`_IO_file_underflow` 执行大 read，payload 落到 `_shortbuf` 起、覆盖到 `__malloc_hook`。
5. 之后任意一次 malloc 触发 `__malloc_hook` 的 one_gadget。

## PoC

```python
def get_stdin_lock_offset():
    IO_2_1_stdin = libc.sym['_IO_2_1_stdin_']
    return libc.u64(IO_2_1_stdin + 0x88)          # 原 _lock 指针

payload  = b"\x00" * 5                            # 从 _shortbuf (0x83) 起
payload += p64(libc_base + get_stdin_lock_offset())  # 0x88 _lock 原值
payload += p64(0) * 9                             # 0x90 .. 0xd7
payload += p64(libc_base + libc.sym['_IO_file_jumps'])  # 0xd8 vtable 还原合法表
payload += b"\x00" * (libc.sym['__malloc_hook'] - libc.sym['_IO_2_1_stdin_'] - 0xe0)
payload += p64(one_gadget)                        # __malloc_hook
```

```text
unsorted chunk->bk = &_IO_2_1_stdin_._IO_buf_end - 0x10
malloc(...)  ->  _IO_2_1_stdin_._IO_buf_end = main_arena + 0x58
scanf(...)   ->  read(0, _shortbuf, main_arena+0x58 - (stdin+0x83)) 覆盖到 __malloc_hook
下一次 malloc -> one_gadget
```

## 变体与关联

- 关联：同一「改 `_IO_2_1_stdin_` 缓冲边界 → 下一次 stdin 读大块连写」的通用手法（任意写原语版）见 [[binary-pwn-heap-stdin-buffer-bound-expand-bulk-write]]；本卡是用 unsorted bin attack 的固定写值去改 `_IO_buf_end`。
- 关联：单字节 0 改 `_IO_buf_base` 低字节的版本见 [[binary-pwn-heap-stdin-buf-base-nullbyte-redirect-malloc-hook]]、[[binary-pwn-heap-nullbyte-stdin-buffer-expand-stdout-fsop]]。
- 关联：House of Orange 与 glibc 2.24 vtable 校验绕过见 [[binary-pwn-heap-io-str-jumps-finish-free-buffer-system]]。

## 检测与防御

- 防御：消除 unsorted bin attack（glibc 2.29+ 在 unsorted bin 摘链时校验 `bck->fd == victim`，该写会被 `malloc(): unsorted double linked list corrupted` 拦下）；`__malloc_hook` 在 glibc 2.34 已移除。
- 检测：`_IO_2_1_stdin_._IO_buf_end` 指向 libc 数据段（main_arena 附近）；崩溃日志里 unsorted bin 链表完整性报错；stdin 缓冲边界异常扩大。
