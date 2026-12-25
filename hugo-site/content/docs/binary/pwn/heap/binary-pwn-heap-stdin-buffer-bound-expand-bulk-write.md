---
id: binary-pwn-heap-stdin-buffer-bound-expand-bulk-write
title: 改写 stdin FILE 缓冲边界 _IO_buf_end/_IO_buf_base：把下一次输入变成指向已知地址区间的大块连续写
type: scenario
domain: binary
path: binary/pwn/heap
technique: stdin-file-buffer-bound-expand-bulk-write
tags:
- pwn
- glibc
- io-file
- fsop
- stdin
- arbitrary-write
- buffer-expand
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1220
  verified_at: '2026-12-14T06:01:44+08:00'
  notes: 已对照原文与 exp 核对：一次任意写改 _IO_buf_end 后 scanf 触发 _IO_file_underflow 按新边界 read 进 _IO_buf_base 区间、payload 换行开头令解析失败避免第二次写破坏布局等细节与原文一致；PoC 已按原文 exp 将 payload 发送由 sendline 修正为 send；原文无图片；未复现
url: /docs/binary/pwn/heap/binary-pwn-heap-stdin-buffer-bound-expand-bulk-write/
draft: false
kb_aliases:
- stdin 缓冲区扩展
- _IO_buf_end 改写
- _IO_buf_base 改写
- FILE 缓冲任意区域写入
- scanf 输入缓冲覆写 libc 数据段
- 输入落点控制
---

## 一句话结论

当程序已有一次任意地址写、且之后还会从 stdin 读取输入时，把 `_IO_2_1_stdin_` 的 `_IO_buf_end`（或 `_IO_buf_base`）改写为目标区间边界，下一次 `scanf`/`getchar` 触发 `_IO_file_underflow` 时会按新边界执行 `read(fd, _IO_buf_base, _IO_buf_end - _IO_buf_base)`，攻击者随后发送的整段数据被一次性读入 `_IO_buf_base` 起的连续内存，途经的 FILE 结构、vtable 等被 payload 逐字节覆盖，相当于获得一次指向已知地址区间的大块连续写。

## 原理

- glibc 的 stdin 是带缓冲的 FILE。缓冲区为空时，`scanf`/`getchar` 走 `__underflow` → `_IO_file_underflow` → `_IO_SYSREAD(fp, fp->_IO_buf_base, fp->_IO_buf_end - fp->_IO_buf_base)`，把数据从 fd 读入 `_IO_buf_base.._IO_buf_end` 区间。
- 正常 stdin 的 `_IO_buf_base.._IO_buf_end` 很小（初始只有 `_shortbuf` 1 字节），因此每次只读少量字节。
- 用一次任意写把 `_IO_buf_end` 提高到目标区间高端（`_IO_buf_base` 不动），下一次读入时 read 长度变为 `_IO_buf_end - _IO_buf_base`，内核把攻击者发送的整段数据直接写入该区间；起点是 `_IO_buf_base`，payload 第 N 字节落在 `_IO_buf_base + N`，可按目标内存布局逐字节铺设（途经的原有字段用原值回填，需伪造的结构放在对应偏移）。
- 若目标区域位于 `_IO_buf_base` 之前，则改 `_IO_buf_base` 到低端，使区间向后覆盖目标；两个方向都要求已知 libc 基址与结构偏移。
- 输入被读入后 `scanf` 仍会从该缓冲区解析，payload 开头应让解析尽快失败/结束（例如以换行开头），避免解析成功后程序的第二次任意写破坏已铺设的布局。

## 触发条件

- 程序存在至少一次任意地址写（能写一个 8 字节指针），且之后还会从 stdin 读入攻击者数据（`scanf`/`fgets`/`getchar`/`read` 经 stdio 均可）。
- 已知 libc 基址（如程序泄露 `system` 等符号）与 `_IO_2_1_stdin_`、目标结构的固定偏移。
- 目标区间与 `_IO_buf_base` 的相对位置确定，且读入长度（区间大小）可接受。

## 利用步骤

1. 第一次任意写：`_IO_buf_end = 目标区间高端`（或 `_IO_buf_base = 目标区间低端`）。
2. 按 `_IO_buf_base` 起算的绝对布局构造 payload：从 `_IO_buf_base` 到目标结构之间途经的原有字段用原值回填；需要伪造的 FILE 结构、vtable 表项、ROP 数据放在对应偏移处。
3. 让程序再次读取 stdin，payload 整段被 read 进内存，完成对目标区间的连续覆写。
4. 程序后续流程（如 `fclose`/`puts`/`exit`）使用被改写的数据即触发后续利用。

## PoC

原文 exp（glibc 2.29）的关键片段：

```python
# 第一次任意写：把 stdin 输入缓冲上界扩到 _IO_helper_jumps+0x200
p.sendline(hex(stdin + 0x40))             # &_IO_2_1_stdin_._IO_buf_end
p.sendline(hex(IO_helper_jumps + 0x200))  # 新边界，位于目标结构之后

payload  = b'\x0a'                        # 换行开头，使 scanf 解析尽早结束
payload += b'\x00' * 4
payload += <按内存布局铺设的伪造数据>       # 从 _IO_buf_base 起逐字节对齐目标地址
p.send(payload)                           # read(0, _IO_buf_base, 0x119d) 整段读入
```

read 长度 = `_IO_buf_end - _IO_buf_base`；此后缓冲区中的伪造 stdout/`_IO_helper_jumps` 即生效。

## 变体与关联

- 反向变体：把 `_IO_buf_base` 改到目标区间低端，让输入从低地址起覆盖。
- 单字节变体：只有一次“写 0 字节”时，可清零 `_IO_buf_base` 末字节使起点前移来扩大区间（关联 [[binary-pwn-heap-nullbyte-stdin-buffer-expand-stdout-fsop]]，该卡为 glibc 2.39 的另一条链）。
- 扩展后的输入常用于向 libc 数据段交付伪造 FILE 结构/vtable（关联 [[binary-pwn-heap-glibc229-writable-vtable-fclose-finish-setcontext]]）。

## 检测与防御

- 该手法依赖任意写原语本身；消除任意写即消除入口。对 FILE 缓冲字段（`_IO_buf_base/_IO_buf_end`）做完整性检查可提高门槛，但常规 `_IO_vtable_check` 不覆盖这些字段。
- 审计二进制时关注“任意写 + 之后仍从 stdin 读大段输入”的组合。
