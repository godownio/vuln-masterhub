---
id: binary-pwn-heap-exit-unbuffer-setbuf-vtable-onegadget
title: exit 清理时 _IO_unbuffer_all 的 setbuf 槽劫持：stdout vtable 部分覆写 + onegadget
type: scenario
domain: binary
path: binary/pwn/heap
technique: exit-io-unbuffer-setbuf-slot-hijack
tags:
- pwn
- heap
- io-file
- vtable
- setbuf
- exit
- onegadget
- partial-overwrite
- full-relro
- glibc
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1262
  verified_at: '2026-12-14T17:09:21+08:00'
  notes: 已对照原文全文与图08/09/10/11/12/13核对：exit→__run_exit_handlers→_IO_cleanup→_IO_unbuffer_all 调用 vtable+0x58(setbuf)；stdout vtable 指针低2字节改向 stdout+0x48、setbuf 槽落 stdout+0xa0，onegadget 低3字节(0xf02a4)共5轮单字节写与原文 exp 一致；图12/13 gdb 断点证实 [rax+0x58] 调用与改写成功。未验证点：未在本环境复现；_rtld_global+0xf08 替代路线按跳过处理。
url: /docs/binary/pwn/heap/binary-pwn-heap-exit-unbuffer-setbuf-vtable-onegadget/
draft: false
kb_aliases:
- _IO_unbuffer_all 劫持
- exit setbuf 槽
- setbuf 槽 onegadget
- stdout vtable 部分覆写 exit
- 退出流程 IO 劫持
- IO_jump_t +0x58
---

## 一句话结论

程序调用 `exit()` 时，`__run_exit_handlers → _IO_cleanup → _IO_unbuffer_all` 会对每个 FILE 调用其 vtable 的 `__setbuf` 槽（`IO_jump_t` 偏移 0x58）；只要已知 libc 基址并有一个按地址写字节的原语，把 stdout 的 vtable 指针低 2 字节部分覆写为指向 stdout 自身可写区（如 `stdout+0x48`），再把 onegadget 的低 3 字节写到该 vtable+0x58 槽（如 `stdout+0xa0`），`exit()` 时的 setbuf 调用就会跳转到 onegadget，无需控制返回地址。

## 原理

- **exit 的 stdio 清理路径**：`exit()` → `__run_exit_handlers` → `_IO_cleanup` → `_IO_unbuffer_all`，后者遍历 `_IO_list_all` 中的每个 FILE，对未关闭缓冲的流调用 `fp->vtable->__setbuf(fp, NULL)`。`IO_jump_t` 的槽位中 `__finish` 在 +0x10、`__overflow` 在 +0x18、`__setbuf` 在 +0x58（88 字节）。
- **为什么能劫持**：Full RELRO 只保护程序自身 GOT；`_IO_2_1_stdout_` 结构与 `_IO_file_jumps` 都在 libc 可写数据段。stdout 的 vtable 指针位于 `_IO_2_1_stdout_ + 0xd8`，它与 `_IO_file_jumps` 同属 libc 映射，高位相同，只覆写低 2 字节即可改向。
- **为什么指向 stdout 自身**：把 vtable 指针改成 `stdout + 0x48`（示例 `vtable_ptr - 0x90`）后，`+0x58` 槽正好落在 `stdout + 0xa0`（`_wide_data` 字段）——这是可写的结构体内存，不必在 libc 静态区构造完整假跳表；只需保证这一个槽的内容可控。
- **onegadget 只写低 3 字节**：`stdout + 0xa0` 原内容是指向 libc 的指针，与 onegadget 高位字节相同，写入低 3 字节即可；同理 vtable 指针低 2 字节部分覆写即可。
- **版本边界**：glibc 2.24 起 `_IO_vtable_check` 要求 vtable 落在 `__libc_IO_vtables` 段，指向 stdout 自身的 vtable 会被拒绝；本手法适用于无该校验的旧 glibc（示例环境为 2.23 系列）。

## 触发条件

- 程序最终调用 `exit()`（不是 `_exit`/`sys_exit`），从而执行 stdio 清理；
- 已获得 libc 基址（示例程序直接打印 `sleep` 地址）；
- 有按地址写任意字节的原语（示例为 5 轮「读 8 字节地址 + 读 1 字节值」的单字节写）；
- glibc 无 vtable 指针校验（2.23 及更早），或已有校验绕过；
- stdout 未被关闭/仍挂在 `_IO_list_all` 上（示例中 close(1)/close(2) 只关 fd，不影响 FILE 结构与 exit 清理）。

## 利用步骤

1. 泄漏 libc 基址（示例：printf 给出 `sleep` 地址，减符号偏移）。
2. 计算 `vtable_ptr = libc_base + _IO_2_1_stdout_ + 0xd8`，`fake_vtable = vtable_ptr - 0x90`（即 `stdout + 0x48`），`fake_setbuf = fake_vtable + 0x58`（即 `stdout + 0xa0`）。
3. 用两次单字节写，把 `vtable_ptr` 的低 2 字节改成 `fake_vtable` 的低 2 字节。
4. 用三次单字节写，把 onegadget 的低 3 字节写到 `fake_setbuf`。
5. 让程序走到 `exit()`；`_IO_unbuffer_all` 调用 `setbuf` 槽，控制流进入 onegadget。

## PoC

```python
from pwn import *
# 地址与偏移按目标 libc 重算；示例为 glibc 2.23 系列
libc_base = sleep_addr - libc.sym['sleep']
onegadget = libc_base + 0xf02a4
vtable_ptr = libc_base + 0x3c56f8      # _IO_2_1_stdout_ + 0xd8
fake_vtable = vtable_ptr - 0x90        # stdout + 0x48
fake_setbuf = fake_vtable + 0x58       # stdout + 0xa0

def write_byte(addr, byte):
    p.send(p64(addr))
    p.send(bytes([byte]))

for i in range(2):
    write_byte(vtable_ptr + i, p64(fake_vtable)[i])
for i in range(3):
    write_byte(fake_setbuf + i, p64(onegadget)[i])
# 程序随后 exit(1337) 触发
```

说明：示例程序在泄漏后关闭了 1/2 号 fd，只剩这 5 次单字节写机会，因此选择 2 字节改 vtable 指针 + 3 字节写 onegadget 的组合。

## 变体与关联

- 变体：同一程序的另一条 exit 路线是把 onegadget 写到 `_rtld_global` 的锁函数指针（如 `_rtld_global+0xf08`），由 `__run_exit_handlers → _dl_fini` 调用；见 [[binary-pwn-format-string-exit-hook-rtld-global]]。
- 变体：同样的槽位思路可改其它 FILE（stderr/stdin）或 `__overflow`/`__finish` 槽，只要 exit 路径会调用到。
- 关联：stdout 部分覆写泄露（[[binary-pwn-heap-stdout-partial-overwrite-libc-leak]]）、`_IO_vtable_check` 绕过、FSOP 系列。
- 边界：glibc 2.24+ 的 vtable 校验、程序使用 `_exit`、stdout 已从链表摘除或已被 `setbuf(stdout, NULL)` 置为无缓冲时，该路径不成立。

## 检测与防御

- 升级 glibc 启用 `_IO_vtable_check`，拒绝指向非 `__libc_IO_vtables` 段的 vtable 指针；
- 运行期检测 stdout 的 vtable 指针偏离 `_IO_file_jumps`、`_wide_data` 区域出现 gadget 低字节；
- 减少 exit 时的 stdio 清理面（提前关闭/摘除流），seccomp 限制 `execve`。
