---
id: binary-pwn-heap-glibc229-writable-vtable-fclose-finish-setcontext
title: glibc 2.29 vtable 段可写 + fclose FSOP：覆写 _IO_helper_jumps.__finish 为 setcontext+53，借 rdx=当前 vtable 栈迁移 ORW
type: scenario
domain: binary
path: binary/pwn/heap
technique: glibc229-writable-vtable-fclose-finish-setcontext-pivot
tags:
- pwn
- glibc
- fsop
- io-file
- vtable
- fclose
- setcontext
- stack-pivot
- orw
- seccomp
cve: []
severity: high
confidence: high
status: verified
affected_versions: glibc 2.29
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1220
  verified_at: '2026-12-14T05:59:13+08:00'
  notes: 已对照原文核对：2.23/2.27 vtable 只读与 2.29 可写的对照、fclose 到 _IO_FINISH 到 setcontext+53 的 rdx=vtable 栈迁移、setcontext 各取数偏移与 ORW 布置均一致；affected_versions 依原文对 glibc 2.29 可写特性的明确表述；未复现
url: /docs/binary/pwn/heap/binary-pwn-heap-glibc229-writable-vtable-fclose-finish-setcontext/
draft: false
kb_aliases:
- glibc 2.29 vtable 可写
- fclose FSOP
- _IO_FINISH 劫持
- _IO_helper_jumps __finish
- setcontext+53 栈迁移
- rdx=vtable 栈迁移
- fclose(stdout) 利用
---

## 一句话结论

glibc 2.29 中 libio vtable（如 `_IO_helper_jumps`）位于可写段；当程序对 stdout 等调用 `fclose` 时，`_IO_FINISH(fp)` 经 `fp->vtable->__finish` 间接调用，把 stdout 的 vtable 指针改为仍在 `__libc_IO_vtables` 合法区间内、但表项已被篡改的 `_IO_helper_jumps`，并将该表 `__finish` 槽改成 `setcontext+53`，fclose 触发时 rdx 恰为 `fp->vtable`，setcontext 以 `[rdx+0xa0]` 为新 rsp、`[rdx+0xa8]` 经 push 作返回地址，完成到攻击者 ROP 的栈迁移（seccomp 禁 execve 时用 open/read/write 读 flag）。

## 原理

- **vtable check 只校验指针范围**：glibc 2.24+ 的 `IO_validate_vtable` 只检查 vtable 指针落在 `__start___libc_IO_vtables..__stop___libc_IO_vtables` 区间内，不校验表内容；把指针换成合法 vtable 后仍能通过。
- **glibc 2.29 的 vtable 段可写**：与 2.23/2.27 中 vtable 位于只读页（r--p）不同，2.29 的 `_IO_helper_jumps` 等 vtable 位于可写段（rw-p，原文 gdb 验证），可直接改写表内函数指针——这是该链成立的关键版本特性。有的题目会主动 `mprotect` 部分 vtable 页为只读，需要挑选未被保护的 vtable（原文选中 `_IO_helper_jumps`）。
- **fclose 触发路径**：`_IO_new_fclose` → `_IO_FINISH(fp)`，宏展开为 `(fp->vtable->__finish)(fp, 0)`；调用前 rdx 被装载为 `fp->vtable` 指针，因此被调函数入口处 rdx 指向攻击者可控的 vtable 内存。
- **setcontext+53 的栈迁移**：`setcontext+53` 起依次 `mov rsp,[rdx+0xa0]; mov rbp,[rdx+0x78]; ... mov rcx,[rdx+0xa8]; push rcx; ... ret`。把 `[rdx+0xa0]` 设为 ROP 栈地址、`[rdx+0x78]` 设为 ROP 地址-8、`[rdx+0xa8]` 设为 `leave;ret` gadget，`push rcx; ret` 后执行 `leave;ret` 完成迁移；同时 `[rdx+0x68]/[rdx+0x70]/[rdx+0x88]` 会装入 rdi/rsi/rdx，可用于给 ROP 首步 open 准备参数（如 `/flag` 指针）。
- **ROP 与沙箱**：seccomp 白名单含 open/read/write 而无 execve，ROP 用 syscall 完成 ORW；ROP 链布置在 main_arena 前的大段零字节区域（已知 libc 偏移，无堆地址需求）。

## 触发条件

- glibc 2.29（vtable 段可写）；2.24+ 的 vtable check 存在但不阻止本手法。
- 程序在可控时机对 stdout/stdin/stderr 调用 `fclose`（或其它走 `_IO_FINISH` 的路径）。
- 具备任意写/大块连续写原语，能改写 stdout FILE 的 vtable 指针、`_IO_helper_jumps` 表项，并按 setcontext 取数偏移布置上下文与 ROP；已知 libc 基址。
- 目标 sandbox 禁用 execve 时以 ORW 代替 getshell。

## 利用步骤

1. 泄露 libc 基址，确定 `_IO_2_1_stdout_`、`_IO_helper_jumps`、`setcontext`、`leave;ret` 偏移。
2. 把 `_IO_2_1_stdout_` 的 vtable 指针改为 `_IO_helper_jumps`。
3. 把 `_IO_helper_jumps` 的 `__finish` 槽（`_IO_jump_t+0x10`）改为 `setcontext+53`；在 rdx 指向的这段 vtable 内存里按 setcontext 的取数偏移布置 `[+0x78]=ROP 地址-8`、`[+0xa0]=ROP 栈地址`、`[+0xa8]=leave;ret`、`[+0x68]/[+0x70]` 等参数。
4. 在已知零字节区域布置 open/read/write 的 ROP 链。
5. 程序执行 `fclose(stdout)` → `_IO_FINISH` 调用被劫持的 `__finish` → setcontext 栈迁移 → ROP 读 flag。

## PoC

```c
// 关键字段（偏移以目标 libc-2.29 核对；stdout 结构 vtable 在 +0xd8）
*(size_t *)(stdout + 0xd8)            = IO_helper_jumps;   // 指向合法 vtable，通过 check
*(size_t *)(IO_helper_jumps + 0x10)   = setcontext + 53;   // __finish 槽
*(size_t *)(IO_helper_jumps + 0x78)   = rop_stack - 8;     // rbp
*(size_t *)(IO_helper_jumps + 0xa0)   = rop_stack;         // 新 rsp
*(size_t *)(IO_helper_jumps + 0xa8)   = leave_ret;         // push 后 ret 的入口
// [IO_helper_jumps+0x68/+0x70/+0x88] 按需布置 rdi/rsi/rdx
fclose(stdout);   // _IO_FINISH -> __finish(fp, 0)，rdx = stdout->vtable
```

setcontext+53 取数示意（glibc 2.29）：`rsp=[rdx+0xa0]; rbp=[rdx+0x78]; rcx=[rdx+0xa8]; push rcx; rsi=[rdx+0x70]; rdi=[rdx+0x68]; rdx=[rdx+0x88]; ret`。

## 变体与关联

- 同一 rdx 取数机制也用于 `_IO_file_jumps.sync` + `setcontext+61` 的 malloc_assert 触发链（关联 [[binary-pwn-heap-house-of-kiwi-malloc-assert-file-jumps-sync-setcontext]]，触发点与 vtable 槽不同）。
- 2.24–2.27 无法改写合法 vtable 内容，需用 `_IO_str_jumps-0x8` 错位等手法（关联 [[binary-pwn-heap-io-str-jumps-finish-free-buffer-system]]）。
- 交付方式：可用 stdin 缓冲边界扩展把大块伪造数据一次写入 libc 数据段（关联 [[binary-pwn-heap-stdin-buffer-bound-expand-bulk-write]]）。
- 触发点可换其它走 `_IO_FINISH` 的路径（exit 时的 `_IO_cleanup` 等），但需保证 vtable 指针落在合法段内。

## 检测与防御

- 该手法依赖任意写原语与对 libc 数据段的写能力；防御核心是消除任意写。
- 加固思路：把 `__libc_IO_vtables` 段整段 `mprotect` 只读（2.29 下默认可写）；对 FILE 结构 vtable 指针与表内容做额外校验。
- 审计二进制时关注“任意写 + fclose(std*)/exit”组合与 seccomp 禁 execve 的沙箱题。
