---
id: binary-pwn-heap-vtable-check-dl-addr-rtld-lock-hijack
title: 无 exit 可用的堆题：置零 stderr vtable 触发 malloc_assert→_IO_vtable_check→_dl_addr，劫持 _rtld_global 锁函数指针
type: scenario
domain: binary
path: binary/pwn/heap
technique: vtable-check-dl-addr-rtld-global-lock-hijack
tags:
- heap
- fsop
- vtable
- dl-addr
- rtld-global
- exit-hook
- malloc-assert
- tcache
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1159
  verified_at: '2026-12-13T13:49:00+08:00'
  notes: 已对照原文与30图核对；_dl_addr中call [r15+0xf08]与rdi=r15+0x908的反汇编截图、tcache key清零置零stderr vtable、malloc_assert触发路径均与原文一致；exp偏移+0xf90/+0x980已注明为本机ld布局需按目标重算
url: /docs/binary/pwn/heap/binary-pwn-heap-vtable-check-dl-addr-rtld-lock-hijack/
draft: false
kb_aliases:
- _dl_addr 链
- _IO_vtable_check 劫持
- _rtld_global 函数指针
- 非法 vtable 触发
- malloc_assert 触发
- exit_hook 替代
- tcache key 清零置零 vtable
---

## 一句话结论

当堆题里 libc 可写区不能用 malloc 申请（hook/IO 都打不了）、程序又用 `_exit` 而不是 `exit`（`_dl_fini`/exit_hook 路线失效）时，可以把 `_IO_2_1_stderr_` 的 vtable 置 0，再制造一次 `malloc_assert`：断言路径用 stderr 输出错误，`IO_validate_vtable` 发现非法 vtable 后进入 `_IO_vtable_check`，它调用 `_dl_addr` 做自检——而 `_dl_addr` 内部会通过 `_rtld_global` 里的 `_dl_rtld_lock_recursive` 函数指针对 `_dl_load_lock` 加锁（`call qword ptr [r15+0xf08]`，`rdi = r15+0x908`，r15 = `_rtld_global`）。提前用任意地址写把该函数指针改成栈迁移 gadget，并布置 rdi 指向的 ld 可写区，就能在断言时完成一次可控调用与栈 pivot，绕过沙盒走 ORW。

## 原理

- **为什么不用常规路线**：glibc 2.34+ 已移除 `__free_hook/__malloc_hook`；本题对 libc 可写区调用 malloc 受限，FSOP 需要的 `_IO_list_all`/`_IO_2_1_stderr_` 附近无法直接申请；程序以 `_exit` 结束，`exit()` 的 `__run_exit_handlers → _dl_fini → _rtld_global` 锁函数指针（经典 exit_hook）不会执行。剩下的可用执行点来自“断言/错误输出必须走 stdio”这一事实。
- **非法 vtable 的自检路径**：`malloc_assert`（top chunk 损坏、分配超大块等触发）会 `__fxprintf → vfprintf(stderr)`；`IO_validate_vtable(vtable)` 检查 vtable 是否落在 `__libc_IO_vtables` 段内，vtable 为 0 时检查失败，进入 `_IO_vtable_check`。该函数为确认自身是否在共享库中，会调用 `_dl_addr(_IO_vtable_check, &di, &l, NULL)`。
- **`_dl_addr` 的锁**：`_dl_addr` 开头对全局加载锁加锁：反汇编中可见 `lea rdi, [r15+0x908]`（r15 由 `[rip+X]` 加载为 `_rtld_global`，`rdi = &_dl_load_lock`）与 `call qword ptr [r15+0xf08]`（`_dl_rtld_lock_recursive`）。这两个指针位于 ld.so 映射的 `_rtld_global` 可写数据段，正是 exit_hook 用的同一组函数指针，但触发点换成了“vtable 检查 → 动态链接器锁”。
- **置零 vtable 的零写原语**：glibc 从 tcache 取出 chunk 时会清空 `tcache_entry->key`（chunk 用户区 +0x8 的 8 字节）；通过 tcache perthread 劫持让一次分配的用户区 +0x8 恰好落在 `_IO_2_1_stderr_._vtable` 上，取块时的清零就等于把 vtable 写成 0，不需要额外的任意写。
- **为什么成立**：动态链接器的锁调用发生在 `__libc_fatal` 之前，函数指针来自可写数据段且没有指针保护（ld 版本相关），攻击者已有任意地址写与 libc/ld 基址即可替换它；rdi 指向的 `_dl_load_lock` 区域本身也可写，可作为伪造上下文/内存操作数。
- **版本敏感性**：`_rtld_global` 中锁函数指针与 `dl_load_lock` 的偏移随 ld 版本变化（本题反汇编为 +0xf08/+0x908，exp 中实际生效偏移与外层结构布局相关），必须以目标 ld.so 的反汇编锚点（`call [r15+X]`、`lea rdi,[r15+Y]`）现场计算，不能照抄常量。

## 触发条件

- glibc 堆题具备任意地址分配/写入（典型如 tcache_perthread_struct 劫持、largebin attack、fastbin dup），能写 `_rtld_global` 与 `_IO_2_1_stderr_` 所在区域（或能通过 tcache key 清零间接置零 vtable）。
- 程序以 `_exit`/`syscall exit` 结束或 seccomp 限制使 `exit()` 的 `_dl_fini` 路径不可用；hook 与普通 FSOP 落点被限制。
- 能触发 `malloc_assert`（例如破坏 top chunk size 后申请超大块，或触发 glibc 内部断言）。
- 已泄露 libc 与 ld 基址；知道目标 ld 版本的 `_rtld_global` 偏移。

## 利用步骤

1. 常规泄露 heap/libc 基址，建立任意地址申请（如改 tcache_perthread_struct 让 malloc 返回指定地址）。
2. 对 `_IO_2_1_stderr_` 的 vtable 做零写：分配一个其用户区 +0x8 与 vtable 字段重叠的 tcache 块，取块时 tcache 清 key 即把 vtable 置 0（也可用已有任意写直接写 0）。
3. 计算目标 ld.so 中 `_rtld_global` 基址与两个关键偏移：反汇编 `_dl_addr`，找 `lea rdi,[r15+Y]`（`_dl_load_lock`）与 `call qword ptr [r15+X]`（`_dl_rtld_lock_recursive`）。
4. 把 `[r15+X]` 写成栈迁移 gadget（如 `setcontext+61` 或直接控制 rdi 的 gadget），并在 `[r15+Y]` 指向的 ld 可写区布置 SigreturnFrame/ROP（本题 exp 用 setcontext+61 + SROP 帧，rdi 刚好指向该区域）。
5. 触发 `malloc_assert`（例如把 top chunk size 改坏后请求大块），断言输出经 stderr → 非法 vtable → `_IO_vtable_check` → `_dl_addr` → 劫持的锁函数指针 → 栈迁移。
6. 执行 ORW 链读 flag；用 `add rsp`/SROP 调整栈以适配调用时的寄存器现场。

## PoC

```python
# 前置：已泄露 libc/ld 基址，且已有 tcache_perthread 任意申请（省略布局）
rtld = ld_base + ld.sym['_rtld_global']
lock_fp_off = 0xf08        # 以反汇编 call [r15+0xf08] 为准，版本相关
load_lock_off = 0x908      # lea rdi, [r15+0x908]

# 1) 置零 stderr vtable（tcache key 清零原语，或直接任意写 0）
write_addr(stderr + vtable_off, p64(0))

# 2) 劫持锁函数指针与 rdi 指向的 ld 可写区
frame = SigreturnFrame()
frame.rdi = 0; frame.rsi = 0; frame.rdx = 0x100
frame.rsp = rtld + load_lock_off        # 以实际可控区调整
frame.rip = libc_base + libc.sym['read']
write_addr(rtld + lock_fp_off, p64(libc_base + libc.sym['setcontext'] + 61))
write_addr(rtld + load_lock_off, bytes(frame)[0x28:])   # setcontext 从 rdx/rsp 起恢复

# 3) 触发 malloc_assert（破坏 top size 后申请超大块）
add(p64(0) + p64(0x88))   # 示例：写坏 top chunk 的 size
add(b'\n')                # 触发断言
```

说明：exp 骨架与偏移来自题目样本（原文 exp 用 `_rtld_global+0xf90`/`+0x980` 等本机 ld 布局，反汇编截图则显示 +0xf08/+0x908），不同 ld 版本必须重算；本卡未在本机复跑。

## 变体与关联

- **触发变体**：任何“断言/错误输出走 stderr”的路径（malloc_assert、assert 宏、glibc 内部 `__libc_message`）都可能落到 vtable 检查；也可直接伪造 stderr 的 FILE 结构走 FSOP。
- **执行原语变体**：`_rtld_global` 锁函数指针与 exit_hook（`_dl_fini`）是同一组目标；能 `exit()` 时优先用 exit_hook，不能用时用本卡的 `_dl_addr` 路径。
- **零写变体**：tcache key 清零、`calloc` 清零、`memset`、unlink 写入零等都可用来把 vtable/函数指针清零。
- **关联卡片**：[[binary-pwn-format-string-exit-hook-rtld-global]]（exit → `_dl_fini` → `_rtld_global` 锁指针的常规 exit_hook）、[[binary-pwn-heap-house-of-kiwi-malloc-assert-file-jumps-sync-setcontext]]（同样用 malloc_assert，但走 `_IO_file_sync → setcontext`）、[[binary-pwn-heap-house-of-cat-wfile-seekoff-wide-vtable-bypass-vtable-check]]（vtable 检查的绕过方向）、[[binary-pwn-heap-glibc-exit-initial-pointer-guard-forge-system]]。
- **边界**：ld 版本升级、指针保护（PTR_MANGLE）覆盖锁指针、stderr 被提前关闭/替换、无法触发断言时链不成立；只读映射下 `_rtld_global` 不可写也不成立。

## 检测与防御

- **防御/加固**：seccomp 下关闭/重定向 stderr 并禁用断言输出；使用静态链接或不同 libc 布局会改变偏移，但“错误输出必经 stdio”仍是共性入口，生产程序应避免在断言路径处理不可信状态。
- **检测视角（CTF 以外）**：监控进程写 ld.so 数据段（`_rtld_global` 区域）或把 stdio vtable 写成非法值的异常行为，可作为 FSOP/exit_hook 类利用的内存特征。
- **解题验证**：命中后确认 Rip 落在 gadget、rdi 指向 `_dl_load_lock`；若未命中，优先检查 vtable 是否真的为 0、断言是否被触发、ld 偏移是否取自当前映射。
