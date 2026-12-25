---
id: binary-pwn-heap-glibc236-wfile-rdx-rbx-magic-gadget-setcontext-orw
title: glibc 2.36 的 _IO_wfile wide 虚表 FSOP：用 mov rdx,rbx; call [rax+0x38] magic gadget 补 rdx 接 setcontext+61，mprotect 堆页执行 ORW shellcode
type: scenario
domain: binary
path: binary/pwn/heap
technique: glibc236-wfile-rdx-rbx-magic-gadget-setcontext-orw
tags:
- pwn
- heap
- glibc236
- largebin
- fsop
- io-wfile-jumps
- setcontext
- magic-gadget
- mprotect
- shellcode
- seccomp
- orw
- uaf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1180
  verified_at: '2026-12-13T18:43:19+08:00'
  notes: 已对照原文全文与48张图核对；图1确认seccomp对open/openat/execve/execveat返回TRACE；图2确认free后不清槽位的UAF；exp中unsorted大块fd泄libc、残留堆指针泄heap、edit已释放块把bk_nextsize置为_IO_list_all减0x20后申请触发largebin写入、fake wide FILE走_IO_wfile_jumps、libc加0x5e5b0的mov rdx rbx与call rax加0x38接setcontext加61、frame内mprotect堆页再跳ORW shellcode均与原文一致；未在本机复跑PoC，偏移需按目标libc重算
url: /docs/binary/pwn/heap/binary-pwn-heap-glibc236-wfile-rdx-rbx-magic-gadget-setcontext-orw/
draft: false
kb_aliases:
- glibc 2.36 setcontext rdx
- rbx 转 rdx 桥接 setcontext
- mov rdx rbx magic gadget
- _IO_wfile_jumps 宽虚表 FSOP
- largebin attack _IO_list_all wide FILE
- setcontext+61 mprotect ORW
- wide vtable 接 setcontext
---

## 一句话结论

在 glibc 2.36 上，用 UAF 泄露地址并做 largebin attack 把 `_IO_list_all` 指向堆上伪造的 wide FILE 后，`exit` 的 `_IO_flush_all_lockp` 会经 `_IO_wfile_jumps` 走到伪造的宽虚表槽；与 2.35 能由 IO 路径直接把上下文指针送进 `rdx` 不同，2.36 需要在槽里放一个 `mov rdx, rbx; call qword ptr [rax + 0x38]` 形态的 magic gadget：它把 `rbx` 转到 `rdx`，再调用 `[rax+0x38]` 处的 `setcontext+61`，由 `setcontext` 从 `rdx` 恢复 SigreturnFrame，先 `mprotect` 把堆页改成 RWX，再跳入紧随的 ORW shellcode。

## 原理

- **入口与泄露**：菜单堆存在 UAF（`free` 后不清槽位，`show` 可读已释放块、`edit` 可写）。先把释放进 unsorted bin 的大块 `fd` 读出来得到 libc 基址，再从已释放块残留的堆指针得到堆基址。
- **largebin attack 写 `_IO_list_all`**：largebin 插入维护 `fd_nextsize/bk_nextsize` 链时执行“把 victim 写到 `victim->bk_nextsize->fd_nextsize`”，而 `fd_nextsize` 位于 chunk+0x20。令 `bk_nextsize = _IO_list_all - 0x20`，写入落点就是 `_IO_list_all = victim`，victim 是堆上伪造的 FILE 区。
- **伪造 wide FILE 并触发**：`exit()` 调 `_IO_flush_all_lockp` 遍历 `_IO_list_all`，按 `_mode` 与 `_wide_data->write_ptr > write_base` 判断 flush；把 `_mode` 置 1、伪造 `_wide_data` 使写指针大于基址即进入 `_IO_wfile` 宽字符路径，主 vtable 用 `_IO_wfile_jumps`（落在合法 vtable 区间，可过 `_IO_vtable_check`）。
- **2.36 的 rdx 问题**：`setcontext+61` 从 `rdx` 读取伪造的 `ucontext_t` 并恢复 r12–r15、rbp、rbx、rsi、rdi、rdx、rsp 等寄存器，不再直接读 `rdi`；而 `_IO_wfile` 宽虚表调用点能稳定给出的是 `rbx`（伪造结构/宽数据指针）而不是 `rdx`。因此把宽虚表目标槽指向 magic gadget `mov rdx, rbx ; call qword ptr [rax + 0x38]`：它先令 `rdx = rbx`，再调用 `[rax+0x38]`；把该槽函数指针布置为 `setcontext+61`，就能以 `rdx` 指向伪造 frame 进入 `setcontext`。
- **frame 与收尾**：frame 里设置 `rdi`=堆页基址、`rsi`=页大小、`rdx`=7、`rip`=`mprotect`、`rsp`=后续链地址；`mprotect` 返回后跳到紧随 fake FILE 布置的 shellcode（`open`/`read`/`write` 或 `open`+`sendfile`）。若 seccomp 同时禁用了 `open`/`openat`，shellcode 里的取文件步骤需要另配 ptrace tracer 放行（见关联卡），FSOP 本身只负责拿到代码执行。
- **版本边界**：2.36 的 `_IO_wfile_jumps`、`setcontext` 内部偏移与该 magic gadget 的偏移都必须按目标 libc 反汇编重新确认；2.35 通常可直接由 IO 路径控制 `rdx`，不需要这层桥接。堆布局（fake FILE 与 `_wide_data`/`_wide_vtable` 的相对偏移）同样随 libc 结构版本漂移。

## 触发条件

- 目标为 glibc 2.36（原文题目环境），程序提供可泄 libc/heap 的 UAF 读与可控写，能分配多个 0x400 以上的 large chunk。
- 存在 `exit()`/`main` 返回等会执行 `_IO_flush_all_lockp` 的退出路径，且可释放一个 large chunk 供 largebin attack。
- 能在堆上布置足够长的 fake FILE、fake `_wide_data`/宽虚表槽、SigreturnFrame 与 shellcode。
- 可在目标 libc 中找到 `mov rdx, rbx; call qword ptr [rax + 0x38]` 形态且 `[rax+0x38]` 可指向 `setcontext+61` 的 gadget，以及 `_IO_wfile_jumps`、`setcontext`、`mprotect` 偏移。
- 若沙箱禁止 `open`/`openat`，需另行解决取文件 syscall（如 ptrace 放行），不能只靠本链。

## 利用步骤

1. 用 UAF 把大块释放进 unsorted bin，`show` 读 `fd` 得 libc 基址；再读残留堆指针得 heap 基址。
2. 分配并释放 large chunk，`edit` 已释放块把 `bk_nextsize` 改为 `_IO_list_all - 0x20`，随后再申请触发 largebin 插入，确认 `_IO_list_all` 已指向堆地址。
3. 在可控堆区按原文布局布置 fake FILE：`_mode` 置 1、满足 `_wide_data->write_ptr > write_base`、主 vtable 写 `_IO_wfile_jumps`、宽虚表目标槽写 magic gadget，并在可被 `rax+0x38` 引用的位置放 `setcontext+61`。
4. 布置 SigreturnFrame：`rdi`=堆页基址、`rsi`=0x5000、`rdx`=7、`rip`=`mprotect`、`rsp`=ORW 链；frame 之后紧跟 shellcode。
5. 触发 `exit`/菜单退出：`_IO_flush_all_lockp → _IO_wfile_* → 宽虚表 → magic gadget → setcontext+61 → mprotect → shellcode`，输出 flag。
6. 若 shellcode 运行环境有 seccomp 拦截 `open`/`openat`，回到第 4 步前先把 ptrace+`PTRACE_O_TRACESECCOMP` 的自追踪代码放进 shellcode 头部。

## PoC

按原文 exp 整理的关键骨架（地址与偏移随目标 libc/堆布局重算，未在本机复跑）：

```python
# fake FILE：_mode/write 条件 + vtable + 宽虚表槽里的 magic gadget
fake  = b''.ljust(0x18, b'\x00') + p64(1)          # _wide_data->write_ptr > write_base
fake  = fake.ljust(0x90, b'\x00') + p64(A)         # _wide_data = A
fake  = fake.ljust(0xc8, b'\x00') + p64(IO_wfile_jumps)
fake += p64(orw_add) + p64(ret) + p64(0) + p64(setcontext + 61)
fake += b'\x00' * 0x20 + p64(B) + p64(rbx_to_rdx_gg)  # [rax+0x38] 落点 = setcontext+61

frame = p64(rdi_ret) + p64(heap_page) + p64(rsi_ret) + p64(0x5000)
frame += p64(rdx_rbx_ret) + p64(7) * 2 + p64(mprotect) + p64(orw_add + 0x48)
frame += asm(open_read_write_shellcode)            # 或 open+sendfile

# 1) largebin attack: victim->bk_nextsize = _IO_list_all - 0x20
# 2) 把 fake/frame 写进 victim 堆区，触发 largebin 插入
# 3) 退出菜单 -> exit -> _IO_flush_all_lockp -> wide FILE -> gadget -> setcontext+61 -> mprotect -> shellcode
```

说明：原文用 `gg = libc + 0x5e5b0`（`mov rdx, rbx ; call qword ptr [rax + 0x38]`）、`setcontext + 61`、`_IO_wfile_jumps` 完成桥接；`A`/`B` 等布局指针必须按目标 libc 重算，这里的行序仅示意字段关系。

## 变体与关联

- 与 [[binary-pwn-heap-largebin-io-list-all-wide-file-setcontext-orw]]、[[binary-pwn-heap-glibc235-overflow-largebin-io-list-all-wide-file-orw]] 的区别：那两张是 glibc 2.35，`setcontext+0x3d/+61` 前的 `rdx` 可直接由 `_IO_wfile` 路径给出；本卡的差异原子是 **2.36 下必须先经 `mov rdx, rbx; call [rax+0x38]` 把 `rbx` 转成 `setcontext` 需要的 `rdx`**，再进 frame。
- 同“magic gadget → setcontext → mprotect → shellcode”收尾但入口不同的卡片见 [[binary-pwn-heap-protobuf-free-zero-wrong-slot-uaf-freehook-mprotect-shellcode]]（`__free_hook` 入口把 rdi 转 rdx）、[[binary-pwn-heap-single-edit-largebin-fake-io-ck2-scheduling]]（2.35 单次 edit 调度，wide 槽用 `svcudp_reply+26` 类 gadget）。
- seccomp 禁 `open`/`openat` 时的放行手段见 [[binary-pwn-sandbox-escape-seccomp-ret-trace-ptrace-tracer-allow]]：shellcode 内 fork 子进程由父进程用 `PTRACE_O_TRACESECCOMP` 放行被拦 syscall。
- 边界：`_IO_wfile_jumps` 被清零或被 `IO_validate_vtable` 额外限制、`_wide_data` 条件不满足、libc 偏移不匹配时链失效；CET/CFI 与更高版本 glibc 的 FSOP 加固会提高门槛。

## 检测与防御

- 检测：退出阶段异常回溯 `_IO_flush_all_lockp → _IO_wfile_* → 宽虚表函数槽`，`_IO_list_all` 指向堆、largebin 块 `bk_nextsize` 指向 `_IO_list_all` 附近；堆上出现伪造的 `_IO_FILE_plus`/`_wide_data`/frame 与 `mprotect`+shellcode 序列。
- 修复：消除 UAF（free 后清槽位/置空并校验索引），对 `show`/`edit` 只允许已分配块并按实际大小访问；对 largebin 链表字段增加完整性校验。
- 加固：升级 glibc 并跟进 FSOP/vtable 校验；启用分配器 instrumentation 监控 `_IO_list_all` 与 largebin 元数据异常写入；seccomp 白名单应覆盖实际取文件 syscall，防“禁 open 忘 openat/openat2/sendfile”类平替。
