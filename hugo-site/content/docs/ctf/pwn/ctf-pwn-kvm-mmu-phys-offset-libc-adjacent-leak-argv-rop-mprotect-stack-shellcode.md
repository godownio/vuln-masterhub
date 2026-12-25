---
id: ctf-pwn-kvm-mmu-phys-offset-libc-adjacent-leak-argv-rop-mprotect-stack-shellcode
title: 三级 pwn 的模拟器逃逸阶段：MMU 表物理记录就是模拟器 mmap 页的偏移、该页紧邻 libc-2.27.so → 伪造表项读写宿主 glibc → 泄 libc 基址与 argv → 栈上 ROP mprotect(stack,0x3000,7) 跳栈 shellcode
type: scenario
domain: ctf
path: ctf/pwn
technique: kvm-mmu-phys-offset-libc-adjacent-leak-argv-rop-mprotect-stack-shellcode
tags:
- ctf
- pwn
- kvm
- hypervisor
- mmu
- libc-leak
- aslr-bypass
- rop
- mprotect
- stack-shellcode
- amd64
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:03:19+08:00'
  notes: 已对照原文模拟器逃逸阶段与 seccomp 截图核对：MMU 物理记录紧邻 libc-2.27 的布局、libc/argv 泄漏、mprotect(stack,0x3000,7) 与 open/getdents/write ls shellcode 均与原文一致；完整 ROP 链原文仅给出处链接，未复现
url: /docs/ctf/pwn/ctf-pwn-kvm-mmu-phys-offset-libc-adjacent-leak-argv-rop-mprotect-stack-shellcode/
draft: false
kb_aliases:
- 伪造 MMU 表访问 libc
- MMU 物理记录即 mmap 偏移
- libc 紧邻模拟器 mmap 页
- 模拟器逃逸
- 泄 argv 栈上 ROP
- mprotect stack 跳栈 shellcode
---

## 一句话结论

在已能伪造 MMU 表之后，利用“MMU 表里的物理内存记录其实就是模拟器 mmap 出来的那一页（位于 libc-2.27.so 所在页的前面）的偏移”这一事实，仔细伪造 MMU 表就能让 guest 读到宿主 glibc 的内存：从中读指针泄漏 libc 基址与 argv 地址，在宿主栈上写 ROP 链调用 `mprotect(stack, 0x3000, 7)` 后返回栈上 shellcode；由于 seccomp 挡住 execve 之后的 open 等系统调用，最终用 `open(".") + getdents(0x4e) + write` 的 ls shellcode 拿到 flag3 的文件名再读文件。

## 原理

- **模拟器逃逸阶段的起点**：第二阶段已能伪造 MMU 表；“MMU 表上的物理内存记录，实际上就是（在模拟器中）mmap 处理过的页面的偏移量，该页面正好位于 libc-2.27.so 所在页面的前面。因此，通过仔细伪造 MMU 表，我们就能够访问 glibc 中的内存。”
- **ASLR**：用伪造的 MMU 表获得任意内存访问，但首先要绕过 ASLR——在 libc 中读取指针，泄漏 libc 的基址和 argv 的地址（原文 exp3 输出：argv @ 0x7ffd1eaed48，libc @ 0x7f038ea7b000）。
- **ROP**：在栈上写 ROP 链，调用 `mprotect(stack, 0x3000, 7)`，并把控制权返回给栈上的 shellcode。
- **seccomp 限制与 ls shellcode**：模拟器装了一段 seccomp 规则（用 seccomp-tools dump 检查；规则兜底分支只看 `args[0]&0xff`，见关联卡）。原文称受 seccomp 限制无法启动 shell（execve 之后的系统调用如 open 会被禁止），于是改为编写 ls shellcode：`open(".")` → `getdents`（0x4e）→ `write`，列出目录获取 flag3 的文件名，再读该文件（`flag3-<hash>.txt`）。
- **关键约束**：guest 物理页号/偏移与宿主机 mmap 布局直接挂钩，且模拟器的 mmap 页与 libc 映射相邻——这是该逃逸路线成立的布局前提。

## 触发条件

- 已拿到可伪造 MMU 表的能力（见内核阶段卡）。
- 模拟器用 mmap 分配的 guest 物理内存页与宿主 libc-2.27.so 的映射相邻（偏移固定）；guest 可指定 MMU 表项内容（物理页号）越界。
- 有 seccomp 规则但存在 args[0]&0xff<7 的放行漏洞；或允许栈可执行/可 mprotect。

## 利用步骤

1. 用伪造的 MMU 表项把 guest 虚拟地址指向 MMU 物理记录对应的偏移之外，读宿主 glibc 内存。
2. 读 libc 指针泄漏 libc 基址；读 argv 地址得到宿主栈地址。
3. 在栈上写 ROP 链：`mprotect(stack, 0x3000, 7)` → 返回到栈上 shellcode。
4. 栈 shellcode 用 `open(".")`（rdi 指向的缓冲地址低字节 0x00，绕过 args[0]&0xff<7 检查）→ getdents 读目录项 → write 输出；从输出中得到 flag3 的文件名。
5. 读取 `flag3-<hash>.txt`。

## PoC

```python
asm('''
        /* open('.') */
        mov rdi, 0x605000
        mov rax, 0x2e /* . */
        mov [rdi], rax
        mov rax, 2
        xor rsi, rsi
        cdq
        syscall

        /* getdents */
        mov rdi, rax
        mov rax, 0x4e
        mov rsi, 0x605000
        cdq
        mov dh, 0x10
        syscall

        /* write */
        mov rdi, 1
        mov rsi, 0x605000
        mov rdx, rax
        mov rax, 1
        syscall
    ''')
```

说明：以上为原文的“ls shellcode”；MMU 表伪造与宿主栈 ROP 链的完整脚本原文只给了链接（见 staging notes），文中未贴代码。

## 变体与关联

- [[ctf-pwn-kvm-abi-pfree-len-ignored-dangling-mmu-table-forge-kernel-overwrite]]：同一题的内核阶段——如何先拿到“伪造 MMU 表”的能力。
- [[ctf-pwn-custom-allocator-strlen-overflow-unlink-top-chunk-relocate-stack-shellcode]]：同一题的用户空间堆阶段。
- [[ctf-pwn-seccomp-arg0-low-byte-lt7-allow-all-open-getdents-ls-shellcode]]：同一题的 seccomp 兜底规则 args[0]&0xff<7 的独立成卡。
- [[ctf-pwn-lc3-vm-escape-register-pair-oob-mmap-libc-adjacent]]：另一道自写 VM 题，同样靠“mmap 大块紧贴 libc、固定偏移”泄漏并打 libc，但入口是 32 位寄存器拼地址的越界访存。
- [[ctf-pwn-yoloos-vm-escape-mmio-cache-instruction-limit]]：另一道自写 OS/VM 逃逸（MMIO cache 映射宿主栈）。
- 变体：`mprotect(stack, 0x3000, 7)` 后直接返回栈 shellcode；若栈不可执行可改 ROP 调 mprotect 到其它页再跳转。

## 检测与防御

- 出题/模拟器设计：guest 可写的页表/MMU 表必须与宿主机关键数据（libc）隔离——guest 物理地址必须做边界校验，不能直接当作宿主 mmap 偏移；不要把 guest 物理内存与宿主 libc/栈等映射相邻放置。
- seccomp 规则应逐 syscall + 逐参数精确白名单（不要用 args[0]&0xff 这种粗粒度判断）。
- 分析：关注 guest 对页表项的越界写、对宿主地址空间的非法读（工作集超出分配的 guest 物理页）。
