---
id: binary-pwn-rop-got-overwrite-mprotect-ret2csu-bss-shellcode
title: 无 mprotect PLT 时的 NX 绕过：GOT 覆写已有函数为 mprotect 真址，ret2csu 三参改 bss 为 RWX，再覆写另一函数 GOT 为 bss 地址执行 shellcode
type: scenario
domain: binary
path: binary/pwn/rop
technique: got-overwrite-mprotect-ret2csu-bss-shellcode
tags:
- pwn
- rop
- ret2csu
- mprotect
- got-overwrite
- nx-bypass
- shellcode
- bss
- x64
- stack-overflow
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1354
  verified_at: '2026-12-17T09:10:56+08:00'
  notes: 已对照原文全文核对：NX 开/可改 GOT/无栈保护、偏移 136 覆盖 ebp、mprotect 三参语义与 64/32 位示例、GOT 无 mprotect 项先覆写函数 A 的 GOT 为 mprotect 真址再覆写函数 B 的 GOT 为 bss 地址、__libc_csu_init ret2csu 布三参，均与原文一致；原文 13 张外链图片未下载，PoC 为按文意整理的概念模板，已注明；无受影响版本、无 CVE。
url: /docs/binary/pwn/rop/binary-pwn-rop-got-overwrite-mprotect-ret2csu-bss-shellcode/
draft: false
kb_aliases:
- GOT 覆写 mprotect
- 覆盖 GOT 为 mprotect 地址
- GOT 表模拟 mprotect 调用
- ret2csu mprotect GOT
- GOT 覆写为 bss 地址
- bss shellcode GOT 劫持
- 无 mprotect PLT 的 NX 绕过
- mmap mprotect shellcode
---

## 一句话结论

64 位栈溢出且 NX 开启、system/execve 不可用（被禁用）时，若程序没有 mprotect 的 PLT/GOT 项，可把思路换成 GOT 覆写：先泄露 libc 求出 mprotect 真实地址并覆写某个已有函数的 GOT 项，用 `__libc_csu_init`（ret2csu）的 pop6 段 + `mov rdx,r13; mov rsi,r14; mov edi,r15d; call [r12+rbx*8]` 段布好三个参数调用 mprotect 把 bss 页改成 RWX；把 shellcode 写入 bss 后，再覆写另一个函数的 GOT 项为 bss 地址，待程序调用该函数时跳入 shellcode 执行。

## 原理

- 题设：程序 NX 开启（堆栈不可执行）、无栈溢出保护（无 canary）、GOT 可写（非 Full RELRO）。文章假设 system 与 execve 被禁用，只能自己把 shellcode 放进 bss；bss 页默认不可执行，必须先用 `mprotect`（或 `mmap`）改页权限。
- `int mprotect(const void *start, size_t len, int prot)`：按页修改内存权限，`prot` 位值 READ=1、WRITE=2、EXEC=4，RWX 即 7。64 位常用 `mprotect(0x600000, 0x1000, 7)`，32 位如 `mprotect(0x804A000, 0x400, 7)`；起始地址与长度都要与页对齐。`void *mmap(void *start, size_t length, int prot, int flags, int fd, off_t offsize)` 也能创建映射区，文章作为备选提及（把文件映射进内存，进程可像操作内存一样操作文件）。
- **为什么不能直接调 mprotect**：程序没导入 mprotect，GOT/PLT 里没有它的表项，只有 libc 里有；因此需先泄露 libc 基址算 `mprotect = libc_base + offset`，再把这个地址写进某个“已有的”函数 A 的 GOT 项。这样下一次任何对 A 的间接调用（或 ret2csu 中 `call [r12+rbx*8]` 指向 A 的 GOT 项）就等价于直接调用 mprotect。
- **三参数问题**：64 位 mprotect 需要同时控制 rdi（地址）、rsi（长度）、rdx（权限），而目标程序往往凑不齐 `pop rdi; ret` / `pop rsi; ret` / `pop rdx; ret` 这三套 gadget。用 `__libc_csu_init` 里的两段万能 gadget：pop6 段（`pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15; ret`）布置六个寄存器，中段（`mov rdx, r13; mov rsi, r14; mov edi, r15d; call qword ptr [r12+rbx*8]`，rbx=0、rbp=1 时只调一次后退出循环）以 r12 指向的 GOT 项为函数指针、r13/r14/r15 为第 3/2/1 个参数发起三参调用。寄存器映射随编译器/版本不同，以目标反汇编为准。
- **为什么用 GOT 覆写转到 bss**：shellcode 写入 bss 后，再把函数 B 的 GOT 项覆写成 bss 起始地址；程序后续正常流程调用 B 时，`call [B@got]` 就跳到 bss 执行 shellcode（等价于把一次函数调用改造成跳板）。文章的做法是“覆盖 A@GOT→mprotect、覆盖 B@GOT→bss”，两步 GOT 覆写分别承担“补出 mprotect 调用”和“执行 bss 中代码”。
- 成立根源：GOT 是运行时可写（非 Full RELRO）的间接调用表，`call [got]` 取的是表项里的当前值；把表项改写为 libc 符号地址或 bss 地址后，程序的普通调用即被重定向——无需程序本身存在 mprotect/exec 的 PLT。

## 触发条件

- 64 位 ELF，存在可覆盖返回地址的栈溢出（文章样例偏移 136 字节覆盖 ebp，即到 saved rbp；无栈保护），NX 开启（堆栈不可执行）。
- GOT 可写（partial RELRO / 无 RELRO），且能获得一次写 GOT 的原语（如溢出后用 ret2csu 调 read(0, got, 8) 写入 8 字节地址）。
- 目标环境 system/execve 不可用（被禁或过滤），需自写 shellcode；程序本身没有 mprotect 的 PLT/GOT 项。
- 可泄露 libc 得到 mprotect 真实地址；非 PIE 或已泄露代码基址以取用 csu gadget 与 GOT 项地址。
- 程序后续还会调用某个函数 B（其 GOT 项被改指 bss）作为执行 shellcode 的触发点。

## 利用步骤

1. checksec：NX 开（堆栈不可执行）、Canary 关、GOT 可改；IDA 分析溢出点，爆破得偏移 136 覆盖 ebp（到返回地址再加 8 字节 saved rbp）。
2. 泄露 libc 基址（读 GOT 项输出等），算 `mprotect = libc_base + libc.sym['mprotect']`。
3. 用写原语把函数 A 的 GOT 项覆写为 mprotect 真实地址。
4. 用 ret2csu 链调 mprotect：pop6 段设 rbx=0、rbp=1、r12=A@got、r13=rdx=7、r14=rsi=0x1000、r15=rdi=bss 页地址（映射以目标反汇编为准），ret 到中段执行 `call [r12+rbx*8]` → `mprotect(bss, 0x1000, 7)`；注意中段收尾 `add rsp,8` + 6 个 pop 的占位。
5. 把 shellcode 写入 bss（同样可经 ret2csu 调 read(0, bss, len)，或程序自带 read 写全局缓冲区）。
6. 把函数 B 的 GOT 项覆写为 bss 地址，让程序继续执行到调用 B 的路径，即跳入 bss 执行 shellcode；本地测试通过后远程打 getshell。
7. 对齐检查：mprotect 的地址与长度需页对齐，否则返回 -1、bss 仍不可执行。

## PoC

原文的完整 exp 在图片中（外链图片未随文章保存，无法读取），以下为按文中描述整理的概念性模板，地址需按目标重算：

```text
# ret2csu 调 mprotect 的栈布局（寄存器映射以目标 __libc_csu_init 反汇编为准）
pop6_gadget     # pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15; ret
0               # rbx = 0
1               # rbp = 1（rbx+1==rbp，只循环一次）
A_got           # r12 = A 的 GOT 项（已被覆写为 mprotect 真实地址）
7               # r13 -> rdx = PROT_READ|PROT_WRITE|PROT_EXEC
0x1000          # r14 -> rsi = len
bss_page        # r15 -> edi = start（页对齐）
csu_call_gadget # mov rdx,r13; mov rsi,r14; mov edi,r15d; call [r12+rbx*8]
...             # add rsp,8 及 6 个寄存器收尾占位（依反汇编）
```

```python
# 概念性编排（原文未给出文本 exp）
libc_base = leak - libc.sym['<泄漏函数>']
mprotect_addr = libc_base + libc.sym['mprotect']
# 1) 写 A@got = mprotect_addr   （如 ret2csu 调 read(0, A_got, 8)）
# 2) ret2csu: mprotect(bss_page, 0x1000, 7)   call 目标为 A@got
# 3) 写 shellcode 到 bss_page
# 4) 写 B@got = bss_page；程序下一次调用 B 即执行 shellcode
```

## 变体与关联

- 已有 mprotect 符号/PLT 时无需 GOT 覆写：直接 ROP 调 mprotect 再 read 写 shellcode 并返回到 bss，见 [[binary-pwn-rop-mprotect-bss-rwx-read-shellcode]]（静态链接、pop rdi/rsi/rdx 齐备）与 [[binary-pwn-stack-ret2shellcode-mprotect-bss-rwx-page]]（程序自身 mprotect bss 页）。
- ret2csu 万能 gadget 的寄存器映射、错位隐藏 `pop rdi/rsi` 与栈开销细节见 [[binary-pwn-rop-x64-csu-hidden-pop-rdi-rsi-gadgets]]；ret2csu 泄 GOT + ret2libc 的经典用法见 [[binary-pwn-rop-ret2csu-write-got-leak-ret2libc]]。
- 32 位对应做法（cdecl 栈上布参，pop3 消耗参数槽）见 [[binary-pwn-rop-i386-ret2mprotect-pop3-read-shellcode]]。
- 无 libc 泄露、seccomp 禁 execve 的 ORW 变体见 [[binary-pwn-rop-magic-gadget-csu-bss-write-orw-no-libc-leak]]。
- 备选：用 `mmap(0, 0x1000, 7, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)` 申请新的 RWX 匿名页替代改 bss 权限；GOT 覆写也可换成覆写 `free@got`/`__free_hook` 等。

## 检测与防御

- 加固：Full RELRO（GOT 只读，堵死两条 GOT 覆写）、PIE+ASLR、栈 Canary、非必要时不保留 `__libc_csu_init` 万能序列（或开 CET/IBT 限制未对齐 gadget）。
- 注意“禁用 system/execve”不等于安全：仍需 seccomp 拒绝 mprotect/mmap 的 PROT_EXEC 或强制 W^X，否则 mprotect(bss,7) 后写入的 shellcode 仍可执行。
- 检测：GOT 项被改为指向 libc 中未被导入的符号（如 mprotect）或指向 .bss/堆；进程内存出现由 bss 页变成的 rwxp 区；`mprotect(PROT_EXEC)` 调用后紧跟非代码段跳转。
