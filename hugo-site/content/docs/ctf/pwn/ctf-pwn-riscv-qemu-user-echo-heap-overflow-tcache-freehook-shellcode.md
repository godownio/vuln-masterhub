---
id: ctf-pwn-riscv-qemu-user-echo-heap-overflow-tcache-freehook-shellcode
title: RISC-V qemu-user 堆溢出 + tcache 投毒 __free_hook：echo 指针累加越写，free 触发堆上 shellcode
type: scenario
domain: ctf
path: ctf/pwn
technique: riscv-qemu-user-heap-overflow-tcache-freehook-shellcode
tags:
- ctf
- pwn
- riscv
- qemu-user
- heap-overflow
- tcache
- free-hook
- glibc-2.27
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V953
  verified_at: '2026-11-18T05:24:36+08:00'
  notes: 已对照原文核对：FUN_00011384 memcpy(dest+offset) 后 offset 累加造成线性堆溢出；libc-2.27 无 safe-linking；exp 先填 tcache/unsorted bin cat 泄 libc（远程基址固定 0x4000986000）、伪造 chunk 将 fd 覆盖为 __free_hook-0x10、touch 两块后向 file6 写 0x26190 覆盖 __free_hook、free 触发堆 shellcode；img/13 显示 NX disabled/RWX、free_hook=0x4000aa3838 及远程 cat flag 成功。与已验证 amd64 卡 ctf-pwn-menu-uaf-heap-overflow-tcache-poison-freehook-system 不同架构/原语/最终目标，force 成立。未验证点：未本机复跑；0x26190 为 shellcode 落点系由 exp 写 free_hook 值推断；无受影响版本。
url: /docs/ctf/pwn/ctf-pwn-riscv-qemu-user-echo-heap-overflow-tcache-freehook-shellcode/
draft: false
kb_aliases:
- harmoshell2
- RISC-V tcache 投毒
- RISC-V __free_hook
- echo 堆溢出
- qemu-user libc-2.27
---

## 一句话结论

RISC-V 题 harmoshell2 的 `echo` 写文件时把目标偏移累加（`memcpy(dest + offset, input, len); offset += len`），多次 `echo` 可越界写堆；在 glibc 2.27（无 safe-linking、`__free_hook` 可用）下，先填 tcache、释放大块进 unsorted bin 并 `cat` 读出 libc 地址，再伪造 chunk 做 tcache bin attack 把 `__free_hook` 改成堆上 shellcode 地址，后续任意 `free` 即执行 shellcode。

## 原理

- **堆溢出点**：`echo` 的内部函数（原文 `FUN_00011384`）逻辑为 `memcpy(dest + *(*plVar1+0x20), param_1, param_2); *(*plVar1+0x20) = param_2 + *(*plVar1+0x20);`，即每次写入后把该文件缓冲区的写偏移向后推进，且不检查偏移+长度是否超过分配大小；连续对同一文件 `echo` 即可线性越界写相邻 chunk 的头部与数据。
- **libc 泄露**：文件内容保存在堆上，`cat` 功能可打印文件缓冲区；把大 chunk 释放进 unsorted bin 后其 `fd/bk` 指向 main_arena 附近，再用 `cat` 读该块内容即可得到 libc 地址（本题远程 qemu 的 libc 基址固定，实测为 0x4000986000，本地 qemu 不同，exp 直接写死）。
- **tcache 投毒**：glibc 2.27 的 tcache 只做 LIFO 链表、无 safe-linking；溢出覆盖空闲 chunk 的 `fd` 为 `__free_hook - 0x10`，再申请两次即可让某文件缓冲区指向 `__free_hook`，从而向 `__free_hook` 写入堆地址。
- **shellcode 执行**：另一文件 `echo` 的 RISC-V `execve("/bin/sh")` shellcode 位于固定堆地址（本例 0x26190），把它写进 `__free_hook`；之后程序释放缓冲区时执行 `__free_hook` 指向的 shellcode。
- **为什么可行**：qemu-user 下堆地址固定、二进制的 libc 版本已知且 hook 仍存在；题目按文件序号与内容长度组织堆块，tcache 大小类可控。

## 触发条件

- 目标为 qemu-user 下的 RISC-V 程序，存在“写文件内容”功能且写入偏移随每次输入累加、无边界检查。
- 使用 glibc 2.27（tcache 生效、`__free_hook` 存在、无 safe-linking）；题目附带可确认版本的 libc。
- 有读取文件内容的功能（`cat`）可泄 unsorted bin 中的 libc 指针。
- qemu-user 下 libc/堆基址固定，或能实时泄露地址。
- 能控制多次分配/释放的文件对象，构造 tcache 链。

## 利用步骤

1. 逆向确认 `echo` 的偏移累加逻辑（`FUN_00011384`）与文件对象结构、libc 版本（本题 `./lib/libc-2.27.so`）。
2. `touch` 若干文件后 `rm` 其中 7 个填充 tcache；再释放一个较大块使其进入 unsorted bin。
3. 申请并 `cat` 该块，读出的 `fd/bk` 减去 libc 偏移得到 libc 基址与 `__free_hook` 地址。
4. 连续 `echo` 构造溢出 payload：伪造 `prev_size/size` 与下一空闲 chunk 的 `fd = __free_hook - 0x10`，完成 tcache bin attack。
5. `touch` 两个文件，使其中一个缓冲区落点覆盖 `__free_hook`；向另一个文件 `echo` RISC-V shellcode（固定堆地址 0x26190），再向落点文件写入 `p64(0x26190)` 覆盖 `__free_hook`。
6. 触发一次 `free`（如 `rm`）执行 `__free_hook` 指向的堆 shellcode，拿 shell 读 flag。

## PoC

```python
from pwn import *

libc_base = 0x4000986000            # 远程 qemu 固定值（本地不同）
libc = ELF("./lib/libc-2.27.so")
free_hook = libc_base + libc.sym["__free_hook"]

# 1) 填 tcache 后释放大块进 unsorted bin，cat 泄 libc（略）
# 2) 堆溢出伪造 chunk，把 tcache 链指向 free_hook-0x10
payload = b"b" * 0xb0
payload += p64(0) + p64(0x31)
payload += p64(0x31) + p64(0)
payload += p64(0x26050) + p64(0x100)
payload += p64(0) + p64(0x111)
payload += p64(free_hook - 0x10)
echo("0", payload)

# 3) 申请落点块后，把 __free_hook 写成堆上 shellcode 地址
echo("2", shellcode)                 # shellcode 位于固定堆地址 0x26190
echo("6", p64(0x26190) * 4)          # 覆盖 __free_hook
# 4) 后续任意 free（如 rm）触发 __free_hook -> 堆 shellcode
```

## 变体与关联

- 变体：glibc 2.34+ 无 `__free_hook`，可改打 `__malloc_hook`/FSOP/`setcontext`；2.32+ 有 safe-linking 时需先泄堆地址。
- 关联：标准 amd64 菜单堆题的同类链见 [[ctf-pwn-menu-uaf-heap-overflow-tcache-poison-freehook-system]]；本题区别在于 RISC-V 架构、qemu-user 固定地址、写入原语是“echo 偏移累加”而非菜单 edit。
- 关联：同程序的栈溢出题见 [[ctf-pwn-riscv-qemu-user-echo-stack-overflow-ret2heap-shellcode]]；RISC-V 调试环境见 [[ctf-pwn-riscv-qemu-user-ghidra-gdb-workflow]]。
- 边界：堆地址与 libc 基址固定是 qemu-user + 固定镜像的特性，真实 ASLR 环境需完整泄露链。

## 检测与防御

- 检测（CTF/审计）：写偏移由输入长度累加且无 `offset + len <= size` 校验；同一对象可重复写入；glibc 2.27 + qemu-user 固定地址环境。
- 修复：每次写入前校验偏移与长度之和不超过缓冲区大小；使用带边界的安全拷贝；升级 libc、启用 safe-linking 与 NX/ASLR。
