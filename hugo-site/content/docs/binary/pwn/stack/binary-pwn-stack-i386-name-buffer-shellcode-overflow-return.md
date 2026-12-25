---
id: binary-pwn-stack-i386-name-buffer-shellcode-overflow-return
title: 32 位栈溢出 ret2shellcode：全局 name 缓冲区写入 shellcode，溢栈覆盖返回地址跳回 name
type: scenario
domain: binary
path: binary/pwn/stack
technique: i386-stack-overflow-ret2shellcode-name-buffer
tags:
- pwn
- stack
- ret2shellcode
- i386
- nx-disabled
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1371
  verified_at: '2026-12-18T17:48:30+08:00'
  notes: 已对照原文文字核对：第一次输入把 shellcode 写入 name 缓冲区、第二次输入溢出 v4 覆盖返回地址跳回 name、v4 以 esp 寻址时缓冲区 0x1c 而非 0x14 的偏移陷阱一致（完整 exp 在外链图中，未逐行比对）。
url: /docs/binary/pwn/stack/binary-pwn-stack-i386-name-buffer-shellcode-overflow-return/
draft: false
kb_aliases:
- name 缓冲区写 shellcode 后栈溢出跳回
- 32 位 ret2shellcode 全局缓冲区
- esp 寻址栈缓冲区大小误判
- 基础栈溢出 ret2shellcode
---

## 一句话结论

32 位无 NX（或栈可执行）的栈溢出题里，先把 shellcode 写进一个长生命周期的 name 缓冲区（全局/静态地址），再用第二个输入溢出栈上 `v4` 缓冲区、把返回地址覆盖成 name 缓冲区地址，函数返回即执行 shellcode；读偏移时要注意 `v4` 是编译器通过 `esp` 寻址的，缓冲区大小是 0x1c 而不是 `0x14`。

## 原理

- 当 NX 未开启或栈/数据段可执行时，不必 ROP：把 shellcode 放进可执行内存并让返回地址指向它即可。
- 程序分两次读输入：第一次把长度不限的字符串读进 name（全局/静态缓冲区，地址固定、内容不会被后续栈操作覆盖）；第二次把输入读进栈上 `v4` 且不做边界检查 → 溢出覆盖 saved ebp 与返回地址。
- 返回地址填 name 缓冲区地址；`leave; ret`/`ret` 之后 EIP 落到 name 里的 shellcode，直接 `execve("/bin/sh")`。
- 偏移陷阱：当 `v4` 在栈上是以 `esp` 相对寻址时，编译器算出的“缓冲区大小”会包含保存的寄存器/对齐空间（此处 v4 实际可写 0x1c 字节而不是按 `ebp` 寻址时以为的 0x14），按 0x14 算返回地址偏移会错位；应以 IDA 栈视图/动态调试验证的 esp 偏移为准。
- 常见坑：shellcode 里不能含会截断 `read`/`scanf`/`strcpy` 的字节（如 `\x00`、`\n`），必要时用 `asm(shellcraft.sh())` 或避开截断字节重写。

## 触发条件

- 32 位 ELF，可溢出栈上缓冲区并覆盖返回地址。
- NX 关闭（或存在可写的可执行段），能把 shellcode 放到可执行地址。
- 程序提供把输入写入可执行可寻址缓冲区（name / bss / 全局区）的路径，且该缓冲区地址已知（无 PIE 或已泄漏）。
- shellcode 不被输入函数的截断字符破坏。

## 利用步骤

1. `checksec` 确认 NX 关闭、无 PIE/可泄漏；IDA 看 `main`：第一次输入写入 name（记下 name 地址），第二次读入 `v4`。
2. 在 IDA 栈视图/调试器确认 `v4` 到 saved ebp、返回地址的偏移（本例按 `esp` 寻址的 v4 缓冲区为 0x1c，故返回地址偏移 0x1c+4=0x20，而非按 0x14 推算的 0x18）。
3. 发送 `shellcode = asm(shellcraft.sh())` 作为 name。
4. 发送 `b'A' * offset + p32(name_addr)` 覆盖返回地址（`offset` 按上一步实测）。
5. 程序返回时跳入 name 中的 shellcode 拿 shell。

## PoC

```python
from pwn import *
context(arch='i386', os='linux')
p = process('./chall')
name_addr = 0x0804A0A0          # 第一次输入写入的 name 缓冲区地址（按实际二进制替换）
offset = 0x1c + 4               # v4 以 esp 寻址时缓冲区 0x1c，再加 saved ebp 4 字节

p.sendline(asm(shellcraft.sh()))                 # 1) shellcode -> name
p.recvuntil(...)
p.sendline(b'A' * offset + p32(name_addr))       # 2) 溢栈改返回地址 -> name
p.interactive()
```

（完整 exp 仅在分析截图中出现，此处按文字描述给最小示意；具体地址与读入提示以目标二进制为准。）

## 变体与关联

- 变体：name 在 bss/全局区（[[binary-pwn-stack-two-gets-bss-shellcode-overflow-preserve-operator]]）或可写可执行的 mmap 页；或先 `read` 把 shellcode 读到 bss 再跳转（[[binary-pwn-stack-ret2shellcode-rwx-bss-strncpy-self-copy]]）。
- 变体：有栈地址泄漏时可直接跳到栈上 shellcode（[[binary-pwn-stack-printf-p-leak-stack-buffer-ret2shellcode]]）。
- 关联：[[binary-pwn-stack-suid-strcpy-ret2shellcode-nop-sled-root]]、[[binary-pwn-stack-ret2shellcode-mprotect-bss-rwx-page]]、[[binary-pwn-stack-ret2syscall-32bit]]。

## 检测与防御

- 防御：开启 NX（栈和 bss 不可执行）、开启 Canary、PIE + ASLR；编译时开启 `-fstack-protector-strong -z noexecstack`。使用安全输入函数（fgets/read 限长）。
- 检测：静态审计中找出无长度校验的栈读 + 把输入写入可执行缓冲区的代码路径；运行时监控栈溢出的崩溃（返回地址落入数据区/非法地址）。
