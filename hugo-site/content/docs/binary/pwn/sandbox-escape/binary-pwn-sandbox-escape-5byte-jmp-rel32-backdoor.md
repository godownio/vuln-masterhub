---
id: binary-pwn-sandbox-escape-5byte-jmp-rel32-backdoor
title: 5 字节 shellcode 预算：固定地址可执行缓冲区内用 e9 rel32 近跳转直达程序后门
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: five-byte-jmp-rel32-fixed-buffer-backdoor
tags:
- binary
- pwn
- shellcode
- short-budget
- jmp-rel32
- backdoor
- no-pie
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1143
  verified_at: '2026-12-13T10:10:50+08:00'
  notes: 已对照原文 shortshell 源码、backdoor 反汇编与 exp 核对；mprotect 固定页读 5 字节执行、e9 rel32 位移算法与发送字节一致；buf 地址按二进制确认，原题未复跑
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-5byte-jmp-rel32-backdoor/
draft: false
kb_aliases:
- 5 字节 shellcode
- e9 rel32 跳后门
- 超短 shellcode 近跳
- mprotect 全局页执行
- 固定地址 jmp 后门
- shortshell
---

## 一句话结论

当程序只 `read(0, buf, 5)` 就把缓冲区当代码执行、而缓冲区位于非 PIE 的固定地址（如经 `mprotect(page,0x1000,7)` 打开的全局页）时，若同一二进制里存在 `system("sh")` 一类后门，5 个字节正好够写一条 `E9 disp32` 近跳转：按 `disp = backdoor - (buf+5)` 计算位移即可直接跳进后门，不需要任何 shellcode。

## 原理

- **x86-64 近跳转就是 5 字节**：`E9 dd dd dd dd` 为 `jmp rel32`，从下一条指令地址（`buf+5`）加上有符号 32 位位移跳转；只要目标与缓冲区相差在 ±2GB 内（同一程序/同一映射区间天然满足），一条指令即可到达。
- **固定地址前提**：缓冲区若在 PIE 模块或栈/堆上，地址随机化会让 disp32 无法预先计算；本题把全局页 `mprotect` 成 RWX 后执行，缓冲区地址在非 PIE 下固定，因此位移可离线算好。
- **为什么不是 shellcode**：5 字节写不下 `execve("/bin/sh")`（最小 21/22 字节），也放不下 ORW；但程序里已有后门（`lea rdi, "sh"; call system`），最短路径是"跳过去"而不是"自己实现"。
- **与绝对跳转的区别**：`jmp [rip+disp32]`/`FF 25` 需要额外的 8 字节目标地址（共 14 字节），5 字节预算只能用相对跳转；若二进制开了 PIE 或缓冲区地址未知，则需先泄露地址或改用自修改/分阶段读入（见关联卡）。

## 触发条件

- 程序把读入的少量字节直接当代码执行（`((void(*)())buf)()`），且缓冲区地址固定（非 PIE 的 .bss/.data 或固定 `mmap`/`mprotect` 页）。
- 同一二进制内存在可直接 getshell/读 flag 的后门函数，且其后门路径不需要额外参数或参数可控。
- 单次读入长度 ≥5 字节（刚好容纳 `E9 disp32`）。

## 利用步骤

1. 反编译确认真实缓冲区地址 `buf`（本题是 `mprotect` 页内的全局变量）与后门函数地址 `backdoor`。
2. 计算 `disp = backdoor - (buf + 5)`，按小端拼成 `b"\xe9" + p32(disp & 0xffffffff)`。
3. 发送这 5 个字节；程序调用缓冲区时执行近跳转进入后门。
4. 若后门需要特定参数（如 `rdi==0x114514`），则 5 字节不够，改用栈溢出 ROP 或其他题型的做法。

## PoC

```python
from pwn import *
context(arch="amd64", os="linux")

buf      = 0x4040xx     # read 目标全局缓冲区（非 PIE 固定地址，需按二进制确认）
backdoor = 0x401270     # 程序内后门（lea rdi, "sh"; call system）

disp = (backdoor - (buf + 5)) & 0xffffffff
payload = b"\xe9" + p32(disp)          # jmp rel32，共 5 字节
io.send(payload)
io.interactive()
```

说明：`buf`/`backdoor` 为示例偏移，须按目标二进制与 `mprotect` 页地址重算；本机未复跑原题。

## 变体与关联

- 变体：缓冲区地址未知时先泄露出地址，再计算 rel32；目标超出 ±2GB（跨映射）时 rel32 不可达，需要绝对跳转或分阶段。
- 变体：5 字节预算且没有后门时，可用首段 stub 调 `read` 自我覆盖读入二阶段，见 [[binary-pwn-sandbox-escape-short-shellcode-self-overwrite-nop-sled-orw]]；自修改合成 `syscall` 见 [[binary-pwn-sandbox-escape-self-modifying-shellcode-seccomp-orw]]。
- 关联：[[binary-pwn-stack-ret2text-win-plus-one-align]]（栈溢出直跳后门）、[[binary-pwn-stack-32bit-gets-ret2win-backdoor]]。
- 边界：PIE + 无法泄露、后门不存在、或后门需要复杂参数时，本手法不成立。

## 检测与防御

- 发布程序不要保留 `system("sh")`/读 flag 的后门函数；后门即使无调用点也会被一条 5 字节跳转利用。
- 避免固定地址的 RWX 映射；若必须执行用户数据，用白名单/沙箱限制可执行代码能力，并开启 PIE 使代码地址随机化。
