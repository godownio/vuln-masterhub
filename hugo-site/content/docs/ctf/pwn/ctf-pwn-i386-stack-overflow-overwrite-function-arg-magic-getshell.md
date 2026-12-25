---
id: ctf-pwn-i386-stack-overflow-overwrite-function-arg-magic-getshell
title: i386 栈溢出覆盖函数实参：量出 gets 缓冲区与 push 立即数实参的栈距，填入 magic 值进入 system 分支
type: scenario
domain: ctf
path: ctf/pwn
technique: stack-overflow-overwrite-caller-pushed-argument
tags:
- ctf
- pwn
- stack-overflow
- i386
- gets
- cdecl
- gdb
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1140
  verified_at: '2026-12-13T09:32:51+08:00'
  notes: 已对照原文与6张图片核对：main push 0xB29E1A9A调用check、gets缓冲区0xffffceae与实参槽0xffffcf00距离0x52、exp 0x50+2字节填充+magic与原文一致；远端地址已去除，无比赛名
url: /docs/ctf/pwn/ctf-pwn-i386-stack-overflow-overwrite-function-arg-magic-getshell/
draft: false
kb_aliases:
- 栈溢出覆盖函数参数
- 覆盖实参 getshell
- main push 立即数 call check
- 参数栈槽覆盖
- i386 cdecl 实参覆盖
---

## 一句话结论

当 `main` 以立即数调用校验函数（如 `push 0xB29E1A9A; call check`），函数内判断 `a1 == 0xC8E51295` 才执行 `system("/bin/sh")`，且函数内有 `gets` 无界写时，不必覆盖返回地址：溢出写入会越过缓冲区、保存的寄存器与返回地址，到达调用者压入的实参槽位；用调试器量出缓冲区首址与实参地址之差（本例 0x52），构造 `padding + p32(0xC8E51295)` 即可改写参数副本，命中 getshell 分支。

## 原理

- cdecl 调用约定下，调用者在 `call` 前把参数 `push` 到栈上，`call` 再压入返回地址；栈向低地址增长，所以函数内布局从低到高依次是：局部缓冲区 → 保存的寄存器/ebp → 返回地址 → 调用者压入的参数。
- `gets(s)` 不检查输入长度，会从缓冲区起始地址连续向高地址写入；正常情况下覆盖返回地址即可劫持控制流，而这里参数槽位位于返回地址之上，继续写即可改写它。
- `check(int a1)` 的参数是值传递，函数比较的是栈上的参数副本；把该副本改成目标 magic 值，比较表达式成立，直接走 `system("/bin/sh")`。
- 为什么可行：返回值地址可能受对齐/`__x86.get_pc_thunk` 干扰或没有可用 gadget，而参数槽是一个明确的 4 字节目标；只要缓冲区到参数槽的距离可测量并且写入路径连续，就等价于一次受控的 4 字节栈写。

## 触发条件

- 32 位 i386 cdecl 程序（或 64 位程序第 7 个及以后的栈参数），调用方以立即数/可控值传参。
- 校验函数内有 `gets`/`strcpy` 等无界写，且缓冲区与参数槽在同一栈帧可达路径上。
- 比较结果直接决定 `system`/`execve` 等成功分支，magic 值已知或可控。

## 利用步骤

1. 反编译确认调用链：`main` 中 `push <imm>; call check`，`check` 内 `gets(buf)` 后 `if (a1 == <magic>) system("/bin/sh")`。
2. 在 `call check` 前下断点，`si` 步入 `check`，从栈视图读取实参地址（本例 0xffffcf00，值为 0xB29E1A9A）。
3. 继续运行到 `gets` 调用处，输入一串标记字符（如 16 个 a），从栈/寄存器读出缓冲区首地址（本例 0xffffceae）。
4. 计算偏移：`offset = arg_addr - buf_addr`（本例 0x52），并确认中间字节可任意填充。
5. 构造 `payload = b'A'*offset + p32(magic)`（栈对齐需要时在 magic 前补少量字节，如本例实际为 0x50 个 A + 2 字节填充 + p32）。
6. 发送后函数比较通过，进入 `system("/bin/sh")`；随后交互读 flag 或执行命令。

## PoC

原文 exp（去除远端地址，改本地进程）：

```python
from pwn import *
context(log_level='debug', os='linux', arch='i386')
p = process('./of')
pl = b'a' * 0x50 + b'ma' + p32(0xc8e51295)
p.sendline(pl)
p.interactive()
```

关键点：0x50 个填充 + 2 字节（凑满 0x52 的距离）+ magic 小端 4 字节。

## 变体与关联

- 常规思路是覆盖返回地址做 ret2win/ret2libc；本例证明当返回值路径不好用时，改“数据”比改“控制流”更省事。
- 64 位程序参数位于寄存器，第 7 个起的栈参数同样可被长溢出覆盖，偏移需按 ABI 重新测量。
- 若参数在函数内被复制到局部变量再比较，溢出需继续向后覆盖到该副本，方法相同。

## 检测与防御

- 禁用 `gets` 等无界写函数，开启栈保护（Canary）、FORTIFY_SOURCE 与 PIE/ASLR。
- 校验逻辑不要把敏感分支绑定在可通过内存破坏修改的参数值上；关键判断放服务端或使用不可写常量/多重校验。
- CTF 场景下即为“溢出覆盖实参”题型；真实程序中此类缺陷通常表现为栈缓冲区溢出，应按 CWE-121 修复。
