---
id: ctf-reverse-signal-based-vm-exception-opcode-ptrace-child
title: 信号驱动的异常型虚拟机逆向：SIGILL/SIGTRAP/SIGSEGV/SIGFPE 作 opcode，父进程 ptrace 调试子进程分发 VM 指令
type: scenario
domain: ctf
path: ctf/reverse
technique: signal-exception-vm-opcode-ptrace-child-reverse
tags:
- ctf
- reverse
- vm
- signal
- ptrace
- exception
- sigtrap
- sigill
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1288
  verified_at: '2026-12-15T05:27:28+08:00'
  notes: 已对照原文异常-opcode 表、操作数 4bit 类型编码与 ptrace 父子模型核对；无完整 PoC，未本机复现。
url: /docs/ctf/reverse/ctf-reverse-signal-based-vm-exception-opcode-ptrace-child/
draft: false
kb_aliases:
- Signal vm
- 异常虚拟机
- signal 异常 OPCODE
- ptrace 子进程 VM
- SIGILL SIGTRAP SIGSEGV SIGFPE 编码
- 异常 handler 虚拟机
---

## 一句话结论

一类用信号/异常做 opcode 的虚拟机：程序 fork 子进程，父进程 `ptrace` 调试子进程，子进程执行由不同机器码触发的异常（SIGILL `06`、SIGTRAP `CC`、SIGSEGV `00 00`、SIGFPE `30 C0 F6 F8` 等），父进程的 signal handler 按异常类型分发 VM 操作并读写 VM 寄存器/内存；变体两题的区别是父进程直接操作自身数据 vs 用 `PTRACE_PEEKTEXT/PTRACE_POKETEXT` 直接改子进程内存。逆向时按“opcode→异常类型→handler→操作数编码”解码 bytecode 并模拟，再解底层算法（Hill 密码 / 三角数最大路径 DP）。

## 原理

- **VM 结构**：fork 子进程；父进程 ptrace 子进程；子进程进入由异常组成的 bytecode，父进程按异常类型做 VM 操作。
- **异常 = opcode**（原文表）：
  | signal | machine code | handler |
  |---|---|---|
  | SIGILL | `06` | mov, lea ... |
  | SIGTRAP | `CC` | add, sub, mul, div ... |
  | SIGSEGV | `00 00` | jcc |
  | SIGFPE | `30 C0 F6 F8` | cmp |
- **操作数编码**：opcode 后 1 字节标注操作数类型（jcc 除外）：高 4 bit = 第一操作数类型，低 4 bit = 第二操作数类型；`0`=register，`1`=immediate，`2`=address。地址只能由寄存器指向；第一操作数不能是 immediate；immediate 32 位；其后两个操作数按类型匹配：寄存器占 1 字节、立即数占 4 字节。
- **两种变体（Signal VM 与 Signal VM Δ）**：第一题父进程直接对自身数据操作（子进程只传达 code），调试父进程可直接观察 VM 寄存器/内存；第二题用 `PTRACE_PEEKTEXT/PTRACE_POKETEXT` 修改子进程内存，子进程被父进程调试无法再 attach，只能看父进程调试数据 → 指令解析更难。
- **算法层**：第一题 Hill cipher；第二题是 Project Euler 67 式三角最大路径（自底向上 DP，取相邻较大者；构造时保证每行与最大值相邻不相等以排除多解）。
- **为什么能写 VM**：异常信号 + ptrace 事件把每条“指令”映射到父进程 handler 里的函数，天然可做自修改/不可读性。

## 触发条件

- 程序 fork + ptrace 自己子进程，并安装了 SIGILL/SIGTRAP/SIGSEGV/SIGFPE handler。
- 题目提供 bytecode 或接受输入翻译成 bytecode。
- 有办法 dump 父/子进程状态（gdb/windbg 双 / python 模拟器）。

## 利用步骤

1. 静态/动态确认 VM 结构：fork、ptrace、sigaction handler 表。
2. 解异常→handler 的映射（看 handler 里 `ptrace(PTRACE_GETREGS)` 等调用与分支），把 opcode 与操作语义对上。
3. 按 4-bit 操作数类型编码解析 bytecode 长度与字段（寄存器 1 字节、立即数 4 字节）。
4. 写 python 模拟器（原文 simulate1.py/simulate2.py）按 bytecode 还原 VM 内存/寄存器。
5. 第二题用父进程调试数据或模拟器解析指令即可；再按底层算法（hill / 最大路径）反求输入/flag。

## PoC

无完整 PoC（原文给出异常→handler 对应表与编码规则、算法说明；脚本在仓库文件中未贴出）。

## 变体与关联

- signal handler 类 pwn：[[ctf-pwn-signal-handler-rt-sigframe-srop-orw]]（signal handler 栈溢出覆盖 rt_sigframe 做 SROP）。
- 其它自定义 VM：[[ctf-reverse-vm-encryptor-core-context-two-stage-inverse]]。
- 边界：需要先确认异常 handler 可被 DLL/信号捕获；ptrace 被禁（Yama）则需模拟器离线跑。

## 检测与防御

- CTF 题防守：把异常类型/编码表复杂化、随机化、把父进程数据加密；用 seccomp 屏蔽 ptrace（会连带阻断正常调试）。
- 现实检测：自 ptrace 进程与异常风暴（SIGTRAP/SIGILL 密集）可疑，EDR 可标记。
