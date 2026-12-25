---
id: code-analysis-reverse-obfuscation-movfuscator-sigill-stack-char-output
title: movfuscator 全 mov 程序无字符串无输出：strace/ltrace 见连续 SIGILL，gdb 在 SIGILL 断下每次栈顶多一个字符，x/ 查看 esp 逐字符还原 flag
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: movfuscator-sigill-stack-char-output
tags:
- reverse
- obfuscation
- movfuscator
- x86
- gdb
- sigill
- strace
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1350
  verified_at: '2026-12-17T07:26:32+08:00'
  notes: 已对照原文与图10-12核对：IDA 全 MOV 判断 movfuscator、strace/ltrace 连续 SIGILL、gdb 在 SIGILL 停住栈顶 0x75(u)、每次 SIGILL 栈顶多一字符、xdd $esp 0x50 读出完整字符串，均与原文及截图一致；原文未写受影响版本，未设；无 CVE；无比赛名/题目名/flag 原值。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-movfuscator-sigill-stack-char-output/
draft: false
kb_aliases:
- movfuscator SIGILL
- 全 mov 混淆 SIGILL 调试
- gdb SIGILL 栈顶字符
- movfuscator 动态调试
- 非法指令逐字符输出
- SIGILL 输出 flag
---

## 一句话结论

movfuscator 混淆的程序在 IDA 里全是 `mov` 指令；当样本里搜不到任何字符串、运行也没有可见输出时，用 strace/ltrace 会看到它反复触发 `SIGILL`——用 gdb 运行并让它在收到 SIGILL 时停住，可见栈顶正是输出的字符，且每次 SIGILL 栈顶就多累积一个字符；用 `x/` 查看 `$esp` 附近的栈内存，就能逐字符读出完整 flag。

## 原理

- **全 mov 混淆识别**：IDA 加载后汇编几乎全是 `MOV` 指令，基本可判断经 movfuscator 处理（可参考题面/文件名，或 `strings`/DIE 特征）。
- **为何"没有输出"**：movfuscator 用 `mov` 指令模拟全部运算（mov is Turing-complete），把字符串/逻辑展开成海量 mov 代码；这类样本没有可见的 `printf` 文案，交互上"运行也没反应"。常规的「搜字符串 + 看引用」的静态路线失效。
- **SIGILL 作为输出通道**：strace/ltrace 观察到程序不停收到 `SIGILL (Illegal instruction)`。movfuscator 生成的代码/本样本用非法指令（或展示计算结果的方式）逐个"吐"字符——每次 `SIGILL` 触发时，当前要输出的字符已经写到栈顶（如 `0x75` = `'u'`）。
- **gdb 断在 SIGILL**：gdb 默认在收到 SIGILL 时暂停并显示栈；此时查看栈顶即可读到当前字符；继续执行（`c`）会在下一次 SIGILL 再停下、栈顶再多一个字符，最终在栈上拼出完整 flag。
- **为什么可行**：信号（SIGILL）是同步异常，gdb 会拦截每一次；字符是逐个累积在栈上的同一块缓冲区（指针/布局固定），因此只要反复停下看 `$esp`/栈内存，就能按顺序重组字符串。反之若无 SIGILL 这一"停顿点"，动态跟踪大量 mov 代码会非常艰难。
- **其他路线**：复杂 movfuscator 程序可配合 trace 工具 + 下断点猜逻辑，或用 Demovfuscator 反混淆；但本题字符串为空的情况下，动态停在 SIGILL 是最直接的路线。

## 触发条件

- 样本经 movfuscator 混淆（汇编几乎全 mov、IDA F5 通常失效或极难读）。
- 静态字符串为空或没有明显的 `wrong/right` 提示，程序运行无可见输出。
- strace/ltrace 中反复出现 SIGILL（或 SIGSEGV 等同步信号）。
- 可用 gdb（或 pwndbg/gef 等带栈查看的调试器）单步/继续观察信号时的栈。

## 利用步骤

1. IDA 加载样本，看到全是 `MOV` 指令，判定为 movfuscator 混淆；搜索字符串为空，直接运行无输出。
2. `strace`/`ltrace` 运行，发现大量 `SIGILL (Illegal instruction)`。
3. 用 gdb（可配合 pwndbg）加载样本运行；第一次收到 `SIGILL` 时停下，查看栈：`x/8wx $esp` 或 `xdd $esp 0x50`，可见栈顶正是 `0x75`（`'u'`）。
4. 继续执行（`c`），在下一次 SIGILL 停下再看栈——栈上多了一个字符；重复该过程。
5. 每次停下记录新出现的字节，按内存顺序拼出完整字符串（即 flag）。
6. 如字符仍不完整，确认是否要等到某次 SIGILL 的缓冲区布局或偏移；改变 `x/` 的地址范围以覆盖整个累积缓冲区。

## PoC

```text
# strace 片段：反复收到 SIGILL
--- SIGILL (Illegal instruction) ---
--- SIGILL (Illegal instruction) ---
...
--- SIGSEGV (Segmentation fault) ---
+++ exited (status 1) +++

# gdb / pwndbg：SIGILL 停住时查看栈顶
Program received signal SIGILL
pwndbg> xdd $esp 0x50
0x85f7094 ... 0x75 /* 'u' */
...
# 每次 c 后栈顶多一个字符，最终栈上是完整 flag 字符串
```

## 变体与关联

- **静态立即数扫描**：同类 movfuscator 样本若有 `wrong flag` 等字符串，可改走 `C7 05` 立即数扫描的静态路线；参见 [[code-analysis-reverse-obfuscation-movfuscator-all-mov-flag-immediate-scan]]。
- **反混淆工具**：Demovfuscator 可尝试把全 mov 代码还原成较可读的形式，但"运气好"才会有好结果。
- **trace + 断点**：逻辑复杂的 movfuscator 程序可配合 trace 工具与下断点，根据字符串等信息猜流程。
- **信号型"输出/VM"**：用异常信号作为控制流或输出手段的思路，可参见 [[ctf-reverse-signal-based-vm-exception-opcode-ptrace-child]]。
- **gdb 断点读期望值**：与「gdb 断在比较处读寄存器」的静态/动态结合思路类似，参见 [[ctf-reverse-patch-cmp-gdb-breakpoint-dump-matrix-expected-password]]。

## 检测与防御

- 这是逆向/CTF 分析场景，不针对生产系统。
- 对软件保护方：movfuscator 只提高逆向成本，不构成安全边界；关键校验应放服务端或使用签名。
- 检测（蓝队/恶意样本）：巨大且几乎全 mov 的代码段、向量化 mov 特征、异常多且集中的 SIGILL 可在沙箱轨迹中作为识别信号。
