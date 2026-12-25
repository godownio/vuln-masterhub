---
id: code-analysis-reverse-anti-debug-push-ss-pop-ss-step-suppress
title: push ss/pop ss 反单步：写 SS 段寄存器后下一条指令不被调试器单步跟踪
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: push-ss-pop-ss-debugger-step-suppress
tags:
- windows
- anti-debug
- x86
- ss-register
- single-step
- reverse-engineering
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1309
  verified_at: '2026-12-15T21:15:39+08:00'
  notes: 已对照原文全文（无图片）核对：原文堆栈段操作一节给出 push ss; pop ss 后调试器立即移到 xor edx, edx 而 mov eax, 0xC000C1EE 已执行的 4 行示例，卡片原理、示例与 PoC 与原文一致，对 x86 加载 SS 抑制下一条指令边界单步/中断的机理解释正确，卡片如实注明原文仅给示例未给验证结论。原文无受影响版本表述，未设 affected_versions；无 sources 字段，路径合法。dedup 仅自身 duplicate，其余候选均为 new 或余弦低，非同链；dup-scan.json 不涉及本篇。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-push-ss-pop-ss-step-suppress/
draft: false
kb_aliases:
- push ss pop ss
- 堆栈段寄存器反调试
- SS 段加载抑制单步
- 反单步技巧
- pop ss 跳过指令跟踪
---

## 一句话结论

x86 下 `push ss; pop ss` 改写 SS 段寄存器后，CPU 会把紧邻的下一条指令边界处的调试异常/中断抑制掉（延迟到该指令之后），调试器单步时会“越过”这条指令不停止——样本用该技巧把不想被单步观察的指令藏进 `pop ss` 的下一条，让跟踪结果失真。

## 原理

- **x86 段寄存器加载语义**：`mov ss, r/m16`、`pop ss` 等加载 SS 的指令之后，处理器在下一条指令边界上屏蔽中断、NMI 以及调试异常（单步 trap 等），直到执行完下一条指令才恢复。这是 x86 架构为保证栈切换原子性的历史行为。
- **对单步调试的影响**：调试器依靠 EFLAGS.TF 在每个指令边界产生 `EXCEPTION_SINGLE_STEP` 来单步。`pop ss` 后下一条指令的边界上单步异常被抑制，调试器表现为直接停在下下条指令上，而中间那条指令实际已执行完。
- **原文示例**：
  ```asm
  push ss
  pop  ss
  mov  eax, 0xC000C1EE   ; 该行被调试器单步“越过”（实际执行但不停下）
  xor  edx, edx          ; 调试器单步直接落到这一行
  ```
  即调试器立即移到 `xor edx, edx`，而 `mov eax, 0xC000C1EE` 已执行。
- **用途**：反调试/反单步，隐藏敏感赋值、解密或条件判断指令，干扰分析者通过单步观察代码真实行为；也可用于制造日志/跟踪与实际执行不一致。
- 原文对这一段仅给出 4 行示例与现象描述，未提供完整检测或验证结论。

## 触发条件

- 目标为 x86/x86-64 可执行样本，在关键指令前插入 `push ss; pop ss`（或 `mov ss, ...`/`pop ss` 序列）。
- 分析者用依赖 TF 单步的调试器逐指令跟踪。

## 利用步骤

1. 反汇编/字节搜索中定位 `push ss`(0x16) + `pop ss`(0x17)（或 `mov ss`/`pop ss`）连续出现的位置。
2. 认识到紧随其后的一条指令会被单步“跳过”：不要把调试器停住的位置当作上一条指令的分界。
3. 分析时改用对目标指令直接下执行断点（软件/硬件断点）或在该地址手动开始单步，也可用 Unicorn/Triton 等指令级模拟器精确跟踪实际执行序列。
4. 若为样本自身反跟踪行为，静态还原该指令效果（如示例中 `mov eax, 0xC000C1EE`）再继续。

## PoC

```asm
; 原文示例
push ss
pop  ss
mov  eax, 0xC000C1EE   ; 单步时被调试器越过
xor  edx, edx          ; 调试器单步直接落到此行
```

## 变体与关联

- 同属“通过 CPU 指令边界/异常语义差干扰调试”的技巧：`ICEBP`/`int 1`、`int 2D`、`INT 3` 异常类反调试，以及 TF 标志检测等。
- 与 `debugger ignore`/异常设置相关的反单步手法不同：本技巧依赖架构行为而非调试器配置。

## 检测与防御

- 分析侧：静态搜 `push ss/pop ss`、`mov ss` 指令对；动态不要只依赖单步，使用指令断点或模拟执行。
- 样本侧：该技巧较短小、易被静态识别；可进一步配合自修改代码/指令混淆增强反跟踪效果。
