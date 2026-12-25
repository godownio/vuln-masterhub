---
id: code-analysis-reverse-anti-debug-trap-flag-pushfd-single-step-check-bypass
title: 陷阱标志 TF 反调试：pushfd/or [esp],0x100/popfd 置位 EFLAGS.TF 后 nop 触发单步异常，被调试时调试器接管异常不进 __except 判为调试；绕过靠不在 pushfd 上单步、在其后下断点继续
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: trap-flag-pushfd-single-step-exception-seh-check
tags:
- windows
- anti-debug
- trap-flag
- eflags
- single-step
- seh
- x86
- reverse-engineering
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:42:50+08:00'
  notes: 已对照原文全文（无图）核对：pushfd/or dword ptr[esp],0x100/popfd/nop 置位 EFLAGS.TF 触发 INT 01h，__try/__except 以是否收到单步异常判调试，绕过为不在 pushfd 上单步而其后下断点继续，与原文一致；severity=info/confidence=medium 合理。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-trap-flag-pushfd-single-step-check-bypass/
draft: false
kb_aliases:
- 陷阱标志检查
- TF 反调试
- pushfd popfd 0x100
- EFLAGS TF 单步异常
- INT 01h 反调试
- 单步异常检测调试器
---

## 一句话结论

EFLAGS 的陷阱标志 TF（第 8 位）置 1 后 CPU 每条指令执行完都产生 INT 01h 单步异常。样本在 `__try/__except` 包里用 `pushfd; or dword ptr [esp], 0x100; popfd; nop` 故意置 TF=1 触发单步异常：被调试时调试器先接管该异常（不交给程序），`__except` 不执行，isDebugged 保持 TRUE → 退出；未调试时系统把异常交给 SEH，`__except` 把 isDebugged 置 FALSE → 正常继续。绕过：调试时不要单步执行 pushfd，跳过它——在它后面的指令下断点并继续执行（F9），命中断点后再继续跟踪。

## 原理

- **TF 语义**：TF 置 1 后 CPU 进入单步模式，每条指令结束后触发 #DB/INT 01h 单步异常。异常是否送达程序取决于有没有调试器——调试器先截获第一机会异常，默认不把它交给被调试进程（除非配置传递）。样本因此用「这个异常有没有进自己的 __except/SEH 处理器」来判断调试器是否存在。
- **代码流程**：`pushfd` 把 EFLAGS 压栈；`or dword ptr [esp], 0x100` 把栈上 EFLAGS 副本的 TF 位（0x100）置 1；`popfd` 写回 EFLAGS；随后的 `nop` 执行完即因 TF 产生单步异常。
- **被调试时**：异常被调试器消费，`__try/__except(EXCEPTION_EXECUTE_HANDLER)` 的处理器不执行，`isDebugged` 维持初值 TRUE → 打印 "Stop debugging program!" 并 `exit(-1)`。
- **未调试时**：OS 把异常分发给进程的 SEH（__except 映射的处理器），执行 `isDebugged = FALSE` 后继续运行。
- **绕过要点**：若在 pushfd 上单步，调试器跟随后续指令时不按样本预期路径走（检测成立）；改为不在 pushfd 上单步，而是在其后的指令处下断点直接继续运行，命中后再继续跟踪。

## 触发条件

- 目标 Windows PE 在启动/关键路径以 pushfd/popfd 改写 EFLAGS.TF，并靠是否收到单步异常（__try/__except 或 SEH）判断调试器；
- 分析者用调试器附加并单步跟踪，调试器默认截获单步异常；
- 样本未对异常分发路径做其它交叉校验。

## 利用步骤

1. 定位设置 TF 的代码：搜索 `pushfd`/`pushf`、`0x100`（TF 位）与 `popfd` 组合，或查找 __try/__except 包裹的短序列。
2. 绕过：不要单步/步过 pushfd 指令；改在 pushfd 之后（popfd / nop 附近）下断点，然后 F9 继续运行。
3. 命中断点后再继续跟踪；popfd 写回的 TF 使指令边界产生的单步异常由调试器处理（不落入样本程序），样本认为未调试继续执行。
4. 或直接改 isDebugged 相关比较/跳转为未调试分支；若样本把异常交给 SEH 后仍检测分发者，需结合调试器“传递异常给程序”选项。

## PoC

```c
BOOL isDebugged = TRUE;
__try {
    __asm {
        pushfd
        or dword ptr [esp], 0x100   // 置位 Trap Flag
        popfd
        nop
    }
} __except (EXCEPTION_EXECUTE_HANDLER) {
    isDebugged = FALSE;             // 异常到达程序 -> 未被调试
}
if (isDebugged) { /* debugger detected */ exit(-1); }
```

（绕过为调试器操作要点：不在 pushfd 上单步，在其后下断点并继续，见「利用步骤」。）

## 变体与关联

- **变体**：TF 单步循环（大量 INT 01 干扰分析）、单步异常 + VEH/SEH 组合、ICEBP（int 1）/int 2D 等指令异常反调试。
- **关联**：[[code-analysis-reverse-anti-debug-exception-timing-checksum-bypass]]（SEH/INT 2D/TF/RDTSC/校验和家族卡，含 TF 概念）、[[code-analysis-reverse-anti-debug-push-ss-pop-ss-step-suppress]]（另一条指令边界单步抑制技巧）、[[code-analysis-reverse-anti-debug-veh-custom-exception-debugger-detection-hijack]]（VEH 接管异常判调试器）。
- **边界**：调试器配置为把异常传递给被调试程序（或用内核调试绕过用户态异常）时检测可能失效；多线程下 TF 可能被其它线程的异常信号干扰。

## 检测与防御

- **样本侧**：检测代码含 pushfd/0x100/popfd 序列或 __try/__except 包单步异常；可与定时器/另一线程交叉检查异常是否被“外来处理”。
- **分析侧**：把 TF 清零/跳过检测分支，或用调试器“忽略单步异常/传递异常给程序”选项；也可直接在 __except 分支处改跳转。
- **加固**：把异常来源、发生次数、时间等多信号交叉验证，避免单点判断被绕过。
