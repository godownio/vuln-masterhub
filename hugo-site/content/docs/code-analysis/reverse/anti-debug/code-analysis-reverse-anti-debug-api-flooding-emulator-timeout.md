---
id: code-analysis-reverse-anti-debug-api-flooding-emulator-timeout
title: API 洪泛绕过反病毒模拟器计时：main 中重复上百次 if (GetLastError() == 10000) clock();，用几乎恒假的守卫包住耗时 API 把模拟器拖到超时判非恶意
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: api-flooding-emulator-timeout-evasion
tags:
- anti-sandbox
- anti-emulator
- anti-debug
- windows
- api-flooding
- clock
- evasion
- malware
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1395
  verified_at: '2026-12-19T20:54:26+08:00'
  notes: 已对照原文与图 05 核对：main 中重复的 if (GetLastError() == 10000) clock(); 洪泛与原文“模拟上百个 time-consuming 函数、超时判非恶意”一致；dedup 仅 1 个 related 非同一链；无受影响版本。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-api-flooding-emulator-timeout/
draft: false
kb_aliases:
- API 洪泛
- API flooding
- 模拟器超时绕过
- clock() 耗时拖时
- GetLastError 10000 守卫
- 反病毒模拟器计时耗尽
---

## 一句话结论

恶意样本在主流程最前面串联大量（原文：上百个 time-consuming 函数）`if (GetLastError() == 10000) clock();` 这类守卫分支：条件在真实环境几乎恒假、真实执行开销可忽略，但反病毒/沙箱模拟器为性能只给有限的模拟执行时间（timer），逐条模拟这些 API 调用与耗时函数会先耗尽预算，模拟器超时后把文件判为非恶意——即 API 洪泛（API flooding）。

## 原理

- **模拟器的计时器与放行逻辑**：AV 模拟器/沙箱动态执行样本时为避免性能问题只模拟有限时间（timer/指令预算）；超时即终止执行，并通常按“未观察到恶意行为”给出结论（判非恶意）。
- **洪泛构造**：样本在入口 main() 中重复几十次 `if (GetLastError() == 10000) clock();`。`GetLastError()` 在正常系统（以及多数模拟环境）几乎不会返回 10000，所以真实机器上每个分支只多一次轻量调用就跳过；但模拟器必须把每一次 API 调用、尤其 `clock()` 这类被当作 time-consuming 的函数的模拟成本计入预算。
- **为什么有效**：洪泛位于解密/注入/窃密等真正恶意逻辑之前；模拟器预算耗尽后超时退出并给出“非恶意”结论，而真实主机上样本很快穿过洪泛继续执行恶意行为。
- **与指纹检测的区别**：API 洪泛不检查环境特征，只消耗分析成本，利用的是自动化分析对“时间”的硬约束，而不是模拟器返回值/进程名破绽。

## 触发条件

- 目标反病毒/沙箱的模拟执行存在时间或指令数上限，且超时后默认放行（判非恶意/低危）。
- 样本可在恶意逻辑之前插入大量“真实执行代价低、模拟代价高”的 API 调用序列，且不改变真实行为路径。
- 模拟器对 clock()、Sleep 等耗时 API 逐条模拟，而不是快速跳过或去重。

## 利用步骤

（样本构造/分析视角）

1. 在入口 main() 或解密例程之前插入 N 次守卫分支，如 `if (GetLastError() == 10000) { clock(); }`；守卫用几乎恒假的常量（如 10000）保证真实执行几乎零开销。
2. 把耗时 API（clock、Sleep、GetTickCount、复杂字符串/加密运算等）放进分支体，让模拟器逐条模拟时付出大额预算。
3. 重复上百个这样的调用，把模拟器预算耗尽后再执行真正的 payload（内存解密、process hollowing、C2 通信、窃密）。
4. 真实主机上样本正常穿越洪泛；模拟器超时 → 文件被标记为非恶意。

## PoC

无 PoC（原文为恶意样本的静态截图与行为分析，未给出可运行样本）。

```c
// API flooding 骨架（示意，按样本 main() 中重复出现的模式）
int __cdecl main(int argc, const char **argv, const char **envp) {
    for (int i = 0; i < 200; i++) {
        if (GetLastError() == 10000)   // 几乎恒假：真实环境每次只是一次轻量调用
            clock();                   // 模拟器把 clock() 当 time-consuming 函数计成本
    }
    // ... 之后才是真正的恶意逻辑（内存解密 / process hollowing / C2 通信等）...
    return 0;
}
```

## 变体与关联

- **变体**：耗时 API 可换成 Sleep/NtDelayExecution、GetTickCount/QueryPerformanceCounter、复杂运算/解密循环；守卫条件可换成随机值、环境值或难以成立的比较。
- **关联**：与 `code-analysis-reverse-anti-debug-ntdelayexecution-segmented-sleep`（分段延迟拖出仿真窗口）、`code-analysis-reverse-anti-debug-external-time-api-delta-sandbox-check`（外部时间 API 差值反沙箱）同属“消耗/规避分析时间预算”一族；与 `code-analysis-reverse-anti-debug-defender-emulator-sandbox-checks`（模拟器返回值/进程名指纹探测）互补，可叠加使用。
- **边界**：对没有时间预算、全量真机执行或按指令数统计的沙箱效果有限；模拟器若对 GetLastError/clock 走快速通道，洪泛收益下降。

## 检测与防御

- **模拟器/沙箱**：识别“同一 API 高频重复 + 几乎恒假的守卫条件”模式；对无副作用 API 做缓存/快速通道；优先用指令数/基本块预算而非仅墙钟时间；超时样本不要默认判干净，转真机或人工复核。
- **静态检测**：统计入口附近重复的 `GetLastError()==常量` 守卫与 clock()/Sleep 类调用密度，或按 API xref 数量排序可疑函数。
- **防御**：多引擎与云端行为沙箱组合，并对模拟器指纹做加固（参见关联的 Defender 模拟器检测卡）。
