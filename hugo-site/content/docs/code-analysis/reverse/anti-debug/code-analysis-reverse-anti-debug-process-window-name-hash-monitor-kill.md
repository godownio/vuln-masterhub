---
id: code-analysis-reverse-anti-debug-process-window-name-hash-monitor-kill
title: 反分析监控线程：CreateThread 起 processMonitor / windowClassMonitor 两线程，算进程名与窗口类名哈希对比硬编码黑名单，命中即杀进程或关窗口
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: process-window-name-hash-monitor-threads-kill
tags:
- anti-debug
- anti-analysis
- windows
- monitor-thread
- hash
- process-enumeration
- window-class
- malware-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-19'
verification:
  verified_by: V1385
  verified_at: '2026-12-19T12:41:56+08:00'
  notes: 已对照反汇编截图核对两次 CreateThread（processMonitor/windowClassMonitor）+ CloseHandle 与原文哈希比对/终止描述一致；原文无哈希算法与黑名单，卡内无 PoC、confidence=medium 合理；dedup 仅自身 duplicate；未实机复现
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-process-window-name-hash-monitor-kill/
draft: false
kb_aliases:
- 进程窗口监控线程
- processMonitor windowClassMonitor
- 窗口类名哈希黑名单
- 监控线程杀分析工具
- Smoke Loader 反分析线程
---

## 一句话结论

样本在连接 C2 前用 `CreateThread` 起两个后台线程 `processMonitor` 与 `windowClassMonitor`：前者枚举进程、后者枚举窗口，分别计算进程名/窗口类名的哈希并与样本内硬编码的哈希名单比对，命中就立即终止对应进程或关闭窗口，持续清掉调试器、分析工具与沙箱监控。

## 原理

- 样本反汇编（截图）：连续两次 `CreateThread(NULL, 0, offset processMonitor, 0, 0, &tid)` 与 `CreateThread(NULL, 0, offset windowClassMonitor, 0, 0, &tid)`，之后 `CloseHandle`。
- 原文描述：两个线程分别计算进程名与窗口名（窗口类名）的哈希，与 payload 中硬编码的哈希比较；命中即终止对应进程或窗口。
- 为什么用哈希：不落明文敏感串，静态字符串扫描看不到工具名单；哈希还可以做模糊/缩短。
- 与「一次性枚举后退出」的反分析不同：这是常驻监控，分析过程中新启动的工具进程/窗口也会被灭掉。

## 触发条件

- 样本进入主逻辑前能创建线程（无需管理员权限；要终止其它进程需与控制目标同权限级）。
- 分析工具与样本运行在同一会话、同一权限级；受保护进程杀不掉。
- 样本内嵌硬编码哈希名单（可枚举常见工具名反推）。

## 利用步骤

1. 在样本中找 `CreateThread` 的两个起始地址（processMonitor / windowClassMonitor）。
2. 读两个函数的哈希算法（对进程名/窗口类名逐字符 hash）与硬编码哈希表。
3. 反推黑名单：用常见工具名（x64dbg、ProcessHacker、Procmon、OllyDbg、IDA、Wireshark 等）算哈希比对，或直接爆破短名。
4. 动态分析时避开：不同会话跑工具、改名/隐藏窗口，或把哈希比较分支 patch 掉。
5. 写 YARA：两处 CreateThread 偏移 + 哈希比较循环 + 进程/窗口枚举 API。

## PoC

无 PoC（原文只给出 CreateThread 两处起始地址截图与哈希比对/终止的描述，未给哈希算法与黑名单）。

## 变体与关联

- 关联：一次性进程名哈希黑名单（枚举进程、命中即退出）[[code-analysis-reverse-anti-debug-process-name-hash-shift-xor]]；窗口标题/进程白名单类 [[code-analysis-reverse-anti-debug-critical-process-window-title-av-detection]]、[[code-analysis-reverse-anti-debug-common-app-process-whitelist]]。
- 变体：发现目标后可上报 C2；也可用 `EnumWindows` 隐藏窗口而非关闭。
- 边界：需同权限；受保护进程不可杀；哈希算法原文未展示，本卡 confidence: medium。

## 检测与防御

- 检测：样本启动后短时间内创建两个常驻线程并在后台 `CreateToolhelp32Snapshot`/`EnumWindows` 循环 + 哈希比较；进程被莫名 `TerminateProcess`。
- 分析对策：在独立会话/一次性沙箱里跑分析工具，或 patch 掉 CreateThread 与比较分支。
- 反制：监控自身进程被打开句柄、TerminateProcess 调用与窗口被 `PostMessage(WM_CLOSE)` 关闭。
