---
id: code-analysis-reverse-anti-debug-junk-window-api-sleep-3ms-loop-sandbox-delay
title: Trickbot 变种反分析拖延：WinMain 先 Sleep(30000)，资源解密后跑一段无意义窗口消息调用链（SendMessageW(0,0x64,0,0) 共 27 次；CreateWindowExW 假类名、0xFA 消息、InSendMessage/GetLastError 分支走不到），再把 DLL 映射到 0x10000000 后 Sleep(3)×3890 碎片化拖约 11 秒才跳 shellcode_main
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: junk-window-api-call-chain-sleep-3ms-fragmented-sandbox-delay
tags:
- anti-analysis
- anti-sandbox
- windows
- sleep
- junk-code
- api-obfuscation
- malware
- trickbot
- evasion
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1440
  verified_at: '2026-12-20T21:02:28+08:00'
  notes: 已对照原文与图 04-07 核对：Sleep(30000)、SendMessageW(0,0x64,0,0) 共 27 次、CreateWindowExW 假类名 azga4ag3g3qg/假标题 erzGGWG4tg2zyze、Sleep(3)×3890 约 11 秒、0x10000000 映射、0x10001900 shellcode_main 一致；已修正：图 06 反编译判断条件为 if (GetLastError())（原卡误加取反，标题/结论/原理/PoC 已改并同步 staging）。dedup 仅自身命中 duplicate，4 个 related 非同链。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-junk-window-api-sleep-3ms-loop-sandbox-delay/
draft: false
kb_aliases:
- 无意义 API 调用链
- SendMessageW 0x64 0xFA
- CreateWindowExW 假类名
- Sleep(3) 3890 次
- 碎片化睡眠 反沙箱
- 反分析拖延执行
- InSendMessage GetLastError 死分支
- Trickbot 反分析
---

## 一句话结论

Trickbot 变种在载荷执行前堆了三层反分析拖延：WinMain 一进来先 Sleep(30000) 躲短时沙箱；资源解密后跑一段“无意义窗口消息”调用链（反复 SendMessageW(0, 0x64u, 0, 0) 共 27 次；CreateWindowExW 用假类名/假标题、0xFA 消息与 InSendMessage 调用按原文说法均不执行）；把解密 DLL 映射到 0x10000000 后连续调用 Sleep(3) 3890 次（约 11 秒），制造“短暂休眠 + 多次调用”的正常行为假象，最后才跳到 0x10001900 的 shellcode_main。

## 原理

- **Sleep(30000)**：WinMain 开头先睡 30 秒（原文：以绕过沙箱监测）。多数在线沙箱/快速仿真只在开头若干秒内观察行为，样本借此让自动分析在真正动作前结束。
- **无意义 API 调用链**：解密资源后进入一段重复逻辑（原文图 06）：
  - `SendMessageW(0, 0x64u, 0, 0)`（向不存在的窗口发未定义消息码 0x64）；
  - `if (GetLastError()) { if (InSendMessage()) SendMessageW(0, 0xFAu, 0, 0); } else { CreateWindowExW(0, L"azga4ag3g3qg", L"erzGGWG4tg2zyze", 0x800000u, 60, 100, 205, 15, 0, 0, 0, 0); }`，随后再跟一次 `SendMessageW(0, 0x64u, 0, 0)`，如此反复（图 06 反编译片段，判断条件为 `if (GetLastError())`，无取反）；
  - 原文：对 CreateWindowEx 的调用是不执行的（代码逻辑走不到该分支），最终造成对 SendMessageW 的 27 次调用，对 InSendMessage 的调用也不执行（即 0xFA 消息也不会发出）。
  - 作用：给分析者/沙箱制造大量无意义 API 调用噪声，同时消耗时间。
- **碎片化 Sleep**：解密的 DLL 映射到基址 0x10000000 后，代码里连写几千行 `Sleep(3u)`（图 07；原文：调用 Sleep(3) 3890 次，执行过程中产生约 11 秒延迟）。原文解释：短时间休眠加多次调用的方式可以较好绕过沙箱监测——短 sleep 看起来是正常行为；沙箱对单次长睡眠的跳过/加速优化对成千上万次小 sleep 要么不生效、要么被 hook 开销放大。
- **最后才执行载荷**：拖延结束后执行映射 DLL 导出函数 shellcode_main（位于 0x10001900）。

## 触发条件

- Windows 上运行的样本，核心逻辑在资源解密/内存映射之后才执行。
- 分析环境（沙箱/仿真）有执行时间上限、会对长睡眠做跳过优化、靠 API hook 观察行为。

## 利用步骤

1. WinMain 入口先 Sleep(30000)。
2. 解密资源后执行无意义 API 调用链：SendMessageW(0, 0x64, 0, 0) + GetLastError/InSendMessage/CreateWindowExW 分支，共 27 次 SendMessageW。
3. 把解密出的 DLL 映射到 0x10000000 的缓存，连续调用 Sleep(3) 3890 次（约 11 秒）。
4. 跳到映射 DLL 的导出函数 shellcode_main（0x10001900）执行真正载荷。

## PoC

原文只给反编译片段/截图（按原文图摘录）：

```c
// 图 06：无意义窗口消息调用链（节选）
decrypt_resource_405680((int)"JJNKIURSWqLPuBR", 16, (BYTE *)Dst, (DWORD *)&size);
SendMessageW(0, 0x64u, 0, 0);
if ( GetLastError() )
{
    if ( InSendMessage() )
        SendMessageW(0, 0xFAu, 0, 0);
}
else
{
    CreateWindowExW(0, L"azga4ag3g3qg", L"erzGGWG4tg2zyze", 0x800000u, 60, 100, 205, 15, 0, 0, 0, 0);
}
SendMessageW(0, 0x64u, 0, 0);
// ... 同样结构重复，共 27 次 SendMessageW
```

```c
// 图 07：碎片化 Sleep（节选，原文此处连续重复 Sleep(3u)，共 3890 次）
v8 = HeapAlloc(v5, 0, 0x14u);
...
if ( sub_401400((int)v8) )
{
    sub_4011A0((int)v8);
    Sleep(3u);
    Sleep(3u);
    Sleep(3u);
    // ... 大量重复
}
```

## 变体与关联

- 分段睡眠同类卡：[[code-analysis-reverse-anti-debug-ntdelayexecution-segmented-sleep]]（NtDelayExecution 分 20 次 1 秒延迟）、[[code-analysis-reverse-anti-debug-api-flooding-emulator-timeout]]（GetLastError 守卫包耗时 API 把模拟器拖超时）。
- 相关：[[code-analysis-reverse-anti-debug-external-time-api-delta-sandbox-check]]、[[code-analysis-reverse-anti-debug-user-interaction-window-switch-cursor-idle]]（其它拖时间/环境检测手法）。
- 变体/边界：原文对 Sleep(30000) 和碎片 Sleep 的目的话术是“以绕过沙箱监测”“可能可以很好地绕过沙箱监测”，属分析推断；原文未复现。

## 检测与防御

- 检测：统计样本执行期间 Sleep 调用次数/总时长、大量重复小 sleep；对 CreateWindowExW 假类名、无效句柄 SendMessageW(0, 0x64/0xFA) 等无意义 API 序列做启发式；内存扫描 0x10000000 附近映射的 DLL 与 shellcode_main 导出。
- 防御：沙箱/仿真不要只靠单次长睡眠判断，应统计 API 调用次数并延长仿真窗口；对可疑样本直接 dump 解密后的内存镜像分析。
