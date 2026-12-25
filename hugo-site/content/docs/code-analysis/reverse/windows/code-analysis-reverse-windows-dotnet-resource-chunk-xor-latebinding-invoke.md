---
id: code-analysis-reverse-windows-dotnet-resource-chunk-xor-latebinding-invoke
title: .NET 资源分块拼接 + 循环密钥 XOR 解密内嵌程序集，LateBinding 反射 invoke 其 main 在同进程内运行
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: dotnet-resource-chunk-xor-latebinding-invoke
tags:
- dotnet
- dnspy
- loader
- resource
- xor
- reflection
- malware-analysis
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1370
  verified_at: '2026-12-18T17:39:07+08:00'
  notes: 已对照原文及 10 张图核对：CUVJN.exe/icce.exe 资源管理器 "9" 分块资源逐块 GetObject+Array.Resize 拼接、for(j=num9=0;j<=num10=array10.Length-1;j++) array10[j]^=array9[j%num8] 的 XOR 解密、.MZ/This program cannot be run in DOS mode 内存特征、NewLateBinding.LateCall invoke main 同进程执行均与截图一致；已修正原稿将解密循环误读为 num9=array9.Length-1、array9[j%num9]、从 keyLen 起的问题（同步 staging 草稿）；未设 affected_versions 正确；dedup 候选均为 related 非同链
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-dotnet-resource-chunk-xor-latebinding-invoke/
draft: false
kb_aliases:
- CUVJN.exe 资源解密
- .NET 资源文件夹分块加载
- array10 xor array9
- NewLateBinding LateCall invoke
- 同进程调用内嵌程序集 main
- icce.exe 加载器
---

## 一句话结论

一个 .NET 下载器（样本 CUVJN.exe，原始名 icce.exe）把下一阶段程序集按资源文件夹 "9" 下的多个资源块逐块读入、拼成 `array10`，再用 `array9` 当循环密钥对整段 `array10` 做 `array10[j] ^= array9[j % num8]`（`int num9 = 0; num10 = array10.Length - 1; for j = num9..num10`）解密出新的 .NET PE（dll.exe），最后用 `NewLateBinding.LateCall(..., "invoke", ...)` 反射调用该程序集的 main，让它在加载器自己的进程内运行。

## 原理

- **分块资源**：CUVJN.exe 的 Resources 里有以随机名命名的一组资源块（dnSpy 资源树可见，位于 “9” 这一类目下）；代码遍历资源名，逐个 `ResourceManager.GetObject(name)` 取出字节数组并用 `Array.Resize`/`CopyArray` 追加到 `array10` 尾部，拼成完整密文。
- **重复密钥 XOR**：dnSpy 中解密循环为 `int num9 = 0; int num10 = array10.Length - 1; for (int j = num9; j <= num10; j++) { array10[j] ^= array9[j % num8]; }`，即把 `array9` 当循环密钥对整段 `array10` 逐字节异或（下标对 `num8` 取模，`num8` 为长度变量，其赋值在截图上方未显示）。dnSpy 的 Memory 窗口能看到解密后缓冲区开头出现 `.MZ` 与 `This program cannot be run in DOS mode`（PE 特征）。
- **同一进程内反射执行**：解密得到的 `dll.exe` 是另一个 .NET 程序；加载器里混淆名方法用 `NewLateBinding.LateCall(crap, null, "invoke", new object[]{null, new object[0]}, null, null, null, true)` 调用目标对象的 `invoke` 方法（其 main），使第二阶段代码在 CUVJN.exe 进程内执行，而不是新起进程或落地可执行文件。
- **为什么这样做**：分块存储规避“整块大资源显眼”的静态特征；XOR 把 PE 藏到运行时；同进程反射执行不产生新进程、不落盘第二阶段 PE。

## 触发条件

- .NET 加载器样本：资源区存多块密文，代码里有“拼接字节数组 + 循环 XOR/加减”的解密函数，随后出现 `Assembly.Load`/`NewLateBinding.LateCall`/`Activator.CreateInstance` 等动态加载调用。
- 有 dnSpy/ILSpy 等 .NET 反编译器可读源码，并能在解密函数返回处/加载前下断查看内存。

## 利用步骤

1. 用 dnSpy 打开加载器，展开 Resources 树看资源块分组（本样本为 “9” 下多个随机名资源，且 OriginalFilename=icce.exe）。
2. 找引用资源的函数：通常是 foreach 资源名 → `ResourceManager.GetObject(name)` → `Array.Resize`/`CopyArray` 拼接。
3. 定位解密循环（本例 `int num9 = 0; int num10 = array10.Length - 1; for (int j = num9; j <= num10; j++) array10[j] ^= array9[j % num8];`），确认 key 数组 `array9` 与取模长度 `num8`。
4. 在解密函数返回处/调用 `invoke` 前下断，在 Memory 窗口或把 `array10` 保存为文件，确认开头为 `MZ`/PE 头。
5. dump 解密后的程序集，再用 dnSpy 打开继续分析；若加载器用 `LateCall("invoke")`，继续跟它传入的实例与参数。

## PoC

无 PoC（原文为动态分析记录；关键反编译片段见原理与内存截图）。

## 变体与关联

- .NET 多阶段资源加载与 dump：[[code-analysis-reverse-windows-dotnet-multistage-resource-assembly-load-dump]]（VB.NET 资源 Grab + 自引用 xor+sub 解密 + Assembly.Load）。
- 原生层资源加密：[[code-analysis-reverse-windows-native-resource-xor-dotnet-ransomware-loader]]。
- 其他 .NET 内存加载：[[pentest-c2-dotnet-xor-base64-text-assembly-load-reflection]]、[[pentest-c2-managed-runpe-reflection-newpe2-aspnet-compiler]]。
- 本样本的后续（守护门禁、自拷贝、RunPE）见 [[code-analysis-reverse-anti-debug-nanocore-guardian-startup-gate-copy-relaunch]]。
- 边界：若加载器直接 `Assembly.Load` 再反射调用，可在 dnSpy “模块”窗口看到内存模块；关键是抓到解密后的字节。

## 检测与防御

- 检测：.NET 进程大批量读取资源 + XOR 循环 + 反射调用；dnSpy 附加可见内存中动态加载模块；下载器进程直接触达第二阶段行为。
- 防御：Office 宏禁用/受保护视图（原文初始投递为启用宏的 Word 文档）；对 %TEMP% 下未签名 EXE 执行做拦截（本样本宏释放 `%TEMP%\CUVJN.exe`）；EDR 监控异常反射调用。
- 对抗：静态只能看到加密资源块，需在解密点动态 dump。
