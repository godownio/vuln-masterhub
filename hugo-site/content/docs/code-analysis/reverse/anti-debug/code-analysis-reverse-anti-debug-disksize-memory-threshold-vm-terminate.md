---
id: code-analysis-reverse-anti-debug-disksize-memory-threshold-vm-terminate
title: 反虚拟机：Delphi Sysutils::DiskSize 取磁盘容量不足 101GB 或 GlobalMemoryStatusEx 取物理内存不足 4GB 即 TerminateProcess 自杀
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: disksize-memory-threshold-vm-terminate
tags:
- windows
- anti-vm
- anti-sandbox
- delphi
- disksize
- globalmemorystatusex
- terminateprocess
- evasion
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1396
  verified_at: '2026-12-19T22:48:01+08:00'
  notes: 已对照原文与截图（DiskSize 阈值 0x65=101GB、GlobalMemoryStatusEx 4GB、TerminateProcess）核对；受影响版本原文未给
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-disksize-memory-threshold-vm-terminate/
draft: false
kb_aliases:
- 磁盘容量反虚拟机
- 物理内存阈值反沙箱
- DiskSize 101GB 检测
- GlobalMemoryStatusEx 4GB 阈值
- 低配即虚拟机
- TerminateProcess 反沙箱自杀
---

## 一句话结论

恶意样本用 Delphi `Sysutils::DiskSize` 取当前磁盘容量、用 `GlobalMemoryStatusEx` 取物理内存总量：磁盘不足 101 GB 或内存不足 4 GB 就判定在沙箱/虚拟机中，直接 `TerminateProcess(GetCurrentProcess(), 0)` 结束自身，让分析环境拿不到后续行为。

## 原理

- **磁盘检测**：截图里 `sub_404378` 调 `Sysutils::DiskSize(char)` 取磁盘容量（`linkproc__lldiv` 换算成 GB），`cmp eax, 65h` 后 `jbe` 走终止分支——`0x65` = 101，即不足 101 GB 视为虚拟机。
- **内存检测**：`PhysicalMemory_MB` 先 `GlobalMemoryStatusEx`，取 `ullTotalPhys` 折算 MB 后与 `4 ; 4 GB` 比较，`jbe` 走同一终止分支。
- **终止动作**：命中任一条件时 `GetCurrentProcess()` + `TerminateProcess(h, 0)` 立即退出。
- **为什么这么判**：真实工作机一般磁盘 >101 GB、内存 ≥4 GB；多数分析沙箱/虚拟机默认给小磁盘和小内存，一刀切阈值实现成本最低。原文也指出该样本的反 VM 部分不多——现代沙箱优化很多，堆太多检测无益。
- **边界**：分析机磁盘/内存配置足够大时不命中；反过来小磁盘/低内存的真实用户机也会被误杀。

## 触发条件

- Windows 样本（Delphi 编译，导入 `Sysutils::DiskSize` / `GlobalMemoryStatusEx`）在启动早期做该检测；
- 分析环境磁盘 ≤101 GB 或物理内存 ≤4 GB（按原文文字为「小于 101GB」「小于 4GB」）。

## 利用步骤

1. 在 IDA 中定位 `DiskSize`、`GlobalMemoryStatusEx` 调用及紧随其后的比较/跳转与 `TerminateProcess`。
2. 记下阈值（0x65=101 GB、4 GB）与分支目标。
3. 绕过：patch `jbe`/改阈值/nop 掉 `TerminateProcess`；或直接给分析机扩磁盘与内存（>101GB、>4GB）。
4. 沙箱侧：默认分配大磁盘大内存，或用 hooks 伪造这两个 API 的返回值。

## PoC

```c
// 伪代码（按原文截图整理）
if (DiskSize(drive_letter) <= 101 /* GB */) TerminateProcess(GetCurrentProcess(), 0);
MEMORYSTATUSEX ms; ms.dwLength = sizeof(ms); GlobalMemoryStatusEx(&ms);
if (ms.ullTotalPhys / 1024 / 1024 <= 4 * 1024 /* MB */) TerminateProcess(GetCurrentProcess(), 0);
```

## 变体与关联

- 关联：[[code-analysis-reverse-anti-debug-dxgi-dedicated-video-memory]]、[[code-analysis-reverse-anti-debug-memory-temp-file-time-seeded-vm-checks]]、[[code-analysis-reverse-anti-debug-windows-sandbox-fingerprint-parent-check]]。
- 变体：其它硬件指纹阈值（CPU 核数、显卡显存、屏幕分辨率、MAC OUI）；检测结果不一定退出，也可切换行为/延迟触发。
- 边界：分析环境配置足够时不触发；阈值太粗会误杀低配真实主机。

## 检测与防御

- 分析/检测：静态看 `DiskSize`/`GlobalMemoryStatusEx` 调用后紧跟的比较与退出路径；沙箱给足磁盘/内存，并 hook 这两个 API 返回大值。
- 对抗侧：阈值检测应与 WMI/注册表硬件信息交叉验证并延迟触发，单阈值最易被环境配额绕过。
