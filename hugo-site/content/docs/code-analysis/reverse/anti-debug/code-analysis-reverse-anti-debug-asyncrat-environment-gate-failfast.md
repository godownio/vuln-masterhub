---
id: code-analysis-reverse-anti-debug-asyncrat-environment-gate-failfast
title: AsyncRAT 式启动环境门禁：WMI 虚拟机指纹 + CheckRemoteDebuggerPresent + SbieDll + 系统盘容量 + XP 判定，命中即 Environment.FailFast
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: asyncrat-anti-analysis-environment-gate-failfast
tags:
- dotnet
- asyncrat
- rat
- anti-analysis
- anti-vm
- anti-sandbox
- anti-debug
- wmi
- sandboxie
- failfast
- malware-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1043
  verified_at: '2026-12-10T14:46:18+08:00'
  notes: 已对照原文全文及14张图核对：RunAntiAnalysis 五项检测（WMI Win32_ComputerSystem 厂商/型号、CheckRemoteDebuggerPresent、SbieDll.dll、系统盘<=61000000000L、XP）与 Environment.FailFast(null) 均一致；卡内已纠正原文把 TotalSize 误称内存的问题；无来源泄漏。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-asyncrat-environment-gate-failfast/
draft: false
kb_aliases:
- AsyncRAT 反分析门禁
- RunAntiAnalysis
- Environment.FailFast 反沙箱
- DetectManufacturer
- DetectSandboxie SbieDll
- IsSmallDisk 反虚拟机
- CheckRemoteDebuggerPresent 检测
---

## 一句话结论

AsyncRAT 一类 .NET RAT 在主逻辑（安装、持久化、C2 连接）之前先过一道环境门禁：`RunAntiAnalysis()` 把五项检查用逻辑或串起来——WMI `Win32_ComputerSystem` 的厂商/型号特征（VIRTUAL/vmware/VirtualBox）、`CheckRemoteDebuggerPresent` 调试器检测、`SbieDll.dll` 模块检测（Sandboxie）、系统盘总容量 ≤ 约 57GB、操作系统名称含 `xp`；任一命中就调用 `Environment.FailFast(null)` 立即终止进程，使沙箱/分析环境看不到后续恶意行为。

## 原理

- **门禁位置**：样本初始化阶段先解出配置，然后调用 `Anti_Analysis.RunAntiAnalysis()`，只有通过后才进入安装（自我复制到 `%AppData%`、计划任务持久化等）与 C2 连接。把检测集中在启动早期，能让样本在自动化沙箱里“什么都不做”，降低被行为引擎捕获的概率。
- **`Environment.FailFast(null)` 与普通退出不同**：它会立即终止进程，不执行 `try/catch` 的 `catch`、不执行 `finally`、不跑 `AppDomain` 卸载与终结器；同时生成 Windows 错误报告事件。对样本而言，这让分析者很难通过在调用处下断点/包 try-catch 的方式继续执行；对检测方而言，“WMI 查询后紧接 FailFast”本身是一个可疑行为序列。
- **五项检查各自的作用**：
  - `DetectManufacturer()`：WMI 查询 `Select * from Win32_ComputerSystem`，遍历结果：`Manufacturer` 小写等于 `microsoft corporation` 且 `Model` 大写含 `VIRTUAL`（Hyper-V），或 `Manufacturer` 含 `vmware`，或 `Model` 等于 `VirtualBox`，命中即判定虚拟机。
  - `DetectDebugger()`：`NativeMethods.CheckRemoteDebuggerPresent(Process.GetCurrentProcess().Handle, ref flag)`，被调试时返回非零标记；比 `IsDebuggerPresent` 稍隐蔽。
  - `DetectSandboxie()`：`GetModuleHandle("SbieDll.dll") != 0`。Sandboxie 会把 `SbieDll.dll` 注入沙盘内进程，模块存在即说明运行在沙盘。
  - `IsSmallDisk()`：`new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory)).TotalSize <= 61000000000L`（约 57GB）。分析虚拟机通常给系统盘分较小容量，而真实办公机磁盘更大；注意这是**系统盘容量**判断，不是文章正文所写的“内存大小”。
  - `IsXP()`：`new ComputerInfo().OSFullName.ToLower().Contains("xp")`，Windows XP 环境不属于真实目标用户群。
- **为什么用 OR 组合**：单项检测都有误报/漏报（真实用户也可能用 Hyper-V、磁盘小、主机名异常），但任一项命中就退出可以把“分析环境”的命中率最大化；对攻击者而言误杀少量真实主机可以接受。

## 触发条件

- 样本为 .NET 程序集，运行在 Windows，且能调用 WMI（`System.Management`）与 P/Invoke（`CheckRemoteDebuggerPresent`、`GetModuleHandle`）。
- 门禁在安装/C2 之前执行，且未被分析者 patch 或 hook。
- 运行环境至少命中五项之一：虚拟机（WMI 型号/厂商特征）、附加调试器、Sandboxie 沙盘、系统盘 ≤ ~57GB、Windows XP。
- 目标机器可执行 `Environment.FailFast`（标准 .NET 环境均可）。

## 利用步骤

对分析者/红队复现而言，复现与绕过这道门禁的步骤：

1. 在 dnSpy 中定位 `Anti_Analysis.RunAntiAnalysis`，确认五项检查与 `Environment.FailFast` 的调用点。
2. 若要动态跑通样本：使用非 VM 特征的硬件/云主机（或改 WMI 返回值）、系统盘大于 57GB、避免 Sandboxie；不要在启动时附加调试器，或 hook `CheckRemoteDebuggerPresent` 使其恒返回 false。
3. 也可以直接在 `RunAntiAnalysis` 入口下断点后修改指令/返回值（patch 掉 `if` 分支或把 `FailFast` 替换为 `nop`），再继续执行到安装与 C2 阶段。
4. 验证：观察样本是否继续执行自我复制与计划任务创建；若进程在 WMI 查询后立刻消失且没有后续行为，通常就是门禁命中。

## PoC

门禁逻辑（与反编译代码等价的最小形式）：

```csharp
if (DetectManufacturer() || DetectDebugger() || DetectSandboxie()
    || IsSmallDisk() || IsXP())
{
    Environment.FailFast(null);   // 立即终止，绕过 catch/finally
}

static bool DetectManufacturer() {
    // WMI: Select * from Win32_ComputerSystem
    // Manufacturer=="microsoft corporation" && Model 含 "VIRTUAL"
    // 或 Manufacturer 含 "vmware" 或 Model=="VirtualBox"
}
static bool DetectDebugger() {
    bool flag = false;
    CheckRemoteDebuggerPresent(Process.GetCurrentProcess().Handle, ref flag);
    return flag;
}
static bool DetectSandboxie() { return GetModuleHandle("SbieDll.dll") != IntPtr.Zero; }
static bool IsSmallDisk() {
    return new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory)).TotalSize <= 61000000000L;
}
static bool IsXP() { return new ComputerInfo().OSFullName.ToLower().Contains("xp"); }
```

## 变体与关联

- **变体**：把 `Environment.FailFast` 换成 `Environment.Exit`/死循环/弹错窗；检测项可增减（CPU 核数、内存、主机名、语言区域等）。同类门禁在不同家族中只是检查集合不同。
- **关联**：WMI 虚拟机指纹的其他实现见 [[code-analysis-reverse-anti-debug-python-loader-multi-hypervisor-vm-detection]]、[[code-analysis-reverse-anti-debug-silverfox-installer-vm-detection]]；沙箱/调试器组合见 [[code-analysis-reverse-anti-debug-sandbox-environment-checks]]、[[code-analysis-reverse-anti-debug-defender-emulator-sandbox-checks]]；关键进程防杀（本样本另用 `RtlSetProcessIsCritical`）见 [[code-analysis-reverse-anti-debug-critical-process-window-title-av-detection]]；AsyncRAT 配置与 C2 离线提取见 [[code-analysis-reverse-windows-asyncrat-family-config-pbkdf2-salt-decrypt]]。
- **边界**：WMI 在部分精简系统/服务账户下不可用，检查可能抛异常被 catch 后返回 false；`ComputerInfo` 只对 .NET Framework 可见；Sandboxie 之外的沙箱没有 `SbieDll.dll`，此项不命中不代表不是分析环境。文章正文把 `TotalSize` 说成内存，实际为系统盘容量，以代码为准。

## 检测与防御

- **行为检测**：监控进程启动早期“WMI `Win32_ComputerSystem` 查询 → `CheckRemoteDebuggerPresent` → `GetModuleHandle("SbieDll.dll")` → `Environment.FailFast`”的序列；`FailFast` 会产生 Windows 错误报告事件，可作为告警点。
- **分析环境加固**：使用硬件直通/去 VM 特征的虚拟机、系统盘大于阈值、避免在样本启动阶段附加调试器；必要时 hook 上述 API 返回“正常”值。
- **样本处置**：命中门禁前已解密的配置（C2、互斥体、证书）仍可从静态数据/内存提取；结合 AsyncRAT 家族特征做同源聚类，不要因为样本“跑不起来”就判定无危害。
