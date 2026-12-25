---
id: code-analysis-reverse-anti-debug-ntqueryinformationprocess-family-mhook-processbasicinformation
title: NtQueryInformationProcess 的 ProcessBasicInformation(0x00) 父进程名检测 + Mhook 绕过：InheritedFromUniqueProcessId 经 Toolhelp32 查父进程名等于 devenv.exe 判调试；注入 DLL 钩 NtQueryInformationProcess 把 ProcessDebugPort 结果写 0（附 CheckRemoteDebuggerPresent 内部走 class 7 的反汇编）
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: ntqueryinformationprocess-processbasicinformation-parent-name-mhook-bypass
tags:
- windows
- anti-debug
- ntdll
- ntqueryinformationprocess
- processbasicinformation
- inheritedfromuniqueprocessid
- mhook
- checkremotedebuggerpresent
- reverse-engineering
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:42:53+08:00'
  notes: 已对照原文全文（无图）核对：CheckRemoteDebuggerPresent 内部 NtQueryInformationProcess(class=7) 反汇编、ProcessDebugPort 0x7/0x1E/0x1F/ProcessBasicInformation 0x00、InheritedFromUniqueProcessId→Toolhelp32 父进程名 devenv.exe、绕过值篡改与 mhook 钩 NtQueryInformationProcess 将 DebugPort 写 0，均与原文一致；与既有卡 ntquery-debug-info-argument-patch 非同链，dedup_review 成立。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-ntqueryinformationprocess-family-mhook-processbasicinformation/
draft: false
kb_aliases:
- ProcessBasicInformation 0x00 反调试
- InheritedFromUniqueProcessId 父进程名
- devenv.exe 父进程检测
- CheckRemoteDebuggerPresent 内部实现
- NtQueryInformationProcess mhook 绕过
- ProcessDebugPort 写 0
- mhook 注入绕过反调试
---

## 一句话结论

`CheckRemoteDebuggerPresent` 只是 `NtQueryInformationProcess(ProcessInformationClass=ProcessDebugPort=0x7)` 的封装（反汇编可见其 push 7 后 call `NtQueryInformationProcess`）；除 0x7/0x1E/0x1F 之外，`NtQueryInformationProcess` 还可传 `ProcessBasicInformation(0x00)` 取 `PROCESS_BASIC_INFORMATION.InheritedFromUniqueProcessId`（父进程 PID），再用 Toolhelp32 快照按 PID 查父进程名、等于 `devenv.exe`（Visual Studio 调试宿主）即判调试。绕过：ProcessDebugObjectHandle 置 0、ProcessDebugFlags 置 1、`InheritedFromUniqueProcessId` 改别的 PID；或用 Mhook 注入 DLL 钩住 `NtQueryInformationProcess`，调原函数后对 `ProcessDebugPort` 类把输出写 0。

## 原理

- **CheckRemoteDebuggerPresent 内部**：反汇编 `kernelbase!CheckRemoteDebuggerPresent` 可见 `push 0; push 4; lea eax,[ebp-4]; push eax; push 7; push [ebp+8]; call [KERNELBASE!_imp__NtQueryInformationProcess]`——第 2 个参数（信息类）是 7（ProcessDebugPort），第 3 个参数是接收 BOOL 的缓冲区。它检查进程是否正被另一个并行进程调试。
- **ProcessDebugPort（0x7）**：被调试时返回非 0 调试端口（常见 -1/全 F），未调试为 0；用户态可直接 `LoadLibrary("ntdll.dll")+GetProcAddress("NtQueryInformationProcess")` 调，status==0 且输出非 0 即判调试。
- **同 API 的其它信息类**：`ProcessDebugObjectHandle (0x1E)` 被调试时返回非 NULL 调试对象句柄；`ProcessDebugFlags (0x1F)` 返回 `EPROCESS.NoDebugInherit` 位的反转值（未调试非 0/被调试为 0）。（0x7/0x1E/0x1F 的完整家族见关联卡 [[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]]。）
- **ProcessBasicInformation（0x00）父进程名检测**：调用后返回 `PROCESS_BASIC_INFORMATION`（含 `InheritedFromUniqueProcessId` 父 PID）。样本 `GetProcessNameById(pid)` 用 `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` + `Process32First/Process32Next` 按 PID 匹配 `PROCESSENTRY32.szExeFile` 取父进程名；若父进程名是 `devenv.exe` 即判调试退出。其依据是调试器作为父进程拉起被调试进程（VS 调试宿主 devenv.exe / 其它调试器）。
- **绕过（值篡改）**：ProcessDebugObjectHandle 置 0；ProcessDebugFlags 置 1；ProcessBasicInformation 的 `InheritedFromUniqueProcessId` 改成别的进程 ID（或直接改父进程名比较结果）。
- **绕过（Mhook 进程内挂钩）**：把 DLL 注入被调试进程，DllMain 里 `DisableThreadLibraryCalls` 后 `CreateThread(SetupHook)` + `Sleep(20)` 安装钩子；`SetupHook` 用 `Mhook_SetHook(&g_origNtQueryInformationProcess, HookNtQueryInformationProcess)` 钩住 ntdll 的 `NtQueryInformationProcess`。钩子先调原函数，若 `status==0 && ProcessInformationClass==ProcessDebugPort` 则 `*((PDWORD_PTR)ProcessInformation) = 0`；DLL_PROCESS_DETACH 时 `Mhook_Unhook`。
- **为什么成立**：这些检测都依赖 ntdll 用户态导出的返回值；在用户态拦截 API 改参数/返回值（或改输出缓冲区）即可让样本读到“未调试”的值。

## 触发条件

- 目标 Windows PE 在启动/主逻辑调用 `CheckRemoteDebuggerPresent` 或 `NtQueryInformationProcess` 查询 0x7/0x1E/0x1F/0x00，或用 `InheritedFromUniqueProcessId` 比对父进程名 devenv.exe；
- 分析者能拦截 ntdll 导出（调试器断点改参数/返回值，或注入 DLL + Mhook）；
- 样本未做多处交叉校验，未直接用系统调用号（SSN）绕开 ntdll。

## 利用步骤

1. 在 IDA/x64dbg 搜 `CheckRemoteDebuggerPresent`、`NtQueryInformationProcess` 的导入/调用；看调用处第二个参数是 0x7/0x1E/0x1F/0x00 哪一类；对 0x00 分支顺藤摸瓜看是否用 `InheritedFromUniqueProcessId` 查父进程名。
2. 调试器绕过：在 `NtQueryInformationProcess` 返回后按类把输出改成未调试值（DebugPort=0、DebugObjectHandle=0、DebugFlags=1）；ProcessBasicInformation 分支改 `InheritedFromUniqueProcessId` 或父进程名结果；或改后续比较/跳转。
3. Mhook 内联绕过：写 DLL 钩 `NtQueryInformationProcess`，钩子调原函数后对 `ProcessDebugPort` 类把 `*ProcessInformation = 0`；DllMain 安装钩子（见 PoC），注入被调试进程。
4. 继续运行确认不再触发退出/弹窗。

## PoC

```c
// 父进程名检测（ProcessBasicInformation -> InheritedFromUniqueProcessId -> devenv.exe）
NtQueryInformationProcess(GetCurrentProcess(), ProcessBasicInformation,
                          &pbi, sizeof(PROCESS_BASIC_INFORMATION), NULL);
std::wstring name = GetProcessNameById((DWORD)pbi.InheritedFromUniqueProcessId); // Toolhelp32 快照
if (L"devenv.exe" == name) { /* debugger detected */ exit(-1); }
```

```c
// 绕过：Mhook 钩 NtQueryInformationProcess，DebugPort 类结果写 0
NTSTATUS NTAPI HookNtQueryInformationProcess(HANDLE h, UINT cls, PVOID info,
                                             ULONG len, PULONG retLen) {
    NTSTATUS st = g_origNtQueryInformationProcess(h, cls, info, len, retLen);
    if (st == 0 && cls == ProcessDebugPort) *((PDWORD_PTR)info) = 0;
    return st;
}
// DllMain(DLL_PROCESS_ATTACH): DisableThreadLibraryCalls();
//   CreateThread(NULL, NULL, SetupHook, NULL, NULL, NULL); Sleep(20);
// SetupHook: Mhook_SetHook(&g_origNtQueryInformationProcess, HookNtQueryInformationProcess);
```

## 变体与关联

- **变体**：`IsDebuggerPresent`（PEB.BeingDebugged）、`NtQuerySystemInformation(SystemKernelDebuggerInformation)`、`NtQueryObject`、`ZwSetInformationThread(ThreadHideFromDebugger)`；绕过可用改参数/改返回值/条件断点改 ZF/hook ntdll 导出/内核隐藏。
- **关联**：[[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]]（同族 0x7/0x1E/0x1F 与参数篡改绕过的既有卡，对比见 dedup review）、[[code-analysis-reverse-anti-debug-windows-sandbox-fingerprint-parent-check]]（父进程 explorer.exe 等指纹组合）、[[code-analysis-reverse-anti-debug-parent-process-terminate]]（靠父进程 PID 杀调试器）、[[code-analysis-reverse-anti-debug-debugger-process-window-detect-rename-bypass]]（枚举进程名比对 OLLYDBG.EXE）、[[code-analysis-reverse-anti-debug-peb-fields-patch]]（PEB.BeingDebugged）。
- **边界**：样本直接发系统调用（SSN）或内核驱动验证调试状态时，用户态 hook/参数篡改失效；需内核调试或驱动 patch。

## 检测与防御

- **检测**：样本调用 `CheckRemoteDebuggerPresent`/`NtQueryInformationProcess`（0x7/0x1E/0x1F/0x00）、比对父进程名 devenv.exe、`ntdll` 代码段被 hook/patch（Mhook 会改 ntdll 代码）。
- **防御（反反调试）**：交叉验证多个 API/PEB/父进程信号、扫描 ntdll 完整性、直接系统调用；分析侧优先脚本化改返回值、避免在 ntdll 留 patch 痕迹。
