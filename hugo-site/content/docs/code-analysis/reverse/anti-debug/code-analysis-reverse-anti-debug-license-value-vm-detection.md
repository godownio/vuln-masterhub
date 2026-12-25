---
id: code-analysis-reverse-anti-debug-license-value-vm-detection
title: 查询 Kernel-VMDetection-Private 许可值识别虚拟机：ZwQueryLicenseValue 成功且值为 0 即判定 VM
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: license-value-kernel-vmdetection-private
tags:
- anti-debug
- anti-vm
- sandbox-detection
- windows
- ntdll
- license-value
- vm-detection
- evasion
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1124
  verified_at: '2026-12-13T06:23:38+08:00'
  notes: 已对照原文与图06/07核对：RtlInitUnicodeString 加载 Kernel-VMDetection-Private 后 ZwQueryLicenseValue，NT_SUCCESS 时 return !Result，成交则判 VM；图06为带外带(beeceptor /?1)的测试版代码、图07为外带日志，原文注明适用微步且Hyper-V不适用。原文文字称该值在vm中不存在与代码语义有出入，已把卡内语义段改为按原文代码表述并注明出入。无比赛名，未设版本。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-license-value-vm-detection/
draft: false
kb_aliases:
- NtQueryLicenseValue 反虚拟机
- Kernel-VMDetection-Private
- 许可值 VM 检测
- ZwQueryLicenseValue 沙箱检测
- Windows 许可子系统指纹
---

## 一句话结论

ntdll 的 `ZwQueryLicenseValue`（`NtQueryLicenseValue`）可以查询 Windows 许可子系统中的 `Kernel-VMDetection-Private` 值：查询成功且返回值为 0 时判定当前环境是虚拟机（代码为 `return !Result`），查询失败则按物理机处理；该检查不经过 WMI/固件表/注册表硬件键，原文实测对微步云沙箱命中（外带日志回报 `?1`），并注明 Hyper-V 环境不存在该值、不适用。

## 原理

- **许可值接口**：Windows 把一部分系统属性以 license value 形式暴露，`ZwQueryLicenseValue(UNICODE_STRING* ValueName, ULONG* Type, PVOID Data, ULONG DataSize, ULONG* ResultDataSize)` 从 ntdll 导出。先 `RtlInitUnicodeString(&name, L"Kernel-VMDetection-Private")`，再以 `ULONG` 缓冲区接收结果。
- **语义（按原文代码）**：`Kernel-VMDetection-Private` 是内核暴露的 VM 检测私有许可值；原文代码以 `NT_SUCCESS(Status) && Result == 0` 判定为 VM（`return !Result`），查询失败按非 VM 处理。原文文字另称该值“在 vm 中是不存在的、Hyper-V 不适用”，与判定逻辑的表述存在出入，具体平台语义需在目标环境实测校准（本卡置信度按 medium）。
- **为什么不走常规指纹**：该值来自许可/激活子系统，不触发 WMI 的 COM 遥测，也不读写硬件注册表键，与固件表、CPUID 等采集路径相互独立，可与其它指纹组合成多层环境门。
- **适用性**：原文注明 Hyper-V 环境不存在该值、检测不适用；微步沙箱实测命中（样本外带请求为 `/?1`），说明部分云沙箱内核会暴露该许可值。因此该手法依赖具体虚拟化实现，属于“低成本试探 + 组合判定”的一路指纹。
- **边界**：`GetProcAddress` 不到 `ZwQueryLicenseValue` 或调用返回失败时只能判为非 VM（漏判）；不同 Windows 版本/虚拟化平台的许可值行为不同，单凭该项误判率高，通常与 SMBIOS、CPUID、进程/服务等组合使用。

## 触发条件

- 目标为 Windows，ntdll 导出 `ZwQueryLicenseValue`/`NtQueryLicenseValue` 与 `RtlInitUnicodeString` 可用。
- 运行环境的许可子系统暴露 `Kernel-VMDetection-Private`（原文：VMware 类/部分沙箱可命中；Hyper-V 不适用）。
- 检测位于恶意行为或载荷释放之前，命中后走退出/伪装分支。

## 利用步骤

1. `LoadLibraryA("ntdll.dll")` + `GetProcAddress` 取 `RtlInitUnicodeString`、`ZwQueryLicenseValue`，任一为空则跳过该检查。
2. 用 `RtlInitUnicodeString` 初始化 `L"Kernel-VMDetection-Private"`。
3. 调用 `ZwQueryLicenseValue(&name, NULL, &result, sizeof(result), &retLen)`，`result` 初始化为非 0 便于区分。
4. `NT_SUCCESS(status) && result == 0` 判为 VM；否则判为物理机。
5. 原文用外带请求把判定结果编码进 URL（如 `?1`/`?0`）在云沙箱验证命中情况；排查误判时可对物理机与各沙箱分别记录返回值。

## PoC

```c
typedef NTSTATUS (NTAPI* pZwQueryLicenseValue)(PUNICODE_STRING, ULONG*, PVOID, ULONG, ULONG*);
HMODULE ntdll = LoadLibraryA("ntdll.dll");
pRtlInitUnicodeString init = (pRtlInitUnicodeString)GetProcAddress(ntdll, "RtlInitUnicodeString");
pZwQueryLicenseValue query = (pZwQueryLicenseValue)GetProcAddress(ntdll, "ZwQueryLicenseValue");
if (!init || !query) return FALSE;              /* 不支持 -> 按物理机处理 */

UNICODE_STRING name;
init(&name, L"Kernel-VMDetection-Private");
ULONG result = 1, retLen = 0;
NTSTATUS st = query(&name, NULL, &result, sizeof(result), &retLen);
return NT_SUCCESS(st) && result == 0;           /* 成功且为 0 -> VM */
```

## 变体与关联

- 与 [[code-analysis-reverse-anti-debug-smbios-firmware-table-vm-identification]]（固件表）、[[code-analysis-reverse-anti-debug-cpuid-hypervisor-bit-intel-model-gate]]（CPUID hypervisor 位）并列，构成“许可子系统/固件/指令级”三条独立虚拟化指纹。
- 许可值名称可替换为其它 `Kernel-*`/`Security-*` 许可项做环境与授权探测；调用方式相同。
- 边界：Hyper-V 不适用；`GetProcAddress` 失败或权限受限时无法判断；单项误判率高，应与多路指纹组合。

## 检测与防御

- **检测**：监控 ntdll `ZwQueryLicenseValue` 调用（尤其许可名包含 `VMDetection`）、随后字符串比较与网络外带；该 API 在普通业务中极少使用，调用本身即可疑。
- **分析环境**：在沙箱内核中统一该许可值的返回行为，或 hook `ZwQueryLicenseValue` 屏蔽 `Kernel-VMDetection-Private`；对该 API 调用记录调用栈与许可名。
- **代码审计**：搜索 `RtlInitUnicodeString` 后紧跟 `QueryLicenseValue` 且许可名含 VM 字样的模式，作为反分析样本的识别特征。
