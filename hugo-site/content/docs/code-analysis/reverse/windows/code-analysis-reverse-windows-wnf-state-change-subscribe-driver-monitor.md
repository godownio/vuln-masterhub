---
id: code-analysis-reverse-windows-wnf-state-change-subscribe-driver-monitor
title: Windows WNF 状态变更内核订阅：驱动 ExSubscribeWnfStateChange 订阅 WNF_AUDC_CAPTURE（麦克风采集）/WNF_SHEL_DESKTOP_APPLICATION_STARTED（桌面应用启动），回调 ExQueryWnfStateData 两次调用取 PID 与应用名
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: windows-wnf-state-change-subscribe-driver-monitoring
tags:
- windows
- kernel-driver
- wnf
- notification
- callback
- monitoring
- microphone
- edr
- reverse
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1408
  verified_at: '2026-12-20T06:13:03+08:00'
  notes: 已对照原文与 WinDbg 截图核对：ExSubscribeWnfStateChange/ExQueryWnfStateData/ExUnsubscribeWnfStateChange 原型与两次查询、PagedPool 分配、卸载必须注销否则蓝屏、Win10 Pro 16299 Test Mode 下 WNF_SHEL_DESKTOP_APPLICATION_STARTED 输出 Called app 路径均一致；原文无声卡环境未触发 WNF_AUDC_CAPTURE，卡内已注明该边界；未在本地复现驱动。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-wnf-state-change-subscribe-driver-monitor/
draft: false
kb_aliases:
- WNF 订阅
- ExSubscribeWnfStateChange
- ExQueryWnfStateData
- ExUnsubscribeWnfStateChange
- WNF_SUBSCRIPTION
- WNF_AUDC_CAPTURE
- WNF_SHEL_DESKTOP_APPLICATION_STARTED
- WNF_CAPTURE_STREAM_EVENT_HEADER
- 麦克风使用通知
- 内核 WNF 监控
---

## 一句话结论

内核驱动可调用「导出但未文档化」的 `ExSubscribeWnfStateChange` 订阅 WNF 状态名（如 `WNF_AUDC_CAPTURE = 0x2821B2CA3BC4075`：报告当前正在采集音频的应用数量与 PID，返回 `WNF_CAPTURE_STREAM_EVENT_HEADER`；或 `WNF_SHEL_DESKTOP_APPLICATION_STARTED`：桌面应用启动时通知并给出应用名/路径）。事件触发时内核回调被调用，回调里用 `ExQueryWnfStateData` 两次调用（先传 NULL 拿 `STATUS_BUFFER_TOO_SMALL` 与所需大小，再分配池内存读取）取数据；驱动卸载前必须先调 `ExUnsubscribeWnfStateChange` 注销订阅，否则卸载即蓝屏。

## 原理

- **WNF 是什么**：Windows 通知功能（WNF）是内核中分发通知的组件，用户态与内核态都可调用其导出（但未文档化）的 API：发布者更新某状态名对应的状态数据并触发事件，订阅者按 StateName 订阅、在状态变化时收到回调与数据。状态名可实例化到单进程、Silo（Windows 容器）或整机。
- **内存结构（简化）**：`WNF_CONTEXT_HEADER { CSHORT NodeTypeCode; CSHORT NodeByteSize; }`；节点码 `WNF_SCOPE_MAP=0x901`、`WNF_SCOPE_INSTANCE=0x902`、`WNF_NAME_INSTANCE=0x903`、`WNF_STATE_DATA=0x904`、`WNF_SUBSCRIPTION=0x905`、`WNF_PROCESS_CONTEXT=0x906`。`WNF_NAME_INSTANCE` 代表某状态名的一个实例，挂在 `WNF_SCOPE_INSTANCE` 下的二叉树里；`WNF_SCOPE_INSTANCE` 按 DataScope 类型挂在 `WNF_SCOPE_MAP` 的链表中；`WNF_NAME_INSTANCE` 直接持有 `WNF_STATE_DATA` 指针（数据、DataSize、ChangeStamp 等）；`WNF_SUBSCRIPTION` 是订阅对象，加入所属 `WNF_NAME_INSTANCE` 的链表，低级 API 下回调就存在订阅对象里；`WNF_PROCESS_CONTEXT` 跟踪某订阅进程的全部相关结构（含 KEVENT），可由 `EPROCESS` 或 `nt!ExpWnfProcessesListHead` 双向链表找到。
- **`ExSubscribeWnfStateChange` 调用链**：`ExSubscribeWnfStateChange` → `ExpWnfSubscribeWnfStateChange` → `ExpCaptureWnfStateName`（用 `WNF_XOR_KEY=0x41C64E6DA3BC0074` 解码明文状态名位域）→ `ExpWnfResolveScopeInstance`（取服务器 Silo 全局或 `nt!PspHostSiloGlobals`，找到/创建对应 `WNF_SCOPE_INSTANCE` 并挂入 `WNF_SCOPE_MAP`）→ `ExpWnfLookupNameInstance`（在作用域实例的二叉树里找 `WNF_NAME_INSTANCE`，没有则 `ExpWnfCreateNameInstance`）→ `ExpWnfSubscribeNameInstance`（创建订阅对象）→ `ExpWnfNotifySubscription`（把订阅放进待处理队列并触发通知）。
- **`ExQueryWnfStateData` 取数据**：内部 `ExpWnfAcquireSubscriptionNameInstance` 由订阅拿到 `WNF_NAME_INSTANCE`，`ExpWnfReadStateData` 读其 `WNF_STATE_DATA` 并尝试拷贝到输出缓冲区；缓冲区太小则只在 `OutputBufferSize` 写回所需大小并返回 `STATUS_BUFFER_TOO_SMALL`。因此标准用法是「第一次传 NULL 探大小，第二次按大小分配再读」。
- **为什么可行**：这几个函数由 `ntoskrnl` 导出（只是不在公开头文件中），`ntoskrnl.lib` 带导入库桩，手工声明原型即可像普通内核 API 一样链接调用，无需 `MmGetSystemRoutineAddress` 或特征码；订阅走微软自己的通知机制，不改内核代码、不注册常规回调链表，且事件驱动无需轮询。
- **数据语义**：`WNF_AUDC_CAPTURE`（0x2821B2CA3BC4075，来自 DLL 已知名称表）描述为报告当前采集音频的全部应用数量与 PID（返回 `WNF_CAPTURE_STREAM_EVENT_HEADER`）；`WNF_SHEL_DESKTOP_APPLICATION_STARTED` 在桌面应用启动时发出通知，数据为启动的应用名/路径（原文实测打印 `## Called app: e:\cmd.exe` 等）。
- **卸载陷阱**：订阅对象挂在 `WNF_NAME_INSTANCE` 的链表上、回调指针保存在订阅里；直接卸载驱动会让内核后续通知引用已卸载的回调 → 蓝屏。必须在 `DriverUnload` 调 `ExUnsubscribeWnfStateChange(g_WnfSubscription)`（订阅句柄存全局变量）。
- **持久化状态**：状态名带 `IsPermanent` 位时状态数据与 ChangeStamp 通过辅助存储跨重启保留（原文只作背景说明，未用于本练习）。

## 触发条件

- 能在目标 Windows 上加载并运行内核驱动（测试签名模式、已签名驱动、BYOVD 入口或内核调试环境）。
- 目标系统导出 WNF 内核 API（原文测试环境为 Windows 10 Pro Build 16299 Test Mode；`ExSubscribeWnfStateChange`/`ExQueryWnfStateData`/`ExUnsubscribeWnfStateChange` 为 ntoskrnl 导出、头文件未定义，需自行声明）。
- 已拿到要订阅的状态名数值（`WNF_AUDC_CAPTURE = 0x2821B2CA3BC4075`，或从 `contentDeliveryManager_Utilities.dll`/`perf_nt_c.dll` 已知名称表选出的其他事件）。
- 目标事件真实发生：有应用真正开启麦克风采集音频（`WNF_AUDC_CAPTURE`），或有桌面应用启动（`WNF_SHEL_DESKTOP_APPLICATION_STARTED`）；无声卡/无音频设备的虚拟机不会产生麦克风事件（原文测试环境即因此未观测到该事件）。
- 驱动按正确原型声明调用（原文用 `WNF_STATE_NAME { ULONG64 Data; }` 传 `stateName.Data = 0x2821B2CA3BC4075`，DeliveryOption 传 `0x1`）。

## 利用步骤

1. **选状态名**：按 [[code-analysis-reverse-windows-wnf-state-name-decode-dll-table-locate]] 在 DLL 已知名称表中按描述挑事件，或直接用 `WNF_AUDC_CAPTURE = 0x2821B2CA3BC4075`；验证驱动链路时可先用 `WNF_SHEL_DESKTOP_APPLICATION_STARTED`。
2. **声明原型**：手工声明 `ExSubscribeWnfStateChange`、`ExQueryWnfStateData`、`ExUnsubscribeWnfStateChange`（未文档化导出，`ntoskrnl.lib` 有导入桩）；准备全局 `PWNF_SUBSCRIPTION g_WnfSubscription`。
3. **DriverEntry 订阅**：填 `WNF_STATE_NAME stateName; stateName.Data = 0x2821B2CA3BC4075;` 后调用 `ExSubscribeWnfStateChange(&g_WnfSubscription, &stateName, 0x1, NULL, &notifCallback, NULL)`，成功时打印返回的订阅指针。
4. **写回调**：`notifCallback(Subscription, StateName, SubscribedEventSet, ChangeStamp, TypeId, CallbackContext)` 内先 `ExQueryWnfStateData(Subscription, &changeStamp, NULL, &bufferSize)`，确认返回 `STATUS_BUFFER_TOO_SMALL` 拿到所需大小；`ExAllocatePoolWithTag(PagedPool, bufferSize, 'LULZ')` 分配后再次 `ExQueryWnfStateData(Subscription, &changeStamp, pStateData, &bufferSize)` 读取数据，解析/打印，结束 `ExFreePoolWithTag`。
5. **卸载清理**：`DriverUnload` 里调 `ExUnsubscribeWnfStateChange(g_WnfSubscription)` 再返回；不注销就卸载会蓝屏。
6. **验证**：加载驱动（`sc create`/`sc start` 或内核调试加载），触发目标行为——桌面应用启动（`WNF_SHEL_DESKTOP_APPLICATION_STARTED` 打印 `## Called app: ...`）或用带麦克风的机器开录音/通话（`WNF_AUDC_CAPTURE`）；可在 WinDbg 的 `WnfDrv!CallExSubscribeWnfStateChange+0x3d` 下断观察订阅返回值，`kd> g` 放行后看 `DbgPrint` 输出。
7. **收尾**：卸载驱动并删除服务，核对无残留订阅。

## PoC

```c
#include <ntifs.h>

typedef struct _WNF_STATE_NAME { ULONGLONG Data; } WNF_STATE_NAME, *PWNF_STATE_NAME;
typedef struct _WNF_SUBSCRIPTION *PWNF_SUBSCRIPTION;
typedef ULONG WNF_CHANGE_STAMP;

/* ntoskrnl 导出但未文档化，手工声明（ntoskrnl.lib 有导入桩） */
NTSTATUS ExSubscribeWnfStateChange(PWNF_SUBSCRIPTION *Subscription,
                                   PWNF_STATE_NAME StateName,
                                   ULONG DeliveryOption,
                                   WNF_CHANGE_STAMP CurrentChangeStamp,
                                   PVOID Callback, PVOID CallbackContext);
NTSTATUS ExQueryWnfStateData(PWNF_SUBSCRIPTION Subscription,
                             WNF_CHANGE_STAMP *ChangeStamp,
                             PVOID OutputBuffer, PULONG OutputBufferSize);
PVOID ExUnsubscribeWnfStateChange(PWNF_SUBSCRIPTION Subscription);

static PWNF_SUBSCRIPTION g_WnfSubscription = NULL;

NTSTATUS notifCallback(PWNF_SUBSCRIPTION Subscription, PWNF_STATE_NAME StateName,
                       ULONG SubscribedEventSet, WNF_CHANGE_STAMP ChangeStamp,
                       PVOID TypeId, PVOID CallbackContext)
{
    NTSTATUS status;
    ULONG bufferSize = 0;
    PVOID pStateData = NULL;
    WNF_CHANGE_STAMP changeStamp = 0;

    status = ExQueryWnfStateData(Subscription, &changeStamp, NULL, &bufferSize);
    if (status != STATUS_BUFFER_TOO_SMALL) return status;

    pStateData = ExAllocatePoolWithTag(PagedPool, bufferSize, 'LULZ');
    if (!pStateData) return STATUS_UNSUCCESSFUL;

    status = ExQueryWnfStateData(Subscription, &changeStamp, pStateData, &bufferSize);
    if (NT_SUCCESS(status))
        DbgPrint("## Data: %p (%lu bytes)\n", pStateData, bufferSize);

    ExFreePoolWithTag(pStateData, 'LULZ');
    return status;
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    ExUnsubscribeWnfStateChange(g_WnfSubscription);   /* 漏掉这步 -> 卸载即蓝屏 */
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    WNF_STATE_NAME stateName;
    NTSTATUS status;

    stateName.Data = 0x2821B2CA3BC4075ULL;             /* WNF_AUDC_CAPTURE */
    status = ExSubscribeWnfStateChange(&g_WnfSubscription, &stateName, 0x1,
                                       NULL, &notifCallback, NULL);
    if (!NT_SUCCESS(status)) return status;
    DbgPrint("Subscription address: %p\n", g_WnfSubscription);

    DriverObject->DriverUnload = DriverUnload;
    return STATUS_SUCCESS;
}
```

原文的 `notifCallback` 即两次调用 `ExQueryWnfStateData`（先 NULL 取大小，再分配 `PagedPool` 缓冲区读取并 `ExFreePoolWithTag` 释放）；`WNF_AUDC_CAPTURE` 的数据为 `WNF_CAPTURE_STREAM_EVENT_HEADER`，`WNF_SHEL_DESKTOP_APPLICATION_STARTED` 实测输出为 `## Called app: <应用路径>`（如 `e:\cmd.exe`、`e:\mspaint.exe`）。

## 变体与关联

- **换事件**：改 `stateName.Data` 即可订阅其他已知状态名（从 DLL 已知名称表按描述挑选），如地理位置服务启动 `WNF_SEB_GEOLOCATION`、OEM/移动运营商自定义通知等；`WNF_SHEL_DESKTOP_APPLICATION_STARTED` 适合验证链路，`WNF_AUDC_CAPTURE` 是麦克风采集监控。
- **攻防两用**：恶意驱动可用它监听麦克风/应用行为，安全软件也可用同一通知做感知；原文定位为内核 Rootkit 方向训练中的逆向与 API 使用练习。
- **关联**：[[code-analysis-reverse-windows-wnf-state-name-decode-dll-table-locate]]（状态名 XOR 解码与 DLL 已知名称表定位，本卡前置）；[[binary-pwn-kernel-windows-wnf-paged-pool-spray-hole-digging]]（用户态 `NtCreateWnfStateName/NtUpdateWnfStateData` 的 WNF 分页池喷射）；[[binary-pwn-kernel-cve-2021-31956-ntfs-ea-underflow-wnf-token-steal]]（WNF_STATE_DATA 作为池喷对象）；[[code-analysis-reverse-windows-load-image-notify-callback]]、[[code-analysis-reverse-windows-process-notify-callback-analysis]]（其他内核通知/回调监控面）。
- **边界**：原文测试环境（无声卡虚拟机）未触发 `WNF_AUDC_CAPTURE`，只用 `WNF_SHEL_DESKTOP_APPLICATION_STARTED` 验证了订阅/回调/两次查询的整条 API 路径；`WNF_CAPTURE_STREAM_EVENT_HEADER` 的字段布局原文未给出，取 PID 需按目标版本自行确认；订阅依赖驱动加载能力。

## 检测与防御

- **驱动加载管控**：开启驱动签名强制、Secure Boot、HVCI，限制测试签名/未签名驱动加载，维护易受攻击驱动黑名单（BYOVD）；审计内核 Rootkit/未知驱动的服务注册。
- **内核侧核查**：WNF 订阅对象为 `WNF_SUBSCRIPTION`（节点码 0x905），可经 `WNF_NAME_INSTANCE`（0x903）链表或 `WNF_PROCESS_CONTEXT`（0x906，由 `EPROCESS` 或 `nt!ExpWnfProcessesListHead` 找到）枚举；调试时核对回调地址是否落在未签名/非安全厂商模块。
- **行为告警**：非白名单驱动调用 `ExSubscribeWnfStateChange` 订阅敏感状态名（`WNF_AUDC_CAPTURE`/`WNF_SHEL_DESKTOP_APPLICATION_STARTED` 等）；与驱动加载时间、麦克风使用指示关联分析。
- **系统侧**：Windows 自身在应用访问麦克风时显示隐私指示（用户可见），可作旁路佐证；系统升级/补丁可能改变 WNF 行为与结构偏移，需按版本适配。
- **边界**：WNF 通知是合法内核机制，监控类安全软件与恶意驱动都会用；判定恶意需看驱动来源（签名/路径）、订阅了哪些事件以及数据如何使用。
