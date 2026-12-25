---
id: code-analysis-reverse-anti-debug-processdebugobjecthandle-returnlength-double-check
title: ProcessDebugObjectHandle 带 ReturnLength 二次查询反 Hook：第一次 STATUS_PORT_NOT_SET 且句柄 0 通过后，再传 &retLen 查一遍并校验 retLen==sizeof(ULONG_PTR)，防 Hook 假返回 STATUS_PORT_NOT_SET
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: processdebugobjecthandle-returnlength-double-check
tags:
- windows
- anti-debug
- ntqueryinformationprocess
- processdebugobjecthandle
- returnlength
- anti-hook
cve: []
severity: low
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-processdebugobjecthandle-returnlength-double-check/
draft: false
kb_aliases:
- ProcessDebugObjectHandle ReturnLength
- NtQueryInformationProcess 二次校验
- AD_DetectProcessDebugObjectHandle
- 反 Hook 返回校验
- ProcessDebugObjectHandle 30
---

## 一句话结论

`NtQueryInformationProcess(GetCurrentProcess(), ProcessDebugObjectHandle, &dbgHandle, sizeof(dbgHandle), NULL)` 在未调试时返回 `STATUS_PORT_NOT_SET` 且句柄为 0；简单 Hook 往往只假返回 `STATUS_PORT_NOT_SET` 糊弄过去。原文多做一次带 `ReturnLength` 的二次查询：要求 status 仍为 `STATUS_PORT_NOT_SET`、`dbgHandle` 仍为 0，且 `retLen == sizeof(ULONG_PTR)`，任一不满足即判调试。

## 原理

- **ProcessDebugObjectHandle（30 / 0x1E）**：被调试进程存在调试对象句柄，未调试时 `NtQueryInformationProcess` 返回 `STATUS_PORT_NOT_SET` 且输出句柄为 0。
- **单次查询的弱点**：Hook `NtQueryInformationProcess` 只要直接返回 `STATUS_PORT_NOT_SET`（不写输出）即可让大多数单次检测通过。
- **二次带 ReturnLength 校验**：第二次调用传 `&retLen`，正常未调试路径下内核仍返回 `STATUS_PORT_NOT_SET`，并把 `ReturnLength` 写成 `sizeof(ULONG_PTR)`（8 字节）；Hook 若只伪造 status 而没正确填写 `ReturnLength`，`retLen != sizeof(ULONG_PTR)` 就会暴露。
- **判定代码**：第一次 `status != STATUS_PORT_NOT_SET || dbgHandle != 0` 即返回 1；第二次再查，`status != STATUS_PORT_NOT_SET || dbgHandle != 0 || retLen != sizeof(ULONG_PTR)` 返回 1；否则返回 0。
- **为什么有效**：`ReturnLength` 是调用者提供的输出参数，Hook 必须同时伪造 status、句柄与返回长度三者才不会被发现；简单的 `return STATUS_PORT_NOT_SET` 型 Hook 会失败。

## 触发条件

- 目标为 Windows PE，动态取 `NtQueryInformationProcess` 指针并调用 `ProcessDebugObjectHandle` 类（30）做检测。
- 分析者用 Hook/Inline Hook 篡改 `NtQueryInformationProcess` 的返回值。
- 样本未做更多交叉校验（如 `ProcessDebugPort`、`ProcessDebugFlags`），或可一并伪造。

## 利用步骤

1. 在样本中搜 `NtQueryInformationProcess` 调用与 `ProcessDebugObjectHandle`（0x1E / 30）常量。
2. 在调用处下断，确认是否调用两次、第二次是否传 `&retLen` 并校验 `retLen == sizeof(ULONG_PTR)`。
3. 绕过：Hook 需同时让两次调用都返回 `STATUS_PORT_NOT_SET`、句柄 0，并在第二次填 `*ReturnLength = sizeof(ULONG_PTR)`；或直接 patch 比较分支/返回 0。
4. 若样本还查 `ProcessDebugPort(7)`/`ProcessDebugFlags(31)`，同步处理（见关联卡）。

## PoC

原文 `ad_native_timing.c` 的 `AD_DetectProcessDebugObjectHandle`：

```c
// 通过 NtQueryInformationProcess(ProcessDebugObjectHandle) 查调试对象句柄，并校验 ReturnLength
int AD_DetectProcessDebugObjectHandle(void)
{
    PFN_NtQueryInformationProcess pQuery =
        (PFN_NtQueryInformationProcess)GetNtdllFunc("NtQueryInformationProcess");
    if (!pQuery) return 0;

    ULONG_PTR dbgHandle = 0;
    NTSTATUS status = pQuery(GetCurrentProcess(), AD_ProcessDebugObjectHandle, &dbgHandle, sizeof(dbgHandle), NULL);
    if (status != STATUS_PORT_NOT_SET || dbgHandle != 0) {
        return 1;
    }

    // 第二次带 ReturnLength 查一遍，防简单的 Hook 假返回
    ULONG retLen = 0;
    dbgHandle = 0;
    status = pQuery(GetCurrentProcess(), AD_ProcessDebugObjectHandle, &dbgHandle, sizeof(dbgHandle), &retLen);
    if (status != STATUS_PORT_NOT_SET || dbgHandle != 0 || retLen != sizeof(ULONG_PTR)) {
        return 1;
    }
    return 0;
}
```

## 变体与关联

- **同族 API**：`ProcessDebugPort(7)`、`ProcessDebugFlags(31)` 的检测与参数篡改绕过见 [[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]]。
- **对象计数变体**：`NtQueryObject` 自建 DebugObject 计数，见 [[code-analysis-reverse-anti-debug-ntqueryobject-debugobject-count-objecttypes]]。
- **内核机制背景**：[[code-analysis-reverse-anti-debug-debug-object-teb-f24-debugport]]。
- **绕过变体**：Hook 同时伪造 status/句柄/ReturnLength；patch 检测分支；用内核/硬件断点避免用户态 Hook 被查。

## 检测与防御

- **检测特征**：对同一信息类 `ProcessDebugObjectHandle` 连续调用两次，第二次带 `ReturnLength` 并比较 `retLen == sizeof(ULONG_PTR)`。
- **分析侧绕过**：Hook `NtQueryInformationProcess` 时正确填写 `*ReturnLength` 并保持两次一致；或在比较/返回处 patch。
- **对抗升级**：样本可把两次调用顺序打乱、换信息类或叠加 `NtQueryObject` 计数检查；Hook 需覆盖所有被查信息类。
- **误报注意**：非调试环境下 `STATUS_PORT_NOT_SET` 与 `retLen == sizeof(ULONG_PTR)` 是正常路径，不要在正常返回时误判。
