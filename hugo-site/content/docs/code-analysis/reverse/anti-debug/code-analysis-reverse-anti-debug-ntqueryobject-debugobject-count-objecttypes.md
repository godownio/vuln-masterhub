---
id: code-analysis-reverse-anti-debug-ntqueryobject-debugobject-count-objecttypes
title: NtQueryObject 调试对象计数反调试：NtCreateDebugObject 自建对象后查 ObjectTypeInformation 的 TotalNumberOfObjects（0=接口被 Hook、>1=还有别的调试器），ObjectTypesInformation 按指针宽度遍历找 DebugObject
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: ntqueryobject-debugobject-count-objecttypes
tags:
- windows
- anti-debug
- ntqueryobject
- debugobject
- ntcreatedebugobject
- objecttypesinformation
- ntdll
- reverse-engineering
cve: []
severity: low
confidence: medium
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-ntqueryobject-debugobject-count-objecttypes/
draft: false
kb_aliases:
- NtQueryObject 调试对象计数
- NtCreateDebugObject 自建调试对象
- ObjectTypeInformation DebugObject
- ObjectTypesInformation 枚举
- 调试对象计数反调试
- 内核对象类型枚举 DebugObject
---

## 一句话结论

先调用 `NtCreateDebugObject` 给自己建一个调试对象，再用 `NtQueryObject(ObjectTypeInformation)` 查 `DebugObject` 类型的对象总数：既然自己建了一个，正常至少是 1——返回 0 说明 `NtQueryObject` 被 Hook/伪造，大于 1 说明系统里还有别的调试器（被调试时内核有另一个 DebugObject）；`ObjectTypesInformation` 则枚举全部内核对象类型，按指针宽度 `ALIGN_UP` 逐项往下挪，找名字为 `DebugObject` 的那一项。

## 原理

- **对象计数基线**：`NtQueryObject(handle, ObjectTypeInformation, ...)` 返回的 `OBJECT_TYPE_INFORMATION` 含该类型的 `TotalNumberOfObjects`。直接查系统 `DebugObject` 计数无法区分"自己没建"和"被调试"，所以先用 `NtCreateDebugObject` 建一个自己的调试对象作基线：正常计数 ≥ 1。
- **判定逻辑**：计数为 0 → 说明 `NtQueryObject` 返回被 Hook 篡改（自己建的对象不可能不存在）；计数 > 1 → 系统里还有别的调试对象，即存在调试器。
- **ObjectTypesInformation 枚举**：`NtQueryObject(NULL, ObjectTypesInformation, buffer, ...)` 返回全部内核对象类型的信息块；每个条目带 `TypeName` 与 `TotalNumberOfObjects`，条目长度按指针宽度 `ALIGN_UP` 对齐，逐项往下挪找 `TypeName == "DebugObject"` 的项，读其计数同样可判调试器。
- **与 NtQueryInformationProcess 的分工**：`NtQueryInformationProcess(ProcessDebugObjectHandle)` 查的是"当前进程有没有调试对象句柄"；`NtQueryObject` 查的是"系统里 DebugObject 类型对象的数量"，是全局视角，能发现对前者的 Hook 或跨进程调试器。
- **为什么可被绕过**：这些都是 ntdll 用户态导出，Hook `NtQueryObject`/`NtCreateDebugObject` 返回伪造计数，或直接 patch 比较分支即可。

## 触发条件

- 目标为 Windows PE，动态取 `ntdll!NtCreateDebugObject`、`NtQueryObject` 函数指针并做上述计数判断。
- 分析者能 Hook ntdll 导出、修改返回值/输出缓冲区，或在比较处 patch。
- 样本未对计数结果与 `ProcessDebugObjectHandle` 等做交叉校验，或校验可一并 patch。

## 利用步骤

1. 在样本中搜 `NtQueryObject`、`NtCreateDebugObject` 调用与 `ObjectTypeInformation`/`ObjectTypesInformation` 信息类常量。
2. 在 `NtQueryObject` 调用处下断，观察返回的 `TotalNumberOfObjects` 与比较分支。
3. 绕过：Hook `NtQueryObject` 让 `ObjectTypeInformation` 的 `TotalNumberOfObjects` 返回 1（自己建的那个），或让 `ObjectTypesInformation` 里 `DebugObject` 项计数为 1；也可让 `NtCreateDebugObject` 失败/跳过检测。
4. 或在比较/跳转处 patch 为"未调试"路径。
5. 继续运行确认不再触发退出/弹窗。

## PoC

原文未给出完整代码，以下为按原文描述的最小化示意（未执行）：

```c
// 1) 自建一个 DebugObject 作基线
HANDLE hDbg = NULL;
NTSTATUS st = NtCreateDebugObject(&hDbg, DEBUG_ALL_ACCESS, NULL, 0);

// 2) ObjectTypeInformation -> TotalNumberOfObjects
ULONG len = 0;
NtQueryObject(hDbg, ObjectTypeInformation, buf, sizeof(buf), &len);
OBJECT_TYPE_INFORMATION *oti = (OBJECT_TYPE_INFORMATION *)buf;
if (oti->TotalNumberOfObjects == 0) { /* 接口被 Hook */ }
if (oti->TotalNumberOfObjects > 1) { /* 还有别的调试器 */ }

// 3) ObjectTypesInformation：按指针宽度 ALIGN_UP 遍历条目，找 TypeName == L"DebugObject"
```

## 变体与关联

- **ProcessDebugObjectHandle 变体**：`NtQueryInformationProcess(ProcessDebugObjectHandle)` 查当前进程调试对象句柄，见 [[code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch]] 与 [[code-analysis-reverse-anti-debug-processdebugobjecthandle-returnlength-double-check]]。
- **内核机制背景**：调试对象由 `NtCreateDebugObject` 创建、`EPROCESS.DebugPort` 关联，见 [[code-analysis-reverse-anti-debug-debug-object-teb-f24-debugport]]。
- **绕过变体**：Hook `NtQueryObject` 返回计数 1；Hook `NtCreateDebugObject` 失败；patch 比较分支。

## 检测与防御

- **检测特征**：`NtCreateDebugObject` + `NtQueryObject(ObjectTypeInformation/ObjectTypesInformation)` 组合；对 `TotalNumberOfObjects` 做 0/>1 判断；按指针宽度对齐遍历对象类型列表找 `DebugObject`。
- **分析侧绕过**：Hook `NtQueryObject` 伪造计数；或在比较处改跳转/返回值；也可 Hook `NtCreateDebugObject` 让自建对象不成功。
- **对抗升级**：样本可再交叉 `ProcessDebugObjectHandle`、`ProcessDebugPort` 等结果；单点 Hook 可能被交叉校验发现。
- **误报注意**：正常系统里也可能有其它进程创建的 DebugObject，计数 >1 需结合上下文判断。
