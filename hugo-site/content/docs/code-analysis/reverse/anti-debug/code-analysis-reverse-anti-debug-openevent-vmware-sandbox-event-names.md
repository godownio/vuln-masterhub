---
id: code-analysis-reverse-anti-debug-openevent-vmware-sandbox-event-names
title: OpenEventA 探测虚拟机/沙箱具名事件对象：VMwareUserManagerEvent、UBoxHookNotifyEvent 存在即判定环境异常（svc.dll 反调试/反虚拟机）
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: openevent-vmware-sandbox-event-name-check
tags:
- windows
- anti-debug
- anti-vm
- sandbox-detection
- openevent
- malware-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T14:20:05+08:00'
  notes: 已对照原文文字与截图核对：svc.dll 以 OpenEventA(0x20000, FALSE, 名称) 依次打开 VMwareUserManagerEvent 与 UBoxHookNotifyEvent、test eax,eax 加 jz 判定、IsDebuggerPresent 前 rep stosd 清零 0x88 DWORD、API 表中 Module32First/GetDiskFreeSpaceExA/GetFileTime 等均与截图一致；已修正反汇编符号名及 API 表（动态获取）表述；命中后分支原文未展开，已在卡内注明；VMware 名称按库内 anti-VM 卡先例保留；affected_versions 原文未标注，不设置。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-openevent-vmware-sandbox-event-names/
draft: false
kb_aliases:
- VMwareUserManagerEvent
- UBoxHookNotifyEvent
- OpenEventA 反虚拟机
- 具名事件 检测 沙箱
- svc.dll 反调试 反虚拟机
- 事件对象 虚拟机检测
---

## 一句话结论

某下载者木马的 svc.dll 在反调试/反虚拟机环节用 `OpenEventA(0x20000, FALSE, 名称)` 去打开 `VMwareUserManagerEvent` 与 `UBoxHookNotifyEvent` 两个具名事件对象：句柄存在即说明运行在 VMware 或某沙箱环境中，据此判定环境异常（配合同一模块 API 表里的 IsDebuggerPresent 等反调试检查）。

## 原理

- **具名事件作为环境指纹**：虚拟机/沙箱/监控工具会在系统内创建固定名字的具名事件（内核对象）；恶意代码不需要调用专用检测 API，只要 `OpenEventA` 能打开同名对象（返回非 NULL 句柄）就能判断对应环境存在。
- **样本中的两处检查**（截图反汇编）：
  - `push offset aUboxhooknotify ; "UBoxHookNotifyEvent"` → `push 0` → `push 20000h` → `call OpenEventA_`；
  - `push offset aVmwareusermana ; "VMwareUserManagerEvent"` → `push 0` → `push 20000h` → `call OpenEventA_`。
  - 参数即 `OpenEventA(dwDesiredAccess=0x20000, bInheritHandle=FALSE, lpName)`；`0x20000` 是标准访问掩码（STANDARD_RIGHTS_READ）。
- **判定逻辑**：`test eax, eax; jz ...`——句柄非空即命中（原文：svc.dll “加入了对调试器和虚拟机的检测”）。
- **配套反调试**：svc.dll 的 API 表（动态获取的 API 名）含 `IsDebuggerPresent`、`Module32First`（模块/进程枚举）、`GetDiskFreeSpaceExA`、`GetFileTime`、`GetWindowsDirectoryA`、`GetVersionExA`、`OpenEventA` 等；截图显示在调用 IsDebuggerPresent 前后有 `rep stosd` 清零栈上 0x88 DWORD 的上下文结构。
- **原文边界**：原文未给出命中后的分支行为（未展开后续代码），只给出这两处 OpenEventA 调用与“加入了对调试器和虚拟机的检测”的结论。

## 触发条件

- Windows 样本调用 OpenEventA/OpenEventW 打开上述具名事件（或其他虚拟机/沙箱特有的事件名）。
- 分析视角：静态字符串或 API 表中出现 OpenEventA + 这些事件名。

## 利用步骤

分析步骤（非攻击步骤）：

1. 在样本字符串/API 表中检索 `VMwareUserManagerEvent`、`UBoxHookNotifyEvent` 及 OpenEventA。
2. 反汇编确认参数为 `OpenEventA(0x20000, 0, 名称)` 且对返回值做非空判断。
3. 动态验证：在调试器/沙箱中预创建同名事件或 hook OpenEventA 返回 NULL，即可绕过该环境判定。
4. 结合 IsDebuggerPresent、Module32First 等导入判断完整反调试/反虚拟机组合。

## PoC

按截图还原的检测逻辑（示意）：

```c
if (OpenEventA(0x20000, FALSE, "VMwareUserManagerEvent") != NULL) {
    /* 命中 VMware 环境 */
}
if (OpenEventA(0x20000, FALSE, "UBoxHookNotifyEvent") != NULL) {
    /* 命中沙箱环境 */
}
```

绕过（分析环境用）：在启动样本前创建同名事件，或 hook OpenEventA 返回 NULL。

## 变体与关联

- 同类环境指纹：注册表 SystemProductName/BIOS 检查、CPUID hypervisor 位、驱动/进程/窗口名检测（见 [[code-analysis-reverse-anti-debug-cpuid-hypervisor-bit-intel-model-gate]]、[[code-analysis-reverse-anti-debug-registry-systemproductname-virtual-vm-check]]、[[code-analysis-reverse-anti-debug-domain-join-vbox-driver-check]]）。
- 反调试组合：IsDebuggerPresent（见 [[code-analysis-anti-debug-thread-isdebuggerpresent-loop-exit]]）。
- 变体：事件名可换（其他 VMware/沙箱/调试器具名事件、互斥体、信号量）；也可用 OpenMutexA/OpenSemaphoreA 做同类探测。
- 边界：目标环境中不存在这些事件名时检查不命中；提前创建同名事件可造成误判。

## 检测与防御

- 检测：静态检索 OpenEventA + `VMwareUserManagerEvent`/`UBoxHookNotifyEvent` 字符串；动态监控对上述事件名的 OpenEvent 调用。
- 防御（分析环境）：在沙箱/虚拟机中避免暴露这些具名事件，或 hook OpenEvent 系列返回 NULL；使用多套环境做交叉验证。
