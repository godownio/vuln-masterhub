---
id: code-analysis-reverse-windows-rootkit-ssdt-ntquerydirectoryfile-zwquerysysteminformation-hide
title: Ramsay 式 SSDT Hook rootkit：改 NtQueryDirectoryFile 隐藏文件、改 ZwQuerySystemInformation 隐藏进程
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: rootkit-ssdt-ntquerydirectoryfile-file-hide-and-zwquerysysteminformation-process-hide
tags:
- reverse
- windows
- kernel
- rootkit
- ssdt
- file-hide
- hide-process
- malware-analysis
- darkhotel
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V959
  verified_at: '2026-11-18T07:14:48+08:00'
  notes: 已对照全文与图01-11核对：DriverEntry(IoCreateDevice/SymbolicLink, MajorFunction[14/0/2])、初始化函数表(资源锁/Mutex/KeServiceDescriptorTable/ServiceTableBase/FileHider/ProcessHider)、System进程枚举扫ImageFileName偏移(上限0x3000)、两处SSDT Hook(ZwQueryDirectoryFile/ZwQuerySystemInformation注释)与PCHunter实证(hfile.sys)、FileInformationClass 1/2/3/12/37/38分发、class=5进程过滤、图08中Hook安装序列(KfRaiseIrql 0x1F→Re_disableWriteprt→写ServiceTableBase→恢复cr0→KfLowerIrql)均一致。已修正卡片：原写 KeRaiseIrql(2)+_disable()/cli 与图08不符，按原文改为 KfRaiseIrql(0x1F)/HIGH_LEVEL + Re_disableWriteProtect 序列。与既有用户态 ntdll!ZwQuerySystemInformation 摘链卡、SSDT ZwEnumerateKey 卡均为不同链(不同层/不同API/不同目标)，dedup related 成立。原文为恶意软件分析，无受影响版本。未实测。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-rootkit-ssdt-ntquerydirectoryfile-zwquerysysteminformation-hide/
draft: false
kb_aliases:
- Ramsay rootkit
- Darkhotel Ramsay
- SSDT Hook 文件隐藏
- SSDT Hook 进程隐藏
- NtQueryDirectoryFile 钩子
- ZwQuerySystemInformation 钩子
- hfile.sys
- HideDriver FileHider ProcessHider
---

## 一句话结论

Ramsay（Darkhotel）rootkit 用一个 `HideDriver` 纯虚类派生 `FileHider`/`ProcessHider`，先取 `KeServiceDescriptorTable.ServiceTableBase` 并清 CR0.WP 改写 SSDT：把 `NtQueryDirectoryFile` 表项指向自己的钩子，按 `FileInformationClass` 分发并摘除命中文件名的目录项；把 `ZwQuerySystemInformation` 表项指向钩子，在 `SystemInformationClass == 5`（SystemProcessInformation）时摘除目标 PID 的 `SYSTEM_PROCESS_INFORMATION` 节点——用户态枚举因此看不到受保护文件与进程。PCHunter 可见两个函数地址均落到 `Desktop\hfile.sys`。

## 原理

- **SSDT 与系统服务索引**：SSDT（`KeServiceDescriptorTable[]`）保存每个内核系统服务函数的地址，用户态 `Nt*/Zw*` 调用经服务号索引进入内核函数；改写表中某一项即对全系统的该 API 调用生效。
- **写只读页**：SSDT 所在页只读，原文样本的钩子安装顺序为 `KfRaiseIrql(0x1F)`（HIGH_LEVEL，屏蔽中断防其他 CPU 并发）→ `Re_disableWriteProtect` 读 `CR0` 清 WP 位（bit16）→ 写 `ServiceTableBase[index]` → 恢复 `CR0` → `KfLowerIrql`。对应反汇编特征为 `mov cl,1Fh / call KfRaiseIrql / call Re_disableWriteprt / mov [esi+edx*4], eax / mov cr0, eax / call KfLowerIrql`（eax 为新钩子地址，索引为服务号）。
- **文件隐藏**：钩子先调用原始 `NtQueryDirectoryFile` 拿真实结果，再按 `FileInformationClass` 选结构体分发：`FileDirectoryInformation(1)`、`FileFullDirectoryInformation(2)`、`FileBothDirectoryInformation(3)`、`FileNamesInformation(12)`、`FileIdBothDirectoryInformation(37)`、`FileIdFullDirectoryInformation(38)`。每种结构都有 `FileName` 与 `NextEntryOffset`，遍历链表，命中受保护文件名时用 `NextEntryOffset` 摘链/跳过该项。
- **进程隐藏**：钩子调用原始 `ZwQuerySystemInformation` 后判断 `SystemInformationClass == 5`（SystemProcessInformation），遍历返回缓冲区中的 `SYSTEM_PROCESS_INFORMATION` 链表，按 PID 命中后修改 `NextEntryOffset` 让前驱跨过目标节点。
- **兼容不同版本的 ImageFileName 偏移**：不硬编码 `EPROCESS.ImageFileName` 偏移，而是枚举系统里的 `System` 进程，在 `EPROCESS` 结构内按 7 字节 `strncmp("System", ...)` 扫描出名字字段偏移（文中上限 0x3000）后复用。
- **驱动框架**：`DriverEntry` 创建设备与符号链接，设置 `IRP_MJ_DEVICE_CONTROL` 处理例程供用户态下发隐藏规则；初始化函数表依次完成资源锁、互斥体、SSDT 基址/ServiceTableBase 获取、FileHider 与 ProcessHider 初始化、两处 Hook 安装。
- **局限**：仅过滤走 SSDT 的查询路径；直接查具体文件、底层磁盘/卷解析、内核对象扫描（PspCidTable、EPROCESS 池）仍可发现；PatchGuard/KPP 会检测 SSDT 修改，HVCI 阻止清 WP，现代 64 位系统可用性受限。

## 触发条件

- 攻击者已能将内核驱动加载到 Ring0（漏洞提权、BYOVD、签名驱动滥用等），且目标系统未启用或可绕过 PatchGuard/HVCI。
- 需要向用户态程序隐藏落地文件（如驱动本体、配置、载荷）与常驻进程。
- 目标为 32 位或对 SSDT 保护不严格的 Windows（原文测试环境为 Windows 7 32 位，PCHunter 可见钩子）。
- 分析场景：样本出现 `KeServiceDescriptorTable`、`CR0`/`KeRaiseIrql`、`NtQueryDirectoryFile`、`ZwQuerySystemInformation` 等符号/字符串。

## 利用步骤

1. 驱动入口创建 `\Device\...` 与 `\??\...` 符号链接，注册 `IRP_MJ_DEVICE_CONTROL` 控制码（用户态下发要隐藏的文件名/进程 PID）。
2. 初始化阶段获取 `KeServiceDescriptorTable` 基址与 `ServiceTableBase`；枚举 `System` 进程 EPROCESS 并用 `strncmp("System", ...)` 扫出 `ImageFileName` 偏移。
3. 安装文件钩子：定位 `NtQueryDirectoryFile` 服务号，抬 IRQL（原文 `KfRaiseIrql(0x1F)`）/清 CR0.WP，把表项写到钩子函数；恢复 CR0 与 IRQL。
4. 钩子内先调原函数，按 `FileInformationClass` 解析 `FILE_*_INFORMATION` 链表，命中保护文件名则用 `NextEntryOffset` 摘除节点后返回。
5. 安装进程钩子：同样改写 `ZwQuerySystemInformation` 表项；钩子内对 class=5 的 `SYSTEM_PROCESS_INFORMATION` 链表按 PID 摘链。
6. 用 PCHunter 等工具查看 SSDT：`NtQueryDirectoryFile`/`NtQuerySystemInformation` 的当前地址应位于未知驱动模块（文中为 `Desktop\hfile.sys`）；用资源管理器/任务管理器验证隐藏效果。

## PoC

无公开利用代码；以下为按原文反汇编重写的骨架（仅示意，未编译加载）：

```c
// 取 SSDT 基址（x86）
typedef struct _KSERVICE_TABLE_DESCRIPTOR {
    PULONG ServiceTableBase; PULONG ServiceCounterTableBase;
    ULONG NumberOfServices; PUCHAR ParamTableBase;
} KSERVICE_TABLE_DESCRIPTOR;
extern KSERVICE_TABLE_DESCRIPTOR KeServiceDescriptorTable;

// Hook 安装：清 CR0.WP 写表项
void InstallSsdtHook(ULONG index, PVOID hook, PVOID *old) {
    ULONG cr0; _disable();
    KeRaiseIrql(2, &irql);
    cr0 = __readcr0();
    __writecr0(cr0 & 0xFFFFEFFF);           // 清 WP
    *old = (PVOID)KeServiceDescriptorTable.ServiceTableBase[index];
    KeServiceDescriptorTable.ServiceTableBase[index] = (ULONG)hook;
    __writecr0(cr0);
    KeLowerIrql(irql); _enable();
}

// 文件钩子：调用原函数后按 FileInformationClass 摘除命中项
NTSTATUS NewNtQueryDirectoryFile(...) {
    NTSTATUS st = OldNtQueryDirectoryFile(...);
    if (NT_SUCCESS(st) && Buffer) {
        switch (FileInformationClass) {
        case FileBothDirectoryInformation:
        case FileDirectoryInformation:
        case FileFullDirectoryInformation:
        case FileNamesInformation:
        case FileIdBothDirectoryInformation:
        case FileIdFullDirectoryInformation:
            UnlinkMatchingEntries(Buffer, FileInformationClass, ProtectedName);
            break;
        }
    }
    return st;
}

// 进程钩子：class 5 摘除目标 PID 节点
NTSTATUS NewZwQuerySystemInformation(ULONG cls, PVOID buf, ULONG len, PULONG ret) {
    NTSTATUS st = OldZwQuerySystemInformation(cls, buf, len, ret);
    if (NT_SUCCESS(st) && cls == 5) HidePidInProcessList(buf, HiddenPid);
    return st;
}
```

## 变体与关联

- 同族 SSDT 钩子：改 `ZwEnumerateKey` 隐藏服务注册表项见 [[code-analysis-reverse-windows-rootkit-ssdt-zwenumeratekey-hide-service]]；本卡钩的是文件/进程查询 API，摘链对象是目录项链表与进程信息链表。
- 文件隐藏的其他层级：过滤驱动附加设备栈隐藏自身文件见 [[code-analysis-reverse-windows-rootkit-fs-filter-attach-hide-file]]；minifilter 目录控制见 [[code-analysis-reverse-windows-minifilter-directory-control-file-hide]]。
- 进程隐藏的其他路线：用户态 hook `ntdll!ZwQuerySystemInformation` 摘链见 [[code-analysis-reverse-windows-zwquerysysteminformation-process-hide]]；内核 DKOM 摘 `ActiveProcessLinks` 见 [[code-analysis-reverse-windows-x64-dkom-activeprocesslinks-unlink-null-pspdeleteprocess]]。
- 商业化 rootkit 驱动隐藏文件/注册表/进程的能力面见 [[pentest-persistence-windows-hidden-rootkit-driver-cli-hide-file-registry-process]]。

## 检测与防御

- **SSDT 完整性对比恢复**：从当前线程 `KTHREAD`（如 +0xbc 取 `ServiceTable`）拿到 `KeServiceDescriptorTableShadow`，枚举 `ServiceTableBase` 保存当前各服务地址；把干净 `ntoskrnl.exe` 映射到内存，解析导出表按函数序号对应取原始地址；序号相同而地址不同即判定 SSDT Hook，写回原始地址完成恢复。
- **交叉视图**：用户态枚举看不到的文件，用直接磁盘/MFT 解析或内核对象枚举核对；进程用 `PspCidTable`/EPROCESS 池扫描与 `ActiveProcessLinks` 枚举结果对比。
- **现场检查**：PCHunter/Volatility 查看 SSDT 表项是否指向非 ntoskrnl 模块；驱动加载记录与服务注册表项；`hfile.sys` 一类未签名/可疑驱动文件。
- **防护**：启用 PatchGuard/HVCI/驱动签名强制，阻止清 CR0.WP 与非法驱动加载；EDR 监控 SSDT 写入与未知模块地址。
