---
id: code-analysis-reverse-windows-rootkit-fsd-dispatch-hook-ntfs-fastfat-filename-redirect
title: Hellsing 式 FSD 派遣函数 Hook：替换 NTFS/FastFat 的 IRP_MJ_CREATE 并改写 FILE_OBJECT.FileName 保护文件
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: rootkit-fsd-dispatch-hook-ntfs-fastfat-filename-redirect
tags:
- reverse
- windows
- kernel
- rootkit
- fsd-hook
- ntfs
- fastfat
- file-protect
- malware-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V959
  verified_at: '2026-11-18T07:14:51+08:00'
  notes: 已对照全文与图12-29核对：\Device\irene/\??\irene、FastFat与Ntfs两处ObReferenceObjectByName(OBJ_CASE_INSENSITIVE=0x40, IoDriverObjectType)、MajorFunction[0]=IRP_MJ_CREATE与[2]=IRP_MJ_CLOSE替换、WinDbg前后[0]地址对照、IO_STACK_LOCATION+0x18取FileObject、FILE_OBJECT.FileName(+0x30)与保护链表(+4名字/+0x20C替换路径/+0x414 next)比较及PsGetCurrentProcessId放行、改写FileName.Buffer/Length/MaximumLength、CTL_PROCESS_HIDE(0x3917)与版本偏移0x88/0x98/0xA0/0xB8摘链、23511128入链表、检测侧机器码枚举(C7 46/86、C7 05)均与原文一致。已修正：控制码0x23E19C笔误→原文2352220=0x23E45C；检测机器码模式描述按图29改精确。ActiveProcessLinks摘链仅作为同驱动变体记录，已有既有DKOM卡覆盖，不重复。无受影响版本。未实测。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-rootkit-fsd-dispatch-hook-ntfs-fastfat-filename-redirect/
draft: false
kb_aliases:
- Hellsing rootkit
- FSD Hook
- 文件系统驱动派遣函数 Hook
- IRP_MJ_CREATE 替换
- ObReferenceObjectByName Ntfs
- FILE_OBJECT FileName 改写
- 驱动 irene.sys
- 文件保护 rootkit
---

## 一句话结论

Hellsing 组织 rootkit 不做设备栈附加，而是用 `ObReferenceObjectByName("\FileSystem\Ntfs")`/`"\FileSystem\FastFat"` 取到文件系统驱动对象，备份并替换其 `DriverObject->MajorFunction[IRP_MJ_CREATE]` 派遣函数；钩子从 `IO_STACK_LOCATION->FileObject` 取 `FILE_OBJECT.FileName`，与用户态经 IOCTL 下发的保护列表逐个比较，命中且调用者不是保护进程时，把 FileName 的 Buffer 改写为指向另一路径的字符串，使打开/删除等操作落到别处，实现文件保护；同一驱动还用 IOCTL 触发 `EPROCESS.ActiveProcessLinks` 摘链隐藏进程。

## 原理

- **FSD 派遣函数**：NTFS/FastFat 等文件系统驱动的 `DRIVER_OBJECT.MajorFunction[]` 保存各 IRP 主功能（IRP_MJ_CREATE=0、IRP_MJ_CLOSE=2、IRP_MJ_DEVICE_CONTROL=0xe 等）的处理函数地址；每次文件打开都会经过对应文件系统驱动的 `IRP_MJ_CREATE` 派遣例程。
- **直接改驱动对象**：`ObReferenceObjectByName(&name, OBJ_CASE_INSENSITIVE, NULL, FILE_ALL_ACCESS, *IoDriverObjectType, ...)` 按名字取到 NTFS/FastFat 的 `DRIVER_OBJECT`，用 `memcpy` 备份整个 `MajorFunction[]` 数组后，把 `MajorFunction[0]`（及 CLOSE 等）替换为 rootkit 的钩子。与“创建设备并 IoAttachDeviceToDeviceStack”的过滤驱动不同，这种方式不新增设备栈节点。
- **钩子判定**：`IO_STACK_LOCATION` 偏移 0x18 为 `FileObject`；`FILE_OBJECT.FileName` 是位于 +0x30 的 `UNICODE_STRING`（反编译中按 `UNICODE_STRING[6]` 索引）。钩子遍历用户态经 IOCTL 下发的保护文件链表（节点 +4 为名字、+0x20C 为替换路径缓冲区、+0x414 为 next 指针），用 `RtlEqualUnicodeString(..., TRUE)` 不区分大小写比较。
- **改写 FileName 而非返回拒绝**：命中后 `ExAllocatePool(0, 0x208)` 拷贝替换字符串，把 `FileName.Buffer/Length/MaximumLength` 改为指向它——后续文件操作按被替换的路径进行（通常指向不存在的路径或另一无害文件），调用方看到的是“找不到/失败”，受保护文件因此无法被打开、删除或重命名；同时用 `PsGetCurrentProcessId() != 节点保存的 PID` 放行保护进程自身。
- **进程隐藏**：设备控制码 `CTL_CODE(FILE_DEVICE_VIDEO, 0x3917, METHOD_BUFFERED, FILE_ANY_ACCESS)`（原文数值 2352220 = 0x23E45C）先 `PsLookupProcessByProcessId` 取 EPROCESS，再按系统版本选择 `ActiveProcessLinks` 偏移（测试版本 2/3→0x88、4→0x98、5→0xA0、6→0xB8），双向摘链隐藏进程；另一控制码（23511128）在互斥体保护下向保护文件链表插入节点。
- **局限**：依赖 NTFS/FastFat 驱动对象的固定布局，版本/补丁变化需适配；PatchGuard/HVCI/驱动完整性可能检测或阻止对 `ntfs.sys` 驱动对象的修改；只影响经过该文件系统派遣的路径，直接卷访问、离线分析不受影响。

## 触发条件

- 已具备 Ring0 驱动加载能力（漏洞、BYOD/BYOVD、签名滥用），目标允许加载该驱动。
- 目标文件系统为 NTFS/FastFat，且驱动对象可被 `ObReferenceObjectByName` 取得并修改 MajorFunction。
- 需要保护指定文件（阻止其他进程打开/删除）或隐藏进程；保护列表可由用户态通过 IOCTL 下发。
- 分析场景：样本出现 `\FileSystem\Ntfs`、`\FileSystem\FastFat`、`ObReferenceObjectByName`、`IoDriverObjectType`、`MajorFunction` 写入、`FILE_OBJECT.FileName` 改写等特征。

## 利用步骤

1. `DriverEntry` 创建 `\Device\irene` 与 `\??\irene` 符号链接，注册 IRP_MJ_CREATE/CLOSE/DEVICE_CONTROL 处理例程，初始化互斥体与保护链表。
2. 加载时对 `\FileSystem\FastFat` 与 `\FileSystem\Ntfs` 分别调用 `ObReferenceObjectByName`，取得 `DRIVER_OBJECT`。
3. `memcpy` 备份 `MajorFunction[0..IRP_MJ_MAXIMUM_FUNCTION-1]`，把 `IRP_MJ_CREATE`（必要时 CLOSE）替换为钩子；WinDbg 可观察 `[0]` 从原 ntfs 派遣地址变为钩子地址。
4. 用户态通过 IOCTL 下发要保护的文件路径（驱动在锁内把节点插入链表）；另一 IOCTL 用于隐藏/保护指定的 PID。
5. 钩子在每次创建打开时取 `FileObject->FileName`，与保护列表比较；命中且非保护进程则改写 FileName 指向替换路径，使操作失败或落到别处。
6. 验证：资源管理器/命令行删除或打开被保护文件失败；任务管理器看不到被摘链的 PID。

## PoC

无公开利用代码；以下为按原文反汇编重写的骨架（仅示意，测试环境为 32 位 Windows，未编译加载）：

```c
// 替换 NTFS 的 IRP_MJ_CREATE 派遣函数
UNICODE_STRING path; RtlInitUnicodeString(&path, L"\\FileSystem\\Ntfs");
PDRIVER_OBJECT ntfs; 
ObReferenceObjectByName(&path, OBJ_CASE_INSENSITIVE, NULL, FILE_ALL_ACCESS,
                        *IoDriverObjectType, 0, 0, &ntfs);
memcpy(g_originalDispatch, ntfs->MajorFunction, sizeof(g_originalDispatch));
ntfs->MajorFunction[IRP_MJ_CREATE] = MyCreateHook;

// 钩子：命中保护文件则改写 FILE_OBJECT.FileName
NTSTATUS MyCreateHook(PDEVICE_OBJECT dev, PIRP irp) {
    PIO_STACK_LOCATION st = IoGetCurrentIrpStackLocation(irp);
    PFILE_OBJECT fo = st->FileObject;
    for (NODE *n = g_protectedList; n; n = n->next) {              // next @ +0x414
        UNICODE_STRING target = { n->nameLen, n->nameLen, n->name }; // name @ +4
        if (RtlEqualUnicodeString(&fo->FileName, &target, TRUE) &&
            PsGetCurrentProcessId() != n->ownerPid) {
            // 复制替换路径（节点 +0x20C），改 FileName 指向该字符串
            PWSTR rep = ExAllocatePool(0, 0x208);
            wcscpy(rep, n->replacePath);
            fo->FileName.Buffer = rep;
            fo->FileName.Length = (USHORT)(wcslen(rep) * 2);
            fo->FileName.MaximumLength = 0x208;
        }
    }
    return g_originalDispatch[IRP_MJ_CREATE](dev, irp);
}

// 进程隐藏控制码
#define CTL_PROCESS_HIDE \
    CTL_CODE(FILE_DEVICE_VIDEO, 0x3917, METHOD_BUFFERED, FILE_ANY_ACCESS)
// 处理：PsLookupProcessByProcessId(pid) 后按版本偏移摘 ActiveProcessLinks
```

## 变体与关联

- 同组织另一个文件保护层级：设备栈附加过滤驱动隐藏文件见 [[code-analysis-reverse-windows-rootkit-fs-filter-attach-hide-file]]；minifilter 方案见 [[code-analysis-reverse-windows-minifilter-directory-control-file-hide]]。
- SSDT 层文件/进程隐藏（Ramsay）见 [[code-analysis-reverse-windows-rootkit-ssdt-ntquerydirectoryfile-zwquerysysteminformation-hide]]。
- ActiveProcessLinks 摘链本身见 [[code-analysis-reverse-windows-x64-dkom-activeprocesslinks-unlink-null-pspdeleteprocess]] 与 [[code-analysis-reverse-windows-arm64-dkom-activeprocesslinks-hide-process]]；本卡的进程隐藏是它的 IOCTL 封装变体。
- 商业 rootkit 驱动的文件/注册表/进程隐藏能力面见 [[pentest-persistence-windows-hidden-rootkit-driver-cli-hide-file-registry-process]]。

## 检测与防御

- **FSD 派遣函数检测与恢复**：`ObReferenceObjectByName` 取当前 `\FileSystem\Ntfs`/`\FileSystem\FastFat` 的 `DRIVER_OBJECT`，把磁盘上的 `ntfs.sys`/`fastfat.sys` 映射到内存，解析 PE 得到 `AddressOfEntryPoint + ImageBase` 作为扫描区间，在代码段按首字节 `0xC7` 匹配两种写 `MajorFunction` 的指令模式：`C7 46/86 ...`（`mov [esi+disp], imm32`，再校验偏移 +5 字节 ∈ {0x02,0x0B,0x0A,0x0E,0x04}）与 `C7 05 ...`（`mov [imm32], imm32`，校验偏移 +8 字节 ∈ {0x01,0x02,0x0B,0x0A,0x0E,0x00,0x08}），重定位后还原原始派遣地址；与当前 `MajorFunction` 数组比对，不一致即判定 FSD Hook，写回原始地址完成恢复。
- **交叉视图**：文件保护会导致“调用方打不开但文件存在”，用直接卷/MFT 解析确认文件仍在；进程隐藏用 `PspCidTable`/EPROCESS 池扫描与链表枚举对比。
- **现场检查**：驱动对象派遣地址是否指向非文件系统模块；新加载的未知驱动（如 `irene.sys`）、设备 `\Device\irene` 与符号链接；`IoDriverObjectType` 引用与 `\FileSystem\Ntfs` 字符串。
- **防护**：启用 PatchGuard/HVCI/驱动签名强制，限制未签名驱动加载；EDR 监控 MajorFunction 写入与文件系统派遣异常。
