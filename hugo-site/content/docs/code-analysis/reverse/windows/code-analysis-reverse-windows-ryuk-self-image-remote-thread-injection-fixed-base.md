---
id: code-analysis-reverse-windows-ryuk-self-image-remote-thread-injection-fixed-base
title: Ryuk 全进程自映像注入：OpenProcess(0x1FFFFF) → VirtualAllocEx 请求与自身模块相同的基址 CurrModuleBase(PAGE_EXECUTE_READWRITE) → WriteProcessMemory 写自身 PE 镜像 → CreateRemoteThread；无重定位，基址被占即注入失败
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: ryuk-self-image-fixed-base-remote-thread-injection
tags:
- windows
- ransomware
- malware-analysis
- reverse-engineering
- process-injection
- virtualallocex
- writeprocessmemory
- createremotethread
- ryuk
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:44:11+08:00'
  notes: 已对照原文全文与图 07/08 核对：ProcessInfo 结构（ProcessName wchar[260]、PID、ProcessOwnerAccountType）、OpenProcess(0x1FFFFF,0,pid)、GetModuleHandleA(0) 取 CurrModuleBase、按 PE 头取 ImageSize、VirtualAllocEx(ProcessHandle, CurrModuleBase, ImageSize, 0x3000, 0x40)、WriteProcessMemory 以自身映像为源、CreateRemoteThread(ml_injectPayload, AllocatedBuffer)、无重定位/基址被占即出错的缺陷（图8 批注 request allocation with a base address similar to the current one / write virtual image contents）均与原文一致；PoC 为按图整理的反编译结构。匿名化：原文作者/机构名、勒索信真实邮箱与钱包地址均未入卡。未验证点：未动态验证注入成功率；'常被系统 DLL 占用' 为推断举例。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-ryuk-self-image-remote-thread-injection-fixed-base/
draft: false
kb_aliases:
- Ryuk 进程注入
- VirtualAllocEx CurrModuleBase
- WriteProcessMemory 写自身镜像
- CreateRemoteThread ml_injectPayload
- 自映像远程线程注入
- 固定基址注入无重定位
- 基址复用注入失败
---

## 一句话结论

Ryuk 在获得 SeDebugPrivilege 并枚举出全系统进程数组后，对每个进程用 `OpenProcess(0x1FFFFF)` 拿句柄，取自身模块基址 `CurrModuleBase = GetModuleHandleA(0)` 与映像大小，调 `VirtualAllocEx(ProcessHandle, CurrModuleBase, ImageSize, 0x3000, 0x40)` 在目标进程申请**与自身模块相同的基址**，再把自身 PE 镜像整段 `WriteProcessMemory` 过去并 `CreateRemoteThread(ml_injectPayload)` 执行；由于镜像按固定基址写入且没有做重定位，目标进程在该基址已有映射时分配会落在别处，注入代码引用绝对地址即出错——这是该注入实现的一个缺陷。

## 原理

- **目标进程枚举**：提升 `SeDebugPrivilege` 后遍历系统进程结构数组（`ProcessInfo { wchar_t ProcessName[260]; DWORD PID; DWORD ProcessOwnerAccountType; }`，见 [[code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos]]），逐个尝试注入。
- **打开句柄**：`OpenProcess(0x1FFFFF, 0, pid)`——`0x1FFFFF` 是 `PROCESS_ALL_ACCESS`（含 VM 操作、创建线程等全部权限）。
- **取自身基址与映像大小**：`GetModuleHandleA(0)` 返回当前模块基址 `CurrModuleBase`；从自身 PE 头（ImageBase/SizeOfImage 字段）取 `ImageSize`。
- **申请内存（关键点）**：`VirtualAllocEx(ProcessHandle, CurrModuleBase, ImageSize, 0x3000, 0x40)`：
  - `0x3000` = `MEM_COMMIT | MEM_RESERVE`，`0x40` = `PAGE_EXECUTE_READWRITE`；
  - 第二个参数传的是**自身模块的基址**——即向目标进程请求在该地址（或尽量接近）分配，目的是让写入的镜像可以按自身的链接基址直接运行，无需基址修正。
- **写入自身镜像**：`WriteProcessMemory(ProcessHandle, AllocatedBuffer, CurrModuleBase, ImageSize, &NumberOfBytesWritten)`——源地址是 `CurrModuleBase`（本进程内存中的模块映像，不是磁盘文件），把整段映像复制到目标进程的 `AllocatedBuffer`。
- **建远程线程**：`CreateRemoteThread(ProcessHandle, 0, 0, (LPTHREAD_START_ROUTINE)ml_injectPayload, AllocatedBuffer, ...)`，线程入口是注入的 payload 函数（勒索核心：解密 API 字符串、写 PUBLIC/UNIQUE_ID_DO_NOT_REMOVE、启动加密）。
- **缺陷（无重定位）**：写入的是"为自身基址链接"的映像，代码/数据里有大量绝对地址。`VirtualAllocEx` 请求的基址若已被目标进程占用（如常见系统 DLL/共享映像映射于同一地址区间），返回值会变成别的地址或失败；Ryuk 不做重定位（修正重定位表/手动 fixup），于是注入代码在目标进程里执行时引用的地址指向错误位置，导致执行出错。原文明确指出这一风险："请求的地址无法分配……可能导致注入的代码在执行过程中出现错误"。
- **对照更稳妥的注入**：进程镂空（Process Hollowing）/APC/线程劫持通常会在替换映像后修正重定位或按 64 位地址注入 shellcode；把自身大镜像整体写到固定基址且不处理重定位，是 Ryuk 注入的显著特征（也解释其注入并非对所有进程都成功）。

## 触发条件

- 样本具备管理员权限并成功启用 `SeDebugPrivilege`（否则打不开多数进程）。
- 目标进程的地址空间在该基址附近有空闲区域（否则 `VirtualAllocEx` 返回不同地址，注入逻辑失效/出错）。
- 分析前提：在 IDA 中查看注入函数（截图中的 `OpenProcess`/`VirtualAllocEx`/`WriteProcessMemory`/`CreateRemoteThread` 序列）。

## 利用步骤

1. 在样本中搜索 `OpenProcess` 的调用点，确认访问权限 `0x1FFFFF`；跟随其后 `GetModuleHandleA(0)` 取基址、从 PE 头读 `ImageSize`。
2. 确认 `VirtualAllocEx` 的第二参数是 `CurrModuleBase`（自身基址）而非 `NULL`；保护属性 `0x40`（RWX），类型 `0x3000`。
3. 确认 `WriteProcessMemory` 的源地址与写入长度分别是自身基址与 `ImageSize`（拷贝自身映像，而非磁盘文件或小块 shellcode）。
4. 记录 `CreateRemoteThread` 的入口（`ml_injectPayload`）与参数（`AllocatedBuffer`）。
5. 评估注入成功率：在目标进程（如 explorer.exe）该基址是否被占用；若被占用则注入失败/出错。
6. 检测规则：同进程对大量目标连续 `OpenProcess(0x1FFFFF)` + `VirtualAllocEx` 固定基址 + `WriteProcessMemory` 自身映像大小 + `CreateRemoteThread` 的可疑序列。

## PoC

原文截图的反编译结构（按图整理）：

```c
ProcessHandle = OpenProcess(0x1FFFFF, 0, pid);        // PROCESS_ALL_ACCESS
if (ProcessHandle) {
    CurrModuleBase = (char *)GetModuleHandleA(0);     // 自身模块基址
    ImageSize = *(_DWORD *)(/* PE 头字段 */);          // 自身映像大小
    SetLastError(0);
    AllocatedBuffer = VirtualAllocEx(ProcessHandle, CurrModuleBase, ImageSize, 0x3000u, 0x40u);
    if (AllocatedBuffer) {
        NumberOfBytesWritten = 0;
        if (WriteProcessMemory(ProcessHandle, AllocatedBuffer, CurrModuleBase, ImageSize, &NumberOfBytesWritten)) {
            CreateRemoteThread(ProcessHandle, 0, 0,
                (LPTHREAD_START_ROUTINE)ml_injectPayload, AllocatedBuffer, 0, 0);
        }
    }
}
```

要点：`VirtualAllocEx` 第二参数 = 自身基址（固定基址请求），写入的是自身映像（源 = `CurrModuleBase`），无重定位处理。

## 变体与关联

- 同文其他场景：[[code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos]]、[[code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes]]。
- 其他注入卡对照：[[windows-acg-bypass-remote-code-injection-virtualallocex]]、[[code-analysis-reverse-windows-pe-tls-callback-decoy-main-remote-thread-injection]]、[[code-analysis-reverse-windows-createprocess-hook-child-process-injection]]、[[code-analysis-reverse-windows-memory-pe-userinit-process-replacement]]（均为不同入口/手法的进程注入）。
- 边界：本文未给出注入成功率的实测数据；"无重定位 → 可能出错"为原文基于代码逻辑的判断。

## 检测与防御

- **检测**：EDR 对 `OpenProcess(PROCESS_ALL_ACCESS)` 批量打开多个进程、`VirtualAllocEx` 请求非 NULL 且等于自身模块基址、随后 `WriteProcessMemory` 写入 `SizeOfImage` 级别大块、`CreateRemoteThread` 的序列告警；Sysmon Event 8（CreateRemoteThread）与 10（ProcessAccess 0x1FFFFF）关联。
- **防御**：启用 SeDebugPrivilege 审计与最小权限；受保护进程（PPL）保护关键进程；开启 CFG/ACG 等缓解措施（对固定基址大镜像注入有干扰）；限制管理员令牌。
- **取证**：被注入进程中可见 Ryuk 映像副本；对比 `VirtualAllocEx` 返回基址与自身基址是否一致，可判断该次注入是否有效。
