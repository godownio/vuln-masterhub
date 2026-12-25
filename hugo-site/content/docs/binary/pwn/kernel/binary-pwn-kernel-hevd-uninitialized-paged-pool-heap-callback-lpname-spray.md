---
id: binary-pwn-kernel-hevd-uninitialized-paged-pool-heap-callback-lpname-spray
title: Windows 内核未初始化分页池堆变量：CreateEventW 的 lpName 分页池喷射回收 0xF0 块，未初始化 Callback(+4) 指向用户 shellcode 提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: hevd-uninitialized-paged-pool-heap-variable-callback-lpname-spray
tags:
- pwn
- kernel
- windows
- hevd
- uninitialized-heap
- paged-pool
- pool-spray
- lpname
- createevent
- function-pointer
- token-steal
- ioctl
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1294
  verified_at: '2026-12-15T06:39:54+08:00'
  notes: 已对照原文及GIF抽样帧核对：HEVD TriggerUninitializedHeapVariable 的 PagedPool 0xF0 分配未初始化、UserValue!=0xBAD0B0B0 直接调 Callback(+4)、IOCTL 0x222033、CreateEventW lpName 分页池喷射与 256 循环、windbg !pool 0x909FE380/*Hack、帧120 提权 nt authority\system 均与原文一致；shellcode 细节（ActiveProcessLinks 等）为通用补充。Win7 x86 SP1 为目标环境非受影响版本声明，未设 versions。未实际复现。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-hevd-uninitialized-paged-pool-heap-callback-lpname-spray/
draft: false
kb_aliases:
- HEVD Uninitialized Heap Variable
- 未初始化堆变量
- 未初始化分页池变量提权
- CreateEvent lpName 分页池喷射
- TriggerUninitializedHeapVariable
- UninitializedHeapVariable Callback
---

## 一句话结论

HEVD 驱动 `TriggerUninitializedHeapVariable` 用 `ExAllocatePoolWithTag(PagedPool, 0xF0, 'kcaH')` 申请分页池后不初始化，当入参 `UserValue != 0xBAD0B0B0` 时跳过初始化并直接调用对象里未初始化的 `Callback`（偏移 +4）；攻击者用 `CreateEventW(..., lpName)` 的 `lpName` 字符串在分页池批量喷射 0xF0 块（块内 +4 放用户 shellcode 地址、末尾字节放序号保证名字唯一），让驱动的 0xF0 分配回收到这些块后 `Callback` 即指向用户态 shellcode；触发后 ring0 执行 token 窃取并弹出 SYSTEM cmd（`whoami` → `nt authority\system`）。

## 原理

- **漏洞点**：`TriggerUninitializedHeapVariable(UserBuffer)` 先 `ProbeForRead(UserBuffer, 0xF0, 4)`，再 `UninitializedHeapVariable = ExAllocatePoolWithTag(PagedPool, 0xF0, 0x6B636148)`（tag `'kcaH'`）——**分配后没有清零/初始化**；读 `UserValue = *(_DWORD *)UserBuffer`，仅当 `UserValue == 0xBAD0B0B0` 才设置 `Value=0xBAD0B0B0`、`Callback=UninitializedHeapVariableObjectCallback`、`memset(Buffer, 0x41, 0xE8)`；随后无条件执行 `if (UninitializedHeapVariable) { ... UninitializedHeapVariable->Callback(); }`。
- **结构布局**：`UNINITIALIZED_HEAP_VARIABLE { ULONG_PTR Value; FunctionPointer Callback; ULONG_PTR Buffer[58]; }` 共 0xF0 字节（x86）；`Callback` 在偏移 +0x4。
- **残留数据即函数指针**：`UserValue = 0xBAD0B0B1` 时走不初始化分支，`Callback` 取到这 0xF0 内存的残留值（实测如 0xDD1CB39C 的无效地址，`call dword ptr [eax+4]` 异常）；只要让同尺寸分页池块先被可控数据占用再释放，驱动复用该块就能控制 `Callback`——典型的堆风水（pool spray）。
- **为什么用 CreateEvent 的 lpName**：`CreateEventA/W` 的 Event 对象本身在非分页池（沿用非分页池池溢出喷射那套申请大量 Event 的做法看不到分页池对象，还会蓝屏），但 `lpName` 名字字符串分配在**分页池**且内容完全可控。
- **尺寸与唯一性**：漏洞块 0xF0 + 池头约 0xF8；`lpName` 名字缓冲区按 ~0xF0 构造并对齐该 0xF0 区域：`*(PDWORD)(lpName + 0x4) = (DWORD)&ShellCode`（对应对象 `Callback` 偏移）、块尾最后一字节写入循环序号 `i` 让 256 个名字互不相同（同名对象会共享对象），`Event_OBJECT[i] = CreateEventW(NULL, FALSE, FALSE, lpName)` 循环 256 次。
- **分配器路径**：Windows 7 池分配先走 Lookaside 快表（最大块 0x20、最多 256 块），不合适才去空表 ListHeads（参考 Tarjei Mandt《Kernel Pool Exploitation on Windows 7》）；大量 0xF0 的 lpName 块把分页池的对应槽位占满，之后驱动 `ExAllocatePoolWithTag(PagedPool, 0xF0)` 回收一块已释放/被改造的 lpName 块，回调指针即被填入。
- **触发与提权**：DeviceIoControl 控制码 `IOCTL(0x80C)` = `(0x22<<16)|(0x80C<<2)|3` = `0x222033`；触发后 `Callback` 指向用户态 shellcode（Win7 x86 默认无 SMEP，Ring0 可直接执行用户页；shellcode 由 `fs:[0x124]`→KTHREAD→`[+0x50]`→EPROCESS，遍历 ActiveProcessLinks 取 System(PID 4) token 写入当前进程），返回用户态后 `CreateProcessA("cmd.exe")` 得到 SYSTEM 权限 shell。

## 触发条件

- 加载存在该漏洞的驱动（HEVD）且普通用户可 `CreateFileA("\\\\.\\HackSysExtremeVulnerableDriver")` 并 DeviceIoControl 到该 IOCTL。
- 目标为 32 位 Windows 7（原文 Win7 x86 SP1 虚拟机；结构与 EPROCESS 偏移按 x86 布局）。
- SMEP 未启用（Win7 x86 默认无 SMEP，Ring0 可执行用户态 shellcode）。
- 可批量 `CreateEventW` 分配唯一名字的 lpName 字符串用于分页池喷射。

## 利用步骤

1. `CreateFileA("\\\\.\\HackSysExtremeVulnerableDriver", GENERIC_READ|GENERIC_WRITE, ...)` 取得设备句柄；控制码 `0x222033`。
2. 先用 `buf=0xBAD0B0B0` 调 DeviceIoControl：驱动走正规分支 `Callback = UninitializedHeapVariableObjectCallback`（调试输出 `[+] Callback: 0x8D6A3D58`、`[+] Uninitialized Heap Variable Object Callback`），正常返回——确认通道。
3. 改 `buf=0xBAD0B0B1`：`Callback` 为未初始化值（如 0xDD1CB39C），`call dword ptr [eax+4]` 异常——确认可控点。
4. 构造 `lpName` 缓冲（0xF0）：`*(PDWORD)(lpName+0x4)=&ShellCode`，末字节写序号 `i` 使 256 个名字唯一；
5. 循环 256 次 `CreateEventW(NULL, FALSE, FALSE, lpName)` 喷射分页池并保存句柄（防止对象被提前释放/回收）；
6. 以 `buf=0xBAD0B0B1` 触发漏洞：驱动 0xF0 分页池分配回收到喷入的块，`Callback` 变为 &ShellCode → 执行 token 窃取 shellcode；
7. 返回用户态确认：`cmd /c whoami` 输出 `nt authority\system`。参考 windbg 检查点：`!pool 0x909FE380` 见 `*909fe378 size: f8 (Allocated) *Hack`；`u 0x00371040` 为 shellcode（`push ebx; push esi; push edi; pushad; mov eax, fs:[0x124]...`）。

## PoC

```c
// 关键片段（原文 C 代码骨架；Win7 x86 + HEVD）
#define HEVD_IOCTL_UNINITIALIZED_MEMORY_PAGED_POOL 0x222033

HANDLE hDevice = CreateFileA("\\\\.\\HackSysExtremeVulnerableDriver",
    GENERIC_READ | GENERIC_WRITE, NULL, NULL, OPEN_EXISTING, NULL, NULL);

// 1) 先用 0xBAD0B0B0 走合法回调验证
DWORD bReturn; char buf[4] = {0};
*(PDWORD32)buf = 0xBAD0B0B0;
DeviceIoControl(hDevice, 0x222033, buf, 4, NULL, 0, &bReturn, NULL);
```

```c
// 2) CreateEventW 的 lpName 分页池喷射：+0x4 放 shellcode 地址，尾部序号保证名字唯一
for (int i = 0; i < 256; i++) {
    *(PDWORD)(lpName + 0x4) = (DWORD)&ShellCode;
    *(PDWORD)(lpName + 0xF0 - 4) = 0;
    *(PDWORD)(lpName + 0xF0 - 3) = 0;
    *(PDWORD)(lpName + 0xF0 - 2) = 0;
    *(PDWORD)(lpName + 0xF0 - 1) = i;
    Event_OBJECT[i] = CreateEventW(NULL, FALSE, FALSE, lpName);
}

// 3) 触发：UserValue != 0xBAD0B0B0 跳过初始化，直接调未初始化 Callback
*(PDWORD32)buf = 0xBAD0B0B1;
DeviceIoControl(hDevice, 0x222033, buf, 4, NULL, 0, &bReturn, NULL);
```

说明：`lpName` 缓冲的具体分配/字符填充以原文 GitHub 配套代码为准（原文只展示上述循环与偏移）；shellcode 为 Win7 x86 token 窃取 stub，回调里返回后弹 SYSTEM cmd。

## 变体与关联

- 同系列 HEVD 其他漏洞：[[binary-pwn-kernel-hevd-nonpaged-pool-uaf-fake-object-callback]]（非分页池 UAF 假对象回调）、[[binary-pwn-kernel-hevd-arbitrary-write-what-where-token-steal]]、[[binary-pwn-kernel-hevd-arbitrary-write-win7-x64-haldispatchtable-shellcode]]、[[binary-pwn-kernel-hevd-win7-x64-stack-overflow-ret2usr-return-restore]]、[[binary-pwn-kernel-hevd-win7-x86-stack-overflow-ret2usr-token-steal]]。
- 相似未初始化函数指针：[[binary-pwn-kernel-uninitialized-stack-var-fn-pointer-cr4-smep-bypass]]（未初始化栈变量 + 栈布置 + SMEP 绕过）。
- 分页/非分页池喷射的理论与其它载体：[[binary-pwn-kernel-windows-wnf-paged-pool-spray-hole-digging]]、[[binary-pwn-kernel-nonpaged-pool-spray-ntallocatereserveobject-holes]]。
- 提权 shellcode 通用写法：[[binary-pwn-kernel-windows-shellcode-token-steal-eprocess]]。
- 参考：Tarjei Mandt《Kernel Pool Exploitation on Windows 7》（Windows 7 池管理、Lookaside 列表）。
- 边界：需 x86 Win7 + SMEP 关闭；x64 需重算结构与偏移；若 CreateEventW 名字被过滤/分页池布局变化，喷射命中率需重调。

## 检测与防御

- 检测：同一进程批量 `CreateEventW` 大量唯一名字的 Event；`\\\\.\\HackSysExtremeVulnerableDriver` 等测试驱动被非特权进程打开/IOCTL；内核执行用户态地址（无 SMEP 时的回调）；`!pool` 出现异常 f8 块 / 回调指向用户空间。
- 防御：驱动代码对每个分配对象清零初始化并做 NULL 检查后再调回调（HEVD 的 SECURE 分支）；启用 SMEP/SMAP（x64）；设备对象 ACL 限制非特权访问；生产环境不加载 HEVD 等测试驱动；开启 Driver Verifier 的内存初始化检查。
- 修复：分配堆对象后先 `RtlZeroMemory`，或显式初始化 Value/Callback 后再调用；不使用未初始化内存做间接调用。
