---
id: binary-pwn-stack-win-shareduserdata-kifastsystemcall-syscall-dep-bypass
title: Windows 32 位 ROP 绕过 DEP：经 SharedUserData 固定地址 0x7FFE0300 的 SystemCallStub 跳 KiFastSystemCall（mov edx,esp; sysenter）直接发起系统调用，把数据页改为可执行
type: scenario
domain: binary
path: binary/pwn/stack
technique: win-shareduserdata-kifastsystemcall-syscall-dep-bypass
tags:
- pwn
- stack
- windows
- dep
- rop
- shareduserdata
- kifastsystemcall
- sysenter
- syscall
- mitigation-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1526
  verified_at: '2026-12-22T11:14:51+08:00'
  notes: 已对照原文 WinDbg 记录核对：ROP 尾 rsaenh!HmacCheck+0x2c3 jmp dword ptr [ebx]（ebx=0x7ffe0300、eax=0x8f）→ ntdll!KiFastSystemCall（mov edx,esp; sysenter），返回 EIP=0x68031460，页 0x68031000-0x68032000 变 PAGE_EXECUTE_READWRITE；原文未注明 eax=0x8f 对应服务名，卡内已注明不猜测；KUSER_SHARED_DATA 机制背景与原文引用一致。未验证点：PoC 未复跑。
url: /docs/binary/pwn/stack/binary-pwn-stack-win-shareduserdata-kifastsystemcall-syscall-dep-bypass/
draft: false
kb_aliases:
- SharedUserData DEP 绕过
- '0x7FFE0300'
- SystemCallStub
- KiFastSystemCall
- sysenter ROP
- KUSER_SHARED_DATA 系统调用
- shareduserdata bypass DEP
- 固定地址 syscall 绕过 DEP
---

## 一句话结论

32 位 Windows 每个进程都把 KUSER_SHARED_DATA 只读页固定在 0x7FFE0000，其中 0x7FFE0300 处是系统调用入口指针（SystemCallStub，指向 `ntdll!KiFastSystemCall`）；栈溢出控制 EIP 后，ROP 链不必泄露任何模块地址，只要把 eax 设为服务号、按 NT 调用约定在栈上布好参数，再 `jmp dword ptr [0x7FFE0300]`，就会经 `mov edx,esp; sysenter` 发起系统调用（原文用它将目标页改成 PAGE_EXECUTE_READWRITE），返回后跳入已可执行的数据区 shellcode，从而绕过 DEP。

## 原理

- KUSER_SHARED_DATA 是内核与用户态共享的只读数据页，固定映射在 0x7FFE0000，不受 ASLR 影响；32 位 x86 上 0x7FFE0300（SystemCallStub）保存 `ntdll!KiFastSystemCall` 的地址，ntdll 的 `Nt*` 桩就是 `mov eax,<服务号>; mov edx,7FFE0300h; call dword ptr [edx]; ret`。
- `KiFastSystemCall` 只有 `mov edx, esp; sysenter` 两条指令：eax 传系统调用号，edx 传用户栈指针，参数按 NT 调用约定放在栈上；内核执行完后经 `KiFastSystemCallRet` 返回用户态，eax 为 NTSTATUS。
- 因此在 ROP 链里，只要能用 gadget 把 eax 设成目标服务号并摆好参数，最后 `jmp dword ptr [0x7FFE0300]`（或 `call`）就能发起任意系统调用：不需要 kernel32/ntdll 导出地址，不受用户态 API hook 影响，也不依赖模块基址是否随机（0x7FFE0300 及其中的指针由内核写好）。
- 原文案例（CVE-2017-7269，IIS 6.0 WebDAV 的 ROP 利用）：经 rsaenh.dll 的 gadget 链后执行 `rsaenh!HmacCheck+0x2c3: jmp dword ptr [ebx]`，此时 ebx=0x7ffe0300、eax=0x8f（寄存器快照）；进入 `ntdll!KiFastSystemCall`（7c8285e8：`mov edx,esp; sysenter`）；sysenter 返回后 EIP=0x68031460，调试器显示 0x68031000–0x68032000 页的 Protect 已变为 `PAGE_EXECUTE_READWRITE`（原文“有了可执行权限”），随后执行 alpha shellcode。
- 原文未注明 eax=0x8f 对应的系统调用名，只给出寄存器与结果（该页被改为可执行）；服务号按目标系统版本查表（改页保护或分配虚拟内存一类）。
- 前提：32 位 Windows（Windows XP / Server 2003 / 7 x86；x64 上对应 0x7FFE0308 与 `syscall` 指令，机制不同）；原文环境为无 ASLR 的 Windows Server 2003 R2。

## 触发条件

- 32 位 Windows 目标存在可控 EIP 的栈溢出（或等价控制流劫持），可在栈上布置 ROP 链；
- 已知目标系统版本的系统调用号（eax 取值）与参数布局；
- DEP 已启用（否则无需绕过）；gadget/缓冲区地址可预测（无 ASLR）或已泄露；
- 代码在 ring3 用户态执行（sysenter 的用户态入口）。

## 利用步骤

1. 确认目标为 32 位 Windows 且可控制 EIP；按目标版本查所需服务号（如改页保护的 NtProtectVirtualMemory、分配可执行内存的 NtAllocateVirtualMemory）。
2. 用 ROP gadget 按 NT 系统调用约定把参数与返回地址布在栈上（KiFastSystemCall 会用 `mov edx,esp` 把当前栈指针交给内核）。
3. 用 gadget 把 eax 置为服务号。
4. 链尾 `jmp dword ptr [0x7FFE0300]`（原文为 `jmp dword ptr [ebx]`，ebx=0x7ffe0300）→ `ntdll!KiFastSystemCall` → `sysenter`。
5. 返回后（eax=NTSTATUS）继续 ROP，跳到已被改为可执行的缓冲区/新分配的可执行内存执行 shellcode。

## PoC

```asm
; 32 位 x86：ROP 链尾部“经 SharedUserData 直接 syscall”的写法
; 前提：eax = 目标服务号，栈已按该 NT 系统调用的参数约定布置
jmp  dword ptr ds:[0x7FFE0300]   ; -> ntdll!KiFastSystemCall: mov edx, esp; sysenter
; 返回后 eax = NTSTATUS，继续 ROP 跳入已可执行的 shellcode

; 原文 ROP 中的等价片段（寄存器快照）：
;   ebx = 0x7FFE0300, eax = 0x8F
;   rsaenh!HmacCheck+0x2c3: jmp dword ptr [ebx]
;   -> ntdll!KiFastSystemCall (7c8285e8): mov edx, esp; sysenter
;   -> 返回 EIP=0x68031460，页 0x68031000-0x68032000 变为 PAGE_EXECUTE_READWRITE
```

## 变体与关联

- 其他 Windows DEP 绕过路线：Ret2Libc 调 VirtualProtect/VirtualAlloc 见 [[binary-pwn-stack-win-dep-ret2libc-virtualprotect-bypass]]；pushad 布局 SetProcessDEPPolicy 见 [[binary-pwn-stack-win-dep-setprocessdeppolicy-pushad-rop]]。本卡是“不经 API、用固定地址 SystemCallStub 直接 syscall”的路线。
- 同源用法：在用户态调无导出的 NT 服务（如 `mov eax, 0x1226; mov edx, 0x7FFE0300; call dword ptr [edx]` 调 NtUserSetImeInfoEx），见 [[binary-pwn-kernel-cve-2018-8120-setimeinfoex-null-page-lpe]] 等内核利用卡；64 位 WoW64 直接系统调用见 [[pentest-c2-wow64-fs-c0-kifastsystemcall-direct-syscall]]。
- 该手法被用于 CVE-2017-7269 的 ROP 链（栈迁移→ROP→syscall 改页→alpha shellcode），见 [[web-dotnet-iis-cve-2017-7269-two-stage-overflow-gs-bypass-vtable-hijack]]。
- 变体：x64 上对应 KUSER_SHARED_DATA 的 0x7FFE0308 字段与 `syscall` 指令（r10 传参数），机制不同；不支持 sysenter 的 x86 CPU 上内核把 0x7FFE0300 指向走 int 2E 的桩。
- 边界：依赖 0x7FFE0000 固定映射与 32 位调用约定；服务号必须匹配目标版本，否则崩溃；ROP 链自身地址仍需可预测或已泄露。

## 检测与防御

- 检测：内核态/EDR 监控把数据页改为 RWX 的系统调用（用户态 API hook 可被直接 syscall 绕过，需内核回调或 ETW 级监控）；崩溃转储中 EIP 指向堆/栈；内存扫描发现 RWX 页。
- 防御：DEP AlwaysOn（64 位）、ASLR（让 ROP gadget 与缓冲区地址不可预测）、CFG、/GS；避免 RWX 页；升级到 64 位系统（syscall 机制与地址空间随机化不同）。
