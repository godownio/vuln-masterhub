---
id: binary-pwn-kernel-shadow-rop-ntmapuserphysicalpages-shadow-space-rop-smep
title: Windows x64 内核 Shadow ROP：NtMapUserPhysicalPages 喷射内核栈 + x64 影子空间未初始化 0x20 槽承载分片 ROP（add rsp 跳板 → CR4 清 SMEP → 用户 shellcode）
type: scenario
domain: binary
path: binary/pwn/kernel
technique: windows-kernel-shadow-rop-ntmapuserphysicalpages-shadow-space-stack-spray
tags:
- pwn
- kernel
- windows
- x64
- rop
- shadow-space
- stack-spray
- ntmapuserphysicalpages
- smep
- hevd
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1412
  verified_at: '2026-12-20T07:32:42+08:00'
  notes: 已对照原文核对：Shadow ROP 原理（x64 0x20 影子空间未初始化槽）、NtMapUserPhysicalPages 喷射 0x2000 字节（j00ru 2011）、喷射与触发间禁 syscall、v1703 链（4 个影子空间、3 个 add rsp 跳板 0x58/11 filler、0x118/35 filler、0x48/9 filler、pop rcx;0x506f8;mov cr4,rcx;shellcode）均与原文一致；两张截图核对：01.png 内核栈残留 pattern 片段（fffffbb1`1c53c78 等）、02.png PowerShell 输出与 whoami=nt authority\\system；CR4 位已按 Intel SDM 注明 SMEP=bit20（译文写第21位有误）；token 窃取/VirtualAlloc 已注明为图 02 与常规 HEVD 载荷补充；未设 affected_versions（v1703 仅为偏移示例）。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-shadow-rop-ntmapuserphysicalpages-shadow-space-rop-smep/
draft: false
kb_aliases:
- Shadow ROP
- 影子 ROP
- 影子空间 ROP
- 内核影子空间承载 ROP 链
- NtMapUserPhysicalPages 内核栈喷射 ROP
- x64 shadow space ROP
- HEVD TypeConfusion ROP 提权
---

## 一句话结论

在 Windows 10 x64 上，当漏洞只能劫持内核执行的函数指针/指令指针（如 HEVD TypeConfusion 经 `DeviceIoControl` 调用用户提供的函数指针），却无法把数据写到内核栈时：先用 `NtMapUserPhysicalPages` 把 0x2000 字节可控数据喷射到内核栈（j00ru stack spray），触发漏洞前经过的每层函数调用都会在 x64 调用约定的 0x20 字节影子空间（home space）里留下未初始化槽位，部分喷射内容以"碎片"形式存活；用循环模式串（metasploit pattern）量出存活碎片的偏移后，把分片 ROP 链按这些偏移摆好，由 `add rsp,0x58/0x118/0x48; ret` 跳板跳过空洞串起整条链，最后 `pop rcx; ret` + `mov cr4, rcx; ret` 清 SMEP 再跳用户态 shellcode，实现 Ring0 提权。

## 原理

- **为什么需要 Shadow ROP**：Ring0 漏洞的两种可利用类型是任意读写（Write-What-Where）与控制执行流；对只给控制执行流的漏洞（UAF、类型混淆），若没有栈溢出等"可把 payload 拷进内核栈"的路径，ROP 链就没有地方放、RSP 也指不到它。本例 HEVD TypeConfusion 只需 `DeviceIoControl` 让内核调用用户提供的函数指针即可控 RIP，但没有内核栈写入原语。
- **x64 影子空间**：Microsoft x64 调用约定要求调用者在 `call` 前于栈上分配 32 字节（0x20）影子空间存放 RCX/RDX/R8/R9 的"家"，被调函数用不完时剩余部分保持未初始化。因此每个函数调用帧里都存在一块"未初始化且不会被正常写入"的槽。
- **内核栈喷射**：`NtMapUserPhysicalPages` 在声明栈上数组 `StackArray` 后逐项拷贝用户数组；以适当页数调用可把最多至少 0x2000 字节的任意数据留在内核栈上（j00ru 2011 的 Windows kernel stack spraying）。喷射与触发之间不能插入任何系统调用（例如脚本语言访问堆/内存就可能触发 syscall，把喷射内容覆盖掉）。
- **碎片化命中**：喷射后触发 `NtMapUserPhysicalPages → DeviceIoControl → 各层调用 → 被劫持函数指针` 的调用链，中间每个调用都会在栈上写返回地址与局部变量，把大部分喷射区冲掉；但影子空间里"未初始化"的部分不会被写，喷射的 8 字节字会残留在离栈顶固定偏移处。用循环模式串喷射后触发、在 WinDbg 里看内核栈（原文截图可见 fffffbb1`1c53c78 等地址处残留的模式串字节 4a347a4a317a4a30…），即可标定这些空槽的地址偏移，把 ROP 链的每一小段精确摆进这些槽。
- **跳板串联**：碎片槽之间隔着被调用链写满的返回地址/局部变量，故用 `add rsp, X; ret` 类 gadget 抬高栈顶跨过空洞，用 `0x4141414141414141` 填充不关心的槽位（原文 Win10 v1703 x64 用 4 个影子空间、3 个 `add rsp` 跳板：`add rsp,0x58;ret`（11 个 filler）、`add rsp,0x118;ret`（35 个 filler）、`add rsp,0x48;ret`（9 个 filler））。
- **SMEP 与收尾**：`pop rcx; ret` 装入写回 CR4 的值（原文 0x506f8，其 CR4.SMEP 位即 bit20 为 0；原文译文写作"第 21 位"，按 Intel SDM SMEP 为 CR4 bit 20、SMAP 为 bit 21），`mov cr4, rcx; ret` 在内核态执行后 SMEP 被关闭，随后返回到用户态 shellcode 地址（图 02 显示 `Shellcode allocated`/`Ad-hoc code allocated`，常规为 `VirtualAlloc` 分配的 RWX 页并在 Ring0 执行 token 窃取 shellcode），`whoami` 变 `nt authority\system`。gadget 地址按 `kernel_base + 偏移` 计算（KASLR 需先泄露内核基址；原文 v1703 偏移示例：0x68464f、0x11c667、0x597b、0x1f081e、0x108552，KVA Shadow 也会影响用户页是否可被内核取指，详见关联卡）。
- **能力边界**：这是"给 RIP 控制无栈写"的利用模板；若漏洞本身能写内核栈（栈溢出）则直接铺链即可，无需 shadow ROP。v1703 的具体偏移与 gadget 随系统版本/补丁变化。

## 触发条件

- 有 Ring0 级控制指令指针/函数指针的漏洞原语（类型混淆、UAF 等），且无法直接把数据写到内核栈。
- 内核处于 x64 环境；攻击者能调 `NtMapUserPhysicalPages`（非特权用户可用）并在同线程紧邻触发漏洞。
- 知道内核基址（KASLR 泄露）以便按偏移取 gadget；能分配用户态可执行页（且目标允许清 SMEP/关 KVA Shadow，或改用内核态载荷）。
- 喷射与触发之间不能有破坏内核栈的系统调用（脚本语言需注意隐式 syscall，原文计划即 `NtMapUserPhysicalPages (喷射) -> DeviceIoControl (触发) -> ROP (pwn)`）。

## 利用步骤

1. 确认漏洞原语：如 HEVD TypeConfusion，`DeviceIoControl` 直接调用用户传入的函数指针（RIP 可控），但无栈写。
2. 构造 0x2000 字节循环模式串（metasploit pattern），同线程先 `NtMapUserPhysicalPages` 喷射再 `DeviceIoControl` 触发；在 WinDbg 内核栈上（或被劫持 RIP 时的栈）查看残留的 pattern 片段及其地址偏移。
3. 由残留位置算出影子空间空槽偏移；把"链节"（gadget 对）放入这些偏移，槽与槽之间用 `add rsp, X; ret` 跳板 + 0x41 filler 跨过被写坏的区域。
4. 在链尾放 `pop rcx; ret` → 写回 CR4 值 0x506f8（清 SMEP 位）→ `mov cr4, rcx; ret` → 用户态 shellcode 地址（RWX 页，内含 token 窃取）。
5. 把 `kernel_base + 各 gadget 偏移` 填入对应槽位，喷射→触发；验证 `whoami` 为 `nt authority\system`。
6. 若目标开启 KVA Shadow 导致用户页在内核页表不可执行，或 SMAP/hvci 限制 CR4 写，需改用内核态可执行内存载荷（见关联卡）。

## PoC

原文给出的 v1703 x64 chain 片段（`kernel_base + 偏移` 为原文示例值，gadget 取自 nt 内核映像）：

```python
chain = b""
chain += struct.pack('<Q', kernel_base + 0x68464f)    # add rsp, 0x58; ret;
chain += struct.pack('<Q', 0x4141414141414141) * 11   # filler
chain += struct.pack('<Q', kernel_base + 0x11c667)    # add rsp, 0x118; ret;
chain += struct.pack('<Q', 0x4141414141414141) * 35   # filler
chain += struct.pack('<Q', kernel_base + 0x597b)      # pop rcx; ret;
chain += struct.pack('<Q', 0x506f8)                   # rcx -> CR4（SMEP 位 0）
chain += struct.pack('<Q', kernel_base + 0x1f081e)    # add rsp, 0x48; ret;
chain += struct.pack('<Q', 0x4141414141414141) * 9    # filler
chain += struct.pack('<Q', kernel_base + 0x108552)    # mov cr4, rcx; ret;
chain += struct.pack('<Q', shellcode_addr)            # 用户态 RWX shellcode
```

```text
# 原文 PowerShell 复现输出（img/02.png）
> python .\Desktop\TypeConfusion_v2.00.py
[+] Device opened successfully: \\.\HackSysExtremeVulnerableDriver
[+] Kernel base address: 0xfffff80045012000
[+] Shellcode allocated at 0x00000000014d0000
[+] NtMapUserPhysicalPages = 0x00007ffe39d174d0
[+] DeviceIoControl = 0x00007ffe39ad3320
[+] Executing ad-hoc code
> whoami
nt authority\system
```

完整 Python PoC 原文给的是 GitHub 链接（未在文中展开）；文中只贴了上面的最终链。

## 变体与关联

- 关联：[[binary-pwn-kernel-hevd-uninitialized-stack-var-ntmapuserphysicalpages-stack-spray-lpe]]——同为 `NtMapUserPhysicalPages` 内核栈喷射，但那是 Win7 x86 未初始化栈变量（Callback 取到喷射值直接执行用户 shellcode，无 SMEP、无影子空间 ROP）；本卡是 x64 + SMEP 下用影子空间槽位承载分片 ROP。
- 关联：[[binary-pwn-kernel-windows-smep-bypass-cr4-rop]]——`pop rcx; ret` + `mov cr4, rcx; ret` 清 CR4.SMEP 的通用 SMEP 绕过卡（含 CR4 位与 KVA Shadow 讨论）；本卡把该收尾链嵌入影子空间分片布局。
- 关联：[[binary-pwn-rop-rsp-adjust-gadget-skip-null-constrained-overflow-region]]、[[binary-pwn-kernel-stack-pivot-mov-esp-userland-fake-stack]]——`add rsp,X;ret` 跳板与栈迁移的同类思路（不同场景）。
- 变体：跳板 gadget 可换成等价 `add rsp, imm; ret` / `pop; ret` 序列，按实际崩溃现场 pattern 残留调整 filler 数量；无 SMEP 时（如 Win7 x86）可直接把影子空间槽位填成用户 shellcode 地址省去 CR4 链；开启 KVA Shadow 时清 SMEP 后仍需内核态可执行载荷（RWX vmalloc/非分页池）。
- 边界：KASLR 未泄露、喷射与触发间有 syscall、调用链深度变化使偏移失效、hvci/CFG/CET 等新缓解会破坏该链。

## 检测与防御

- 防御：开启并保持 SMEP/SMAP、KASLR、KVA Shadow、HVCI/VBS、CFG/CET；内核驱动修复类型混淆（校验对象类型与函数指针来源）；禁止非特权用户以可预测方式调用 `NtMapUserPhysicalPages` 之外的内核栈用户可控大数组（内核栈随机化/初始化栈）。
- 检测：崩溃转储或 ETW 中出现 `0xFC` 蓝屏且 Arg1 指向用户态地址；`NtMapUserPhysicalPages` 与 `DeviceIoControl` 紧邻调用（同线程、时间差极小）的可疑序列；内核栈上出现循环模式串（metasploit pattern）残留或大量 `0x4141414141414141`；CR4 被异常改写/内核返回链出现 nt 模块中段 gadget 地址。
