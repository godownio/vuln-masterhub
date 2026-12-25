---
id: code-analysis-reverse-windows-kpti-kvas-user-page-table-syscall-hook
title: KPTI/KVA Shadow 用户页表 Hook：改用户页表中 KVASCODE 的 PTE 重定向 ring3→ring0 入口（KiSystemCall64Shadow）以绕过 PatchGuard
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: kpti-kvas-user-page-table-kvascode-syscall-hook
tags:
- windows
- kernel
- driver
- hook
- kpti
- kvas
- patchguard
- syscall
- page-table
- hvci
- vbs
- x64
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
affected_versions: Windows 7 / 8.1 / 10（含 RS4，研究基于 Windows 10 RS4 x64）及相应 Windows Server 版本（KVAS 已移植到所有受支持版本）；Windows 10 RS5（build 17655 预览起）按建议修复
verification:
  verified_by: verifier-V1410
  verified_at: '2026-12-20T06:28:12+08:00'
  notes: 已对照原文全文与4张截图核对：页表结构、转换入口反汇编（KiSystemCall64Shadow）、hook 前后代码与图3/图4一致（已把 PoC 中 mov 操作数顺序按图3修正为 gs:_KPCR.Prcb.UserRspShadow, rsp）；affected_versions 依据原文明确表述（研究基于 Windows 10 RS4 x64，KVAS 已移植到所有受支持版本，适用于 Windows 7/8.1 及相应 Server 版本，RS5 build 17655 起修复）；原文未给出实现代码，PoC 为原文反汇编引用，已注明无完整 PoC；原文称已向 MSRC 反馈并被确认、RS5 修复，属已被确认的研究技术而非未打通
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-kpti-kvas-user-page-table-syscall-hook/
draft: false
kb_aliases:
- 利用 KPTI 绕过 PatchGuard
- KVASCODE Hook
- 用户页表 Hook
- KVA Shadow 绕过 PatchGuard
- KiSystemCall64Shadow hook
- KPTI syscall 入口 hook
- KVA Shadow 页表 hook
---

## 一句话结论

Windows 启用 KPTI（Kernel Virtual Address Shadow，KVAS）后，ring 3→ring 0 的转换入口（`nt!KiSystemCall64Shadow` 等位于 `KVASCODE` section 的代码）会分别映射到内核页表和用户页表；攻击者（已具备 ring 0 执行/驱动加载能力）可以修改**用户页表**中 `KVASCODE` 页的 PTE 使其指向自己的代码副本，从而在系统调用/中断转换瞬间劫持内核入口逻辑，而不改动 `ntoskrnl` 的内核页表映射——PatchGuard 监测内核代码与关键结构，对用户页表透明，因此发现不了这种 hook。

## 原理

- **KVA Shadow（KPTI 的 Windows 实现）**：进程虚拟地址空间被拆成内核页表和用户页表两套。内核页表映射完整地址空间（用户+内核），用户页表只映射 ring 3 及 ring 0 转换所需的最小内核空间；不同进程的用户页表通过把不同 PML4 项指向共同 PDP 表来共享最小内核映射与用户地址空间。
- **转换入口落在 `KVASCODE`**：ring 3↔ring 0 的转换代码位于 `ntoskrnl.exe` 的 `KVASCODE` section，被映射到用户页表与内核页表中的同一虚拟地址（以及 KPRCB 末尾的栈/专用区域）。图 3 的 `KiSystemCall64Shadow` 先 `swapgs`、保存用户 RSP、取 `gs:_KPCR.Prcb.KernelDirectoryTableBase`，再 `bt gs:_KPCR.Prcb.ShadowFlags, 1; jb ...`，需要时执行 `mov cr3, rsp` 切换到内核页表。
- **PatchGuard 的盲区**：PatchGuard（Kernel Patch Protection）监控 `ntoskrnl`、`HAL`、`NDIS` 的代码以及 IDT、SSDT 等关键结构的修改。但内核没有被映射进用户页表，ring 3↔ring 0 转换期间 PatchGuard 无法运行；用户页表中的内核地址空间对 PatchGuard 透明。于是只改用户页表里 `KVASCODE` 的映射，就能拦截用户模式下触发的 ring 0 系统服务调用与中断，而 `ntoskrnl` 的内核页面一个字节都没被改，不会触发校验。
- **访问用户页表**：内核态可直接访问物理内存。从线程用户态上下文的 `EPROCESS.Pcb.UserDirectoryTableBase` 或 `CR3` 取得用户页表物理地址后，PTE 重映射与页表遍历变得简单：将 PTE 置有效来分配内存、改 PFN 来换页，需要读写时用同样方式把页面映射回内核页表。
- **内存管理与代码执行（ROP 切页表）**：`KVASCODE` section 空间有限。先修改用户页表中该 section 的映射，让 `KVASCODE` 虚拟地址指向攻击者控制的物理页，即可腾出相关函数供自定义代码使用。但攻击者代码不在内核页表中，切页表前不能直接跳入；做法是 ROP——在用户页表重映射的页面中放一个 CR3 分配 gadget，其 `ret` 指令在用户/内核两个地址空间重合，即使改了页表 `ret` 也会继续执行。图 4 展示 hook 后入口：保存原值后把驱动地址（`PatchguardBypass!syscall_msr_entry`）压栈，跳入原函数路径，末尾 `mov cr3, r14; ret` 完成切回内核页表并落到驱动代码。
- **VBS/HVCI 处理**：启用基于虚拟化的代码完整性（HVCI）后内核无法运行未签名代码，动态创建 hook 会被阻止，需把 hook 代码直接编译进驱动，并预先知道每个页面函数的位置（`KVASCODE` 大小未变且空间足够，可做固定偏移布局；运行期数据可放在用户页表中固定偏移映射的数据页）。另在启用 VBS 的主机上 root 分区会使用 `int 2e` 而非 `syscall`/`sysenter`，hook 点需相应考虑。
- **缓解措施**：PatchGuard 应校验内核页表与用户页表中 `KVASCODE` 页面 PTE 的 PFN 是否相同，保证最小内核地址空间中的代码与实际内核空间代码一致（微软在 Windows 10 RS5 采纳并引入了修复）。

## 触发条件

- 目标为 x64 Windows 且启用了 KVA Shadow/KPTI（受 Meltdown 影响的 CPU + 相应 Windows 版本）。
- 攻击者已能在 ring 0 执行代码（加载签名/未签名驱动、BYOVD 或已有内核漏洞利用），并能访问物理内存/页表。
- PatchGuard 正在运行，且目标尚未包含「校验用户页表 `KVASCODE` PTE PFN 一致性」的修复（RS5 之前）。
- 目标未启用会阻止此类页表修改的强虚拟化保护，或攻击者已绕过（启用 HVCI/VBS 时需改为驱动内预编译代码与固定偏移布局）。

## 利用步骤

1. 确认目标启用 KVAS/KPTI；从 `EPROCESS.Pcb.UserDirectoryTableBase` 或当前线程 `CR3` 获取用户页表物理地址。
2. 在核心态下映射用户页表页并遍历/修改 PTE，使 `KVASCODE` 虚拟地址在**用户页表**中指向攻击者控制的物理页（内核页表原映射保持不动）。
3. 在用户页表中重映射额外页面，放置 hook 代码与 CR3 切换 gadget（其 `ret` 指令须在用户/内核两个地址空间重合）。
4. 反汇编 `KiSystemCall64Shadow` 入口（图 3），按图 4 改写用户页表侧副本：保存当前值 → 压入驱动入口地址 → 恢复原寄存器 → 跳到原函数中切页表前的路径，由末尾 `mov cr3, rXX; ret` 切回内核页表后进入驱动代码。
5. 在驱动中实现拦截/监控逻辑；若启用 HVCI，将 hook 代码编入驱动并用固定偏移布局，运行期数据放到用户页表固定偏移映射的数据页。
6. 在启用 VBS 的主机上同时覆盖 root 分区使用的 `int 2e` 路径。
7. 验证系统调用/用户模式中断被成功拦截且不触发 PatchGuard（原文 PoC 已提交 MSRC 确认，RS5 build 17655 起修复）。

## PoC

无完整 PoC（原文为研究性披露，未给出实现代码）。关键反汇编（图 3、图 4）：

```asm
; 原始 nt!KiSystemCall64Shadow（启用 KVAS，图 3）
KiSystemCall64Shadow proc near
    swapgs
    mov     gs:_KPCR.Prcb.UserRspShadow, rsp
    mov     rsp, gs:_KPCR.Prcb.KernelDirectoryTableBase
    bt      gs:_KPCR.Prcb.ShadowFlags, 1
    jb      short using_kernel_page_table
    ...
    mov     cr3, rsp              ; switch to kernel page table
```

```asm
; 用户页表侧的 hook 形态（图 4 示意）
fffff801`fdef9100 swapgs
fffff801`fdef9103 mov     qword ptr gs:[7010h], rsp
fffff801`fdef910c mov     rsp, qword ptr gs:[7020h]
fffff801`fdef9115 push    r14              ; save current value
fffff801`fdef9117 mov     r14, offset PatchguardBypass!syscall_msr_entry
fffff801`fdef9121 push    r14              ; set our driver address on the stack
fffff801`fdef9123 mov     r14, qword ptr gs:[7000h]
fffff801`fdef912c jmp     nt!KiSystemCall64Shadow+0x2b3
...
fffff801`fdef93e4 mov     cr3, r14         ; switch to kernel page table
fffff801`fdef93e8 ret                      ; ret to driver code
```

## 变体与关联

- **同类 Windows 内核 hook**：[[code-analysis-reverse-windows-kisystemcall64-lstar-msr-hook]]（改写 `IA32_LSTAR` MSR 指向复制的 KiSystemCall64 + 伪造 SSDT/Shadow SSDT）、[[code-analysis-reverse-windows-pte-hook-page-table-isolation-inline-hook]]（按进程伪造 PML4/PDPT/PD/PT 做 inline Hook，同样以规避 PatchGuard 为目标）、[[code-analysis-reverse-windows-ring0-inline-hook-ntopenfile-e9-trampoline]]（Ring0 inline hook）。
- **KPTI/KVAS 相关**：[[binary-pwn-kernel-windows-kvas-nonpaged-pool-executable-shellcode-rop]]（KVA Shadow 下用户页 NX 的绕过执行）、[[binary-pwn-kernel-kpti-bypass-swapgs-restore-trampoline]]（Linux KPTI 下 ROP 返回用户态的 trampoline）、[[code-analysis-reverse-windows-idt-hook-gdt-descriptor-selector-bypass]]。
- **变体**：原文指出相关技术同样适用于使用 KPTI 的其他主流系统（如 Linux、macOS）；启用 HVCI 时把代码编进驱动、处理 `int 2e` 路径；也可只做系统调用监控而不改语义。
- **边界**：目标未启用 KVAS、PatchGuard 已加入用户页表 `KVASCODE` PTE PFN 校验（RS5 起）、HVCI 阻止动态内核代码、驱动无法驻留内核时，本技术不成立或失效。

## 检测与防御

- **检测**：比对内核页表与用户页表中 `KVASCODE`/`KiSystemCall64Shadow` 页 PTE 的 PFN 是否一致（即原文建议的修复点）；监控对用户页表物理页的写入、`EPROCESS.Pcb.UserDirectoryTableBase`/CR3 关联页的异常修改；驱动加载与签名审计；系统调用入口行为与其它进程/基线的差异；异常非分页内存与页表页修改。
- **防御**：启用 VBS/HVCI、Secure Boot 与驱动签名强制；安装 Windows 10 RS5（build 17655 起）及后续补丁，为 PatchGuard 增加用户页表 `KVASCODE` PTE 校验；最小化可加载驱动面，防止 BYOVD；限制未签名驱动加载。
- **应急**：发现无蓝屏的可疑内核行为与未知驱动时提取内存镜像，核查页表与 `KVASCODE` 映射完整性和驱动列表。
