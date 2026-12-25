---
id: code-analysis-reverse-windows-idt-hook-gdt-descriptor-selector-bypass
title: 改 IDT 门描述符段选择子指向自建 GDT 描述符：键盘中断 HOOK 保持 IDT 偏移不变，绕过只查 IDT 的检测
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: idt-hook-gdt-descriptor-selector-redirect
tags:
- reverse
- windows
- kernel
- rootkit
- hook
- idt
- gdt
- evasion
- pchunter
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1255
  verified_at: '2026-12-14T14:59:06+08:00'
  notes: 已对照原文与图15-25核对：SIDT 取 IDT[0x93]、SGDT 取 GDT 基址、CR0.WP 开关、复制 GDT[1] 到索引 0x15（选择子 0xA8）、Base=Hook-原函数 的偏移构造、IDT 偏移保持不变而 GDT 页仍可被 PCHunter 看到，均与原文一致；原文代码为伪代码/片段且端口层 HOOK 未复现，PoC 为修正后的概念骨架，未编译加载。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-idt-hook-gdt-descriptor-selector-bypass/
draft: false
kb_aliases:
- IDT HOOK 绕过 PCHunter
- GDT 段描述符 HOOK
- 段选择子重定向 IDT
- 键盘中断 HOOK
- IDT 检测绕过
- SIDT/SGDT 内核 HOOK
---

## 一句话结论

常规 IDT HOOK 直接改写 IDT 表项里的中断处理函数偏移，容易被 PCHunter 等工具对比 IDT 表项与原始函数发现；改为保持 IDT[0x93] 的偏移字段仍指向原键盘中断处理函数，只把门描述符的段选择子改成指向一个自建 GDT 代码段描述符，并让该描述符的基址等于「HOOK 地址 − 原处理函数地址」，CPU 按「段基址 + 偏移」解析后落到 HOOK，而 IDT 表项偏移看起来未变，从而绕过只检查 IDT 偏移的检测；但新增的 GDT 描述符仍会被 PCHunter 的 GDT 页看到。

## 原理

- **中断解析链**：中断/异常发生时 CPU 按向量号查 IDT 门描述符，取其中的段选择子，再用选择子（TI=0 查 GDT，TI=1 查 LDT）找到段描述符，最终 `处理函数地址 = 段基址 + 门描述符中的偏移`。IDT HOOK 的常规做法是改门描述符的偏移；本手法改的是选择子/段基址这一层。
- **为什么能绕过 IDT 检测**：安全工具通常读取 IDT 表项，检查目标中断的偏移是否仍等于系统原始处理函数（或是否落在合法内核代码范围）。本手法把 IDT 表项偏移保持为原始处理函数地址，只把选择子换成指向自建 GDT 描述符；工具若不继续解析选择子对应的段基址，就看不到实际跳转目标。
- **构造方式**：`SIDT` 读 IDTR 得到 IDT 基址与长度，读取 `IDT[0x93]`（键盘中断向量）的偏移与选择子；`SGDT` 读 GDTR 得到 GDT 基址；关闭 CR0.WP 后，把 `GDT[1]`（标准代码段描述符）复制到一个未使用的 GDT 槽位（示例索引 0x15，选择子 0xA8），把该描述符的 `BaseLow/BaseMid/BaseHi` 改为 `HookAddr - OriginalHandlerAddr`；再把 `IDT[0x93].selector` 改为新槽位选择子，恢复 CR0.WP。
- **跳转计算**：CPU 解析得到 `新段基址 + IDT 原偏移 = (HookAddr - OriginalHandlerAddr) + OriginalHandlerAddr = HookAddr`，因此实际执行 HOOK；HOOK 为裸函数，内部先执行原处理函数逻辑或 `CALL` 原地址后再返回，保证键盘中断仍能正常工作。
- **边界**：多核 CPU 可能每核有独立 IDT/GDT，`SIDT/SGDT` 只读当前核；只改当前核会出现其他核行为不一致。x64 的 PatchGuard 会保护 IDT/GDT，32 位目标或未启用相应保护的场景才可行。该手法只骗过 IDT 偏移检查，不隐藏 GDT 中新增的代码段描述符，GDT 枚举仍能发现。

## 触发条件

- 已取得 Ring0 驱动执行能力（测试签名、签名驱动滥用、BYOVD 或内核漏洞）。
- 目标为 32 位 Windows 或未受 PatchGuard 保护 IDT/GDT 的环境（文章调试地址为 32 位内核空间）。
- 需要 HOOK 的中断向量已知（键盘为 0x93），且能在 GDT 中找到空闲槽位并安全写入。
- 检测方只做 IDT 表项偏移/地址校验，未解析段选择子与 GDT 描述符基址。

## 利用步骤

1. `SIDT` 读取 IDTR（48 位：32 位基址 + 16 位限长），按 `MAKELONG(LowBase, HighBase)` 得到 IDT 基址；读取 `IDT[0x93]` 的 `LowOffset/HiOffset/selector`，`MAKELONG` 还原原处理函数地址。
2. `SGDT` 读取 GDTR 得到 GDT 基址；选择一个未使用且索引低 3 位为 0 的槽位（如索引 0x15，选择子 0xA8）。
3. 关闭 CR0.WP（`mov eax, cr0; and eax, ~0x10000; mov cr0, eax`），把 `GDT[1]` 的 8 字节描述符复制到目标槽位。
4. 计算 `Delta = HookAddr - OriginalHandlerAddr`，把目标描述符的 `BaseLow`（bit0-15）、`BaseMid`（bit16-23）、`BaseHi`（bit24-31）写为 `Delta` 的对应字节；保持 DPL/Type 等属性与代码段一致。
5. 把 `IDT[0x93].selector` 改为新槽位选择子；恢复 CR0.WP。
6. 验证：在 HOOK 函数下断点，触发键盘中断应进入 HOOK；再用 PCHunter 查看 IDT 页与 GDT 页，确认 IDT 偏移未变、GDT 新增描述符可见。
7. 卸载：把 `IDT[0x93].selector` 还原为原选择子，必要时恢复 GDT 槽位。

## PoC

按文章逻辑重写的骨架（文章代码为伪代码/片段，存在函数签名与 SGDT 缓冲区解析不一致等问题，以下为修正后的概念代码，未编译/加载）：

```c
typedef struct _IDTR { USHORT limit; USHORT lowBase; USHORT highBase; } IDTR, *PIDTR;
typedef struct _IDTENTRY {
    USHORT LowOffset; USHORT selector;
    unsigned char retention:5, zero1:3, gate_type:1, zero2:1,
                  interrupt_gate_size:1, zero3:1, zero4:1, DPL:2, P:1;
    USHORT HiOffset;
} IDTENTRY, *PIDTENTRY;

ULONG GetIdtBase(VOID) {
    IDTR idtr; __asm SIDT idtr;
    return MAKELONG(idtr.lowBase, idtr.highBase);
}

ULONG GetHandler(ULONG vector) {
    PIDTENTRY idt = (PIDTENTRY)GetIdtBase();
    return MAKELONG(idt[vector].LowOffset, idt[vector].HiOffset);
}

NTSTATUS InstallGdtIdtHook(ULONG vector, PVOID hook) {
    ULONG idtBase = GetIdtBase();
    PIDTENTRY gate = &((PIDTENTRY)idtBase)[vector];
    ULONG orig = MAKELONG(gate->LowOffset, gate->HiOffset);

    unsigned char gdtr[6]; __asm SGDT gdtr;
    ULONG gdtBase = *(ULONG*)(gdtr + 2);
    ULONG delta = (ULONG)hook - orig;

    MemoryPageProtectOff();                 // CR0.WP=0
    PKGDTENTRY slot = (PKGDTENTRY)(gdtBase + 8 * 0x15);
    RtlCopyMemory(slot, (PVOID)(gdtBase + 8), 8);   // 复制 GDT[1] 代码段描述符
    slot->BaseLow = (USHORT)(delta & 0xFFFF);
    slot->HighWord.Bytes.BaseMid = (UCHAR)((delta >> 16) & 0xFF);
    slot->HighWord.Bytes.BaseHi  = (UCHAR)((delta >> 24) & 0xFF);
    gate->selector = 0x15 << 3;             // 选择子 0xA8
    MemoryPageProtectOn();                  // CR0.WP=1
    return STATUS_SUCCESS;
}

void __declspec(naked) HookHandler(VOID) {
    __asm { pushad; pushfd }
    KdPrint(("keyboard interrupt hooked\n"));
    __asm { popfd; popad; CALL g_OriginalHandler }
}
```

## 变体与关联

- 变体：直接改 `IDT[0x93].LowOffset/HiOffset` 为 HOOK 地址（实现简单，但 IDT 页直接暴露，PCHunter 可检出）。
- 变体：SSDT/SSDT Shadow hook、`KiSystemCall64` 的 LSTAR MSR hook、inline hook 等其它内核 hook 面，见 [[code-analysis-reverse-windows-kisystemcall64-lstar-msr-hook]]、[[code-analysis-reverse-windows-ring0-inline-hook-ntopenfile-e9-trampoline]]。
- 变体：若检测方也枚举 GDT，可继续伪造/复用已有代码段描述符或恢复 GDT 原状后再 HOOK，但会与 PatchGuard/内核完整性检查冲突。
- 关联：键盘类驱动层过滤 [[code-analysis-reverse-windows-kbdclass-filter-driver-irp-read-scancode-tamper]]（同一键盘输入面的另一种拦截层）。
- 边界：x64 PatchGuard 保护 IDT/GDT；多核需逐核处理；HOOK 内必须正确调用原处理函数，否则键盘失效或系统崩溃。

## 检测与防御

- **检测**：不只比对 IDT 偏移，还要解析门描述符的段选择子，检查其指向的 GDT 描述符基址是否落在合法内核代码段/驱动范围；PCHunter 的 GDT 页可列出新增代码段描述符（文章截图即在该页发现基址异常的 Code RE 描述符）。监控 `SIDT/SGDT`、CR0.WP 读写与 IDT/GDT 页写入。
- **防御**：启用 PatchGuard/HVCI/内核完整性保护；驱动签名强制与 BYOVD 面收敛；EDR 监控驱动加载与内核代码段变化；对关键中断处理函数做跨视图校验（IDT + GDT + 代码字节）。
- 说明：本卡是 IDT/GDT HOOK 机制分析，severity 记为 medium，confidence 记为 medium（文章代码为伪代码/片段，未完整复现）；仅用于授权的内核分析与防御研究。
