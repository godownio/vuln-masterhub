---
id: mobile-android-arm32-inline-hook-shellcode-stub-register-modify
title: Android ARM32 Inline Hook 实现：shellcode 桩保存/恢复寄存器（含 CPSR）+ 原指令函数回跳 + LDR PC,[PC,#-4] 8 字节覆盖，回调改 r0 立刻过关
type: scenario
domain: mobile
path: mobile/android
technique: android-arm32-inline-hook-shellcode-stub
tags:
- android
- mobile
- reverse
- inline-hook
- arm
- arm32
- shellcode
- hook
- game-cheat
- pt-regs
- cacheflush
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T20:51:52+08:00'
  notes: 已对照原文核对：三步 inline hook、INLINE_HOOK_INFO/ihookstub.s 寄存器与 CPSR 保存恢复、0xE51FF004+LDR PC,[PC,#-4] 8 字节覆盖、BuildStub/BuildOldFunction/RebuildHookTarget、GetModuleBaseAddr 与偏移 0x3349c、回调 regs->uregs[0]=0x333 与 ARM 编译要求均与原文一致；无版本声明未设 affected_versions；未验证点：原文正文 VA AF86399A 与截图/算式不一致，且 hook 后截图显示覆盖点位于 0AF88C498（比 CMP 早一条指令），卡片按原文代码 0x3349c 记录
url: /docs/mobile/android/mobile-android-arm32-inline-hook-shellcode-stub-register-modify/
draft: false
kb_aliases:
- 手游外挂 inline hook
- ARM32 inline hook 实现
- 桩函数 shellcode ihookstub
- LDR PC [PC,#-4] 0xE51FF004
- INLINE_HOOK_INFO
- pt_regs 回调改寄存器
- 内联 hook 三段式
---

## 一句话结论

Android ARM32 的 inline hook 分三步：构造桩函数 shellcode（保存 r0–r12/lr/sp/cpsr 现场 → 调用户回调 `void (*)(struct pt_regs*)` → 恢复现场 → 跳原指令函数）、构造原指令函数（执行被覆盖的两条原指令后跳回 `hook+8`）、再把 hook 点 8 字节改成 `LDR PC,[PC,#-4]; .word 桩地址`（0xE51FF004 + 4 字节目标地址）并 `cacheflush`；示例在测试 App `libnative-lib.so+0x3349c` 处 hook `uiTimeCounter > 300` 判断，回调把 `regs->uregs[0]` 改成 `0x333`，界面立刻输出 "Enough. You Win!"。

## 原理

- **内联算法三步**：1）构造桩函数（底层 shellcode：备份寄存器 → 调用用户自定义函数 → 还原寄存器 → 跳回构造好的原指令函数）；2）构造原指令函数（执行被覆盖的原汇编指令，并跳回程序正常流程 `hook+8`）；3）指令覆盖（用跳转指令覆盖原指令）。顺序必须是先建桩再覆盖原指令，否则程序执行到 hook 点而桩函数尚未就绪会异常。
- **hook 信息结构**：`INLINE_HOOK_INFO { pHookAddr; pStubShellCodeAddr; void (*onCallBack)(struct pt_regs*); void **ppOldFuncAddr; BYTE szbyBackupOpcodes[8]; }`，`OPCODEMAXLEN=8`（2 条 ARM 指令）。`HookArm` 流程：`InitArmHookInfo`（`memcpy` 备份 8 字节原 opcode）→ `BuildStub` → `BuildOldFunction` → `RebuildHookTarget`。
- **8 字节跳转指令 `BuildArmJumpCode`**：前 4 字节 `04 F0 1F E5` 即 `LDR PC, [PC, #-4]`（0xE51FF004），后 4 字节放目标地址。ARM 执行时 PC = 当前指令 + 8，`[PC,#-4]` 正好读到当前指令 + 4 处的目标地址值并装入 PC；写完后 `cacheflush(addr, 8, 0)` 刷新指令缓存（自修改代码必须）。
- **桩函数 shellcode（ihookstub.s，`.data` 段符号 _shellcode_start_s/_end_s 界定长度）**：
  - `push {r0,r1,r2,r3}` 取压栈后 sp，`mrs r0,cpsr` 后 `str r0,[sp,#0xC]` 存 CPSR、`str r14,[sp,#8]` 存 LR、`add r14,sp,#0x10; str r14,[sp,#4]` 存原 SP；
  - `pop {r0}` 后 `push {r0-r12}` 保存通用寄存器；`mov r0, sp` 把栈上寄存器现场（按 pt_regs 布局）作为参数，`ldr r3,_hookstub_function_addr_s; blx r3` 调用用户回调；
  - 回调返回后 `ldr r0,[sp,#0x3C]; msr cpsr,r0` 恢复 CPSR，`ldmfd sp!,{r0-r12}` 恢复 r0–r12，`ldr r14,[sp,#4]` 恢复 LR，`ldr sp,[r13]` 恢复 SP，`ldr pc,_old_function_addr_s` 跳到原指令函数。
- **BuildStub**：`malloc(shellcode 长度)` 拷贝 shellcode，`ChangePageProperty` 把页对齐起始地址（`p & ~(pagesize-1)`）`mprotect(PROT_READ|PROT_WRITE|PROT_EXEC)`；把 `onCallBack` 填进 `_hookstub_function_addr_s` 位置；记录 `ppOldFuncAddr` 指向 `_old_function_addr_s` 位置待回调填充。
- **BuildOldFunction**：`malloc(16)` 并改 RWX，前 8 字节拷贝备份原指令，后 8 字节 `BuildArmJumpCode(p+8, pHookAddr+8)` 生成跳回原指令下一条（两条 ARM 指令之后）的跳转；把该内存块地址写入 shellcode 的 `_old_function_addr_s`。
- **RebuildHookTarget**：`ChangePageProperty(pHookAddr, 8)` 后 `BuildArmJumpCode(pHookAddr, pStubShellCodeAddr)` 覆盖原指令。
- **GetModuleBaseAddr(pid, name)**：读 `/proc/self/maps`（pid<0）或 `/proc/<pid>/maps`，遍历含模块名行，`strtok(line,"-")` 取起始地址 `strtoul(...,16)`；hook 地址 = 模块基址 + IDA 中算出的偏移。
- **偏移计算**：IDA 定位判断点 `CMP R0, #0x12C`（VA AF88C49C），`ctrl+s` 看 libnative_lib.so 代码段起始 AF859000，相减 `AF88C49C − AF859000 = 0x3349c`，即代码中的 `0x3349c`。
- **指令集要求**：本例 hook 库与目标都以 ARM 模式编译（`LOCAL_ARM_MODE := arm`、`APP_ABI := armeabi-v7a`；CMake 项目用 `-DANDROID_ARM_MODE=arm`）——ARM 指令固定 4 字节，跳转指令 `LDR PC,[PC,#-4]` 与覆盖长度（2 条 = 8 字节）按 ARM 指令集计算；Thumb 下跳转指令与覆盖长度不同。
- **示例 App 逻辑**：native 函数 `UpdateResult` 每次 `uiTimeCounter += 1`，`if (uiTimeCounter > 300)` 返回 "Enough. You Win!" 否则 "Just Wait."；hook 判断前的寄存器 r0 使其提前走成功分支。

## 触发条件

- 目标 Android 应用/游戏的 native 逻辑在 armeabi-v7a 的 ARM 模式 .so 中（或自研测试 App），需要运行时改变某函数行为（改寄存器、改判断、绕过校验）。
- 能把自研 hook SO 加载进目标进程（随 App 打包/`__attribute__((constructor))` 入口，或配合 ptrace 注入调用）。
- 能定位 hook 点相对模块基址的偏移（IDA 逆向或符号），代码页可被 `mprotect` 临时改为 RWX（无代码完整性校验/反 hook）。

## 利用步骤

1. IDA 打开目标 .so，找到要改的判断处（示例 `loc_AF88C49C: CMP R0, #0x12C; BLS ...`，失败分支返回 "Just Wait."，成功返回 "Enough. You Win!"），记下 VA。
2. IDA `ctrl+s` 查看该 so 代码段起始地址（段表：libnative_lib.so 基址 AF859000、R..X 代码段），`VA − 代码段起始 = 偏移`（示例 0x3349c）。
3. 实现 hook 库：`INLINE_HOOK_INFO` + `InitArmHookInfo`（备份 8 字节）→ `BuildStub`（malloc + mprotect RWX + 填回调地址）→ `BuildOldFunction`（8 字节原指令 + 8 字节跳回 hook+8）→ `RebuildHookTarget`（覆盖 hook 点）→ `HookArm` 串起流程；按 ARM 模式编译（Android.mk 设 `LOCAL_ARM_MODE := arm`，`APP_ABI := armeabi-v7a`）。
4. 写用户回调 `void EvilHookStubFunctionForIBored(pt_regs *regs) { regs->uregs[0] = 0x333; }`。
5. 写入口 `ModifyIBored`（constructor 或注入后调用）：`GetModuleBaseAddr(-1, "libnative-lib.so") + 0x3349c` → `InlineHook(addr, 回调)`。
6. 运行：函数执行到判断前被跳转指令劫持 → 回调把 r0 改成 0x333 → 走成功分支，界面立刻显示 "Enough. You Win!"；IDA 中可见原指令已被 `LDR PC, =sub_xxx`（桩 shellcode 地址）覆盖。

## PoC

```c
// 用户回调：改 r0（ARM 下比较寄存器）
void EvilHookStubFunctionForIBored(pt_regs *regs) { regs->uregs[0] = 0x333; }

void ModifyIBored() __attribute__((constructor));
void ModifyIBored() {
    void *base = GetModuleBaseAddr(-1, "libnative-lib.so"); // 读 /proc/self/maps
    if (base == 0) return;
    uint32_t hookAddr = (uint32_t)base + 0x3349c;           // hook 点：CMP R0,#0x12C
    InlineHook((void *)hookAddr, EvilHookStubFunctionForIBored);
}
```

```asm
; BuildArmJumpCode：8 字节 = LDR PC,[PC,#-4] (0xE51FF004) + 目标地址
.byte 0x04,0xF0,0x1F,0xE5
.word target_address

; ihookstub.s 桩函数 shellcode 关键片段
push  {r0, r1, r2, r3}
mrs   r0, cpsr
str   r0, [sp, #0xC]        ; 保存 CPSR
str   r14, [sp, #8]         ; 保存 LR
add   r14, sp, #0x10
str   r14, [sp, #4]         ; 保存原 SP
pop   {r0}
push  {r0-r12}              ; 保存 r0-r12
mov   r0, sp                ; pt_regs* 作为回调参数
ldr   r3, _hookstub_function_addr_s
blx   r3                    ; 调用用户回调
ldr   r0, [sp, #0x3C]
msr   cpsr, r0              ; 恢复 CPSR
ldmfd sp!, {r0-r12}
ldr   r14, [sp, #4]
ldr   sp, [r13]
ldr   pc, _old_function_addr_s  ; 跳到原指令函数（执行原指令后跳回 hook+8）
```

## 变体与关联

- 跨进程利用：先 `ptrace` 注入 SO 到游戏进程再执行同一套 InlineHook（见 mobile-android-cocos2dx-ptrace-inline-hook-modify-arg-cheat）；本例是库 constructor 加载即 hook。
- 指令集差异：Thumb/Thumb-2 下跳转指令与覆盖长度不同（须 4 字节对齐、回跳地址 +1 保持 Thumb 等）；内核态 ARM64 的 trampoline 重定位 hook 见 kpm-inline-hook-arm64-trampoline-relocation。
- 覆盖长度：原文覆盖 2 条指令（8 字节）是因为跳转构造 `LDR PC,[PC,#-4]; .word` 需要 8 字节；`LDR PC,[PC,#-4]` 的机器码随指令集（ARM/Thumb）不同。
- 同思路：直接写 `LDR PC, addr`；此处的寄存器现场数据结构 `pt_regs` 也可在异常处理/ptrace 场景复用。

## 检测与防御

- 代码完整性校验：对 .so 代码段做 CRC/哈希，检测 hook 点 8 字节被改成 `LDR PC,...`；校验 `cacheflush` 之后的指令变化。
- 内存防护：代码段 `PROT_READ|PROT_EXEC`（W^X）、禁止 mprotect RWX（SELinux/seccomp）、监控匿名 RWX 内存（桩 shellcode 所在 malloc 页）与 /proc/self/maps 中异常加载的 so。
- 反注入/环境检测：检测 TracerPid、注入器/异常线程；关键校验分散在多个位置或多个线程中冗余比对，避免单点判断被改寄存器绕过。
- 开发侧：`uiTimeCounter` 这类关键状态放服务端或加签名校验，不只靠本地分支判断。
