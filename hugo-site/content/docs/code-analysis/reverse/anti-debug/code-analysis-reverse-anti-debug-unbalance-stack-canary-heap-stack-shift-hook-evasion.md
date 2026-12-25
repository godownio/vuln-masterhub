---
id: code-analysis-reverse-anti-debug-unbalance-stack-canary-heap-stack-shift-hook-evasion
title: 绕过 Unbalance Stack 反沙箱检测：堆上新建私有栈 + 下移 ESP/RSP 到 canary 之下，再恢复原函数字节完成栈迁移 Hook
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: unbalance-stack-canary-heap-stack-shift-hook-evasion
tags:
- windows
- anti-debug
- anti-sandbox
- hook-evasion
- stack-migration
- x86
- x64
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1249
  verified_at: '2026-12-14T13:10:43+08:00'
  notes: 已对照原文与 10 张图核对：Unbalance Stack canary 检测模型与栈布局（图 01-03）、32 位 HookIns 12 字节 B8/BB/FF E0（图 04）、InsBackup 结构（图 05）、CdeclStackShifter naked 汇编（图 06：push ebp、sub esp 200h、push 200h/4 调 RequestLocalMem、RecoveryHookFunction 恢复原字节、复制调用者栈帧切栈后 call ebx、HookOriginalFunction 重装）、LocalMemory 结构（图 07）、64 位 HookIns 48 B8/B3/FF E0（图 08，实为 14 字节）、64 位 InsBackup 增加 arg_numbers/count（图 09）、StackShifter 汇编（图 10：保存 RCX/RDX/R8/R9 到 rsp+208h 起、PrepareR14R15、RequestLocalMem(16,r14)、恢复原函数字节、复制 home space、call r14、重装 Hook）。已修正卡片：x64 HookIns 长度 12→14 字节（0x48 B8+8 字节地址+0xB3+count+0xFF 0xE0）、x86 骨架补 push 200h 并修正 sub eax,esp / mov esi,[edi]。原文代码不完整、作者自述未给出成功运行验证，本卡按图示骨架核对，confidence=medium 合理；dedup 10 候选全为 pwn 栈迁移/溢出或 LdrLoadDll unhook，非同链。原文未标注受影响版本，affected_versions 留空。未执行任何代码。
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-unbalance-stack-canary-heap-stack-shift-hook-evasion/
draft: false
kb_aliases:
- Unbalance Stack 检测绕过
- 栈 canary 检测 Hook
- 栈迁移 Hook 规避
- 堆分配私有栈
- 下移 ESP 绕过 canary
- RequestLocalMem 私有栈
---

## 一句话结论

"Unbalance Stack" 反沙箱检测在被 Hook 函数栈帧上方放置 canary，调用返回后校验 canary：一旦目标函数被外层 HookRoutine 包裹，栈整体抬高，canary 被改写即暴露 Hook。绕过方法是把目标函数开头改成直接跳转（x86 前 12 字节：`mov eax, StackShifter; mov ebx, func; jmp eax`；x64 前 14 字节：`mov rax, StackShifter; mov bl, count; jmp rax`）进入栈迁移函数：先 `sub esp/rsp, 200h` 把栈指针压到 canary 之下，再在堆上申请本调用私有的新栈并复制调用者栈帧，切栈后调用原函数，返回时恢复原栈并重新装回 Hook——整个调用过程 canary 区域保持原样，检测通过。

## 原理

- **检测模型**：沙箱/反沙箱用 canary 检查发现用户态函数 Hook。被 Hook 后执行流变为 Caller → HookRoutine → OriginalFunction，OriginalFunction 的栈帧整体比未 Hook 时高出一层；若在"原函数局部变量之上的位置"预置 canary，函数返回后比对不一致即判定被 Hook（图 01–03 的流程图与栈对比）。
- **为什么单靠下移栈指针不够**：把 ESP/RSP 降到 canary 之下可躲过检查，但 Hook 函数需要局部变量空间、目标函数也需要栈空间，直接在原栈上下移可能溢出；因此结合"堆上分配新栈"（把栈整体搬到堆里）与"下移栈指针"两种手段。
- **Hook 安装**：备份目标函数开头字节（x86 12 字节 / x64 14 字节；`InsBackup.Ins { BackupMemory[JUMP_INS_SIZE]; func; }` 数组 + 计数），改写为直接跳转指令（绝对地址装寄存器再 `FF E0`，避免相对跳转），改内存前需改页保护；多线程安全靠每次调用独立的 LocalMemory。
- **x86 栈迁移（naked 函数，cdecl）**：`push ebp` 后 `sub esp, 200h` 把 ESP 压到 canary 以下；`call RequestLocalMem` 分配 `LocalMemory { data; stack; func; }`，`stack` 指向新堆栈末端（栈反向生长，需对齐）；保存原始 ESP（`OldBpValue[edi]`）与原始 EBP（`[ebp]`），以 `旧EBP - 当前ESP` 计算调用者栈帧长度并整段复制到新栈；`mov ebp, esp` 平衡后 `call ebx`（原函数）；返回后 `mov esp, ebp; sub esp, 200h` 恢复，`FreeLocalMem` 释放，`pop ebp; ret`。stdcall 变体额外保存返回地址并在末尾模拟 `RETN` 清参。
- **x64 栈迁移（独立 asm 文件，fastcall）**：64 位不再允许内联汇编；`StackShifter` 先把 RCX/RDX/R8/R9 存到 `[rsp+208h...]`（跳过 `sub rsp,200h` 的区域），经 `PrepareR14R15ForStackShifting` 把 stack_function/参数个数放进 r14/r15；`RequestLocalMem(16, r14)` 得到 rbp 指向的 LocalMemory，保存旧 RSP 与新栈顶；`RecoveryHookFunction` 恢复原函数字节后再调用，避免目标执行期间被再次检测；只复制参数 home space（`RSP+8` 起、按参数个数），随后 `mov rsp, [rbp+8]` 切到堆栈、`push` 循环复制、从 `[rax]`/`[rax+8]`/`[rax+16]`/`[rax+24]` 恢复 RCX/RDX/R8/R9（`[rax+32]` 恢复 R11）后 `call r14`；返回后恢复 RSP、`HookOriginalFunction` 重新装回 Hook、`FreeLocalMem`、`ret`。64 位 InsBackup 增加 `unsigned int arg_numbers` 与 `uint8 count`，HookIns 用 `mov bl, count` 让迁移函数按索引查表。
- **为什么能过检测**：整个被 Hook 调用期间，原始栈帧没有抬高（新栈在堆上），canary 区域原样保留；调用目标前临时恢复原函数字节，目标执行时函数"看起来未被 Hook"，返回后再装回，规避了对 Hook 现场的检查。
- **边界**：作者自述实现"初出茅庐"、代码不完整；x64 方案假设子函数不使用 RBP 寻址局部变量；复制整段栈帧的简化实现对深层调用/大栈帧可能不稳。

## 触发条件

- 目标程序使用基于栈 canary 的 Unbalance Stack 检查检测用户态 API Hook（常见于沙箱/反沙箱对抗场景）。
- 攻击者/样本作者能改写目标函数开头字节（x86 12 / x64 14 字节，可写代码页，需改 Protection）并控制 Hook 分发逻辑。
- 32 位目标：区分 cdecl/stdcall 原型选择对应栈迁移函数；64 位目标：fastcall，需要独立 asm 实现。
- 需要实现 RequestLocalMem/FreeLocalMem 与 InsBackup 备份恢复逻辑，保证多线程下每次调用私有栈。

## 利用步骤

1. 定位要 Hook 的目标函数，备份开头字节（x86 12 / x64 14 字节）到 `InsBackup.Ins.BackupMemory`，记录函数地址（x64 另记参数个数）。
2. 构造 HookIns：x86 12 字节 `B8 <StackShifter>`、`BB <func>`、`FF E0`；x64 14 字节 `48 B8 <StackShifter>`、`B3 <count>`、`FF E0`，写入前修改内存保护。
3. 实现 StackShifter：`sub esp/rsp, 200h` 下移栈指针 → `RequestLocalMem` 分配 LocalMemory（保存旧栈指针、新堆栈顶、函数地址）→ 备份并复制调用者栈帧到堆栈 → 切栈、恢复参数寄存器 → `call` 原函数。
4. 原函数返回后：恢复栈指针、`HookOriginalFunction` 重新装回 Hook（调用前已 `RecoveryHookFunction` 恢复原字节）、释放 LocalMemory、返回。
5. 触发被 Hook 的 API，验证 canary 检查不再命中，同时 Hook 逻辑（改输入/输出）仍生效。

## PoC

```c
// x86 直接跳转 HookIns（JUMP_INS_SIZE = 12）
BYTE HookIns[12] = {
    0xB8, 0,0,0,0,   // mov eax, StackShifter
    0xBB, 0,0,0,0,   // mov ebx, stack_function
    0xFF, 0xE0       // jmp eax
};

// x86 栈迁移骨架（__declspec(naked)，cdecl 版）
void __declspec(naked) CdeclStackShifter() {
    __asm {
        push ebp
        sub  esp, 200h            // 下移到 canary 之下
        push 200h                 // RequestLocalMem(200h, 4)
        push 4
        call RequestLocalMem      // 分配本调用私有 LocalMemory
        add  esp, 8
        mov  edi, eax
        push ebx                  // 目标函数地址
        call RecoveryHookFunction // 恢复原函数字节
        add  esp, 4
        mov  eax, esp             // 原始 ESP
        mov  [edi], eax           // 保存旧栈指针
        mov  esi, [edi]
        mov  eax, [ebp]
        sub  eax, esp             // 计算调用者栈帧长度
        mov  esp, [edi + 8]       // 切到堆上新栈
        // 复制栈帧（push [eax] 循环），mov ebp, esp 平衡
        // call ebx 调原函数；返回后恢复 esp/ebp
        push 1
        call HookOriginalFunction // 重新装回 Hook
        push edi
        call FreeLocalMem
        add  esp, 200h
        pop  ebp
        ret
    }
}
```

```asm
; x64 StackShifter（独立 asm，节选；rax=StackShifter, r14=stack_function, r15=arg_numbers）
sub  rsp, 200h
mov  [rsp+208h], rcx        ; 保存原始参数
mov  [rsp+210h], rdx
mov  [rsp+218h], r8
mov  [rsp+220h], r9
; RequestLocalMem(16, r14) → rbp = LocalMemory{old_rsp, new_stack}
mov  rax, rsp
add  rax, 200h
mov  rsi, [rbp]
mov  [rsi], rax             ; 保存原始 RSP
mov  [rsi+8], r15           ; 参数个数
mov  rsp, [rbp+8]           ; 切到堆栈
; push 循环复制 home space，恢复 rcx/rdx/r8/r9 后 call r14
; 返回后恢复 rsp、HookOriginalFunction 重装 Hook、FreeLocalMem
ret
```

## 变体与关联

- 变体：内核级 Hook（不在用户栈上增加帧，天然不触发 canary 检查）；纯堆栈（不切栈，只 `sub` 下移）实现简单但易栈溢出。
- 变体：`RecoveryHookFunction`/`HookOriginalFunction` 的"调用期间摘 Hook、返回后装回"模式也可用于对抗扫描 Hook 现场的检测（如校验函数头字节）。
- 关联：[[code-analysis-reverse-anti-debug-linux-fork-custom-syscall-translator]] 等反调试/反 Hook 卡；本卡针对"检测 Hook 存在"的栈检查，而非调试器检测。
- 边界：复制整个栈帧的简化实现要求调用约定/栈对齐严格匹配；x64 假设不使用 RBP；多线程下必须每次调用独立 LocalMemory，否则并发切换栈会互相踩踏。

## 检测与防御

- 反沙箱侧：canary 检查之外叠加"函数头字节校验"（调用前后比对 12 字节 HookIns）、检查 RSP 是否落在堆地址区间（栈迁移后 RSP 指向堆，可通过 `NtQueryVirtualMemory` 判断栈页属性）、检查 `sub esp, 200h` 特征与直接跳转指令。
- 系统侧：监控 `VirtualProtect` 改代码页为可写、`FF E0`/`48 B8` 直接跳转补丁特征；ETW/内核回调监控 API 函数头修改。
- 实现侧：本文方案为对抗性研究，检测方应结合多种 Hook 检测（栈 canary、代码段校验、RSP 区间）而非单一手段。
