---
id: code-analysis-reverse-obfuscation-x64-callee-pop-retaddr-add-push-retn-hijack-caller
title: x64 子函数改写父函数返回地址劫持控制流：pop 返回地址 → add 偏移 → push 回栈 → retn
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: x64-callee-pop-parent-retaddr-add-push-retn-hijack
tags:
- reverse
- obfuscation
- anti-disassembly
- junk-code
- x64
- ida
- retn
- stack
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1337
  verified_at: '2026-12-16T23:43:30+08:00'
  notes: 已对照原文与 7 张截图核对：伪造子函数布局（push rbp/4×nop/pop rax/pop rbx/add rbx,Δ/push rbx/push rax/pop rbp/retn）、调用点 0x140001029 call sub_140001031、返回地址 0x102E、Δ=46(0x2E)→0x105C、Δ=19h→0x1047 均与截图一致；已修正：原 lea rcx, Str 为 7 字节（Keypatch 首字节 nop + padded NOP 6 bytes = 7 字节，1028–102E），call cs:puts 为 6 字节，并同步修正 PoC 注释中 NOP 填充与 call 覆盖区间；未独立复现。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-x64-callee-pop-retaddr-add-push-retn-hijack-caller/
draft: false
kb_aliases:
- 子函数劫持父函数流程
- 子函数修改返回地址
- pop retaddr add push retn 花指令
- 伪造子函数
- 返回地址加偏移跳转
- add rbx 19h
---

## 一句话结论

`call` 压入栈的返回地址只是普通栈数据、没有任何写保护：伪造的子函数入口把保存的 rbp 和返回地址一起 `pop` 出来（`pop rax` 存原 rbp、`pop rbx` 取父函数返回地址），`add rbx, Δ` 后 `push rbx; push rax; pop rbp; retn`，`retn` 时父函数就在「原返回地址 + Δ」处继续执行——子函数由此能任意重定向父函数控制流（Δ=0x2E 跳过伪造区回到源程序流程；Δ=0x19 则把返回目标落到 jmp 位移字节上做错位跳转），而静态反汇编 / F5 只能看到来自栈的未知目标（`JUMPOUT(__CS__, v0 + n)`）。

## 原理

- **返回地址就是栈上的一个数据**：`call xxx` 把下一条指令地址压栈；`retn` 等价于 `pop rip`。子函数执行时该返回地址在栈顶（若子函数开头 `push rbp`，就在被压入的 rbp 之下）。没有任何机制限制子函数读写这个槽位（也不限制子函数把 RSP 控制在一定范围内）。
- **伪造子函数布局**（原文 0x140001031 处，x64）：

```asm
push rbp
nop
nop
nop
nop
pop  rax        ; rax = 原 rbp（先保存）
pop  rbx        ; rbx = 父函数返回地址 = call 的下一条指令地址
add  rbx, 0     ; 可改成任意 Δ
push rbx        ; 压回被改写的返回地址
push rax
pop  rbp        ; 恢复 rbp
retn            ; pop rip = rbx → 父函数从 返回地址 + Δ 继续
```

- **调用点构造**：原程序 `call cs:puts`（0x140001022，6 字节）后，把 7 字节的 `lea rcx, Str`（0x140001028–0x14000102E）用 NOP 覆盖（Keypatch 显示首字节 `nop` 后 padded NOP to next boundary: 6 bytes，共 7 字节），再在 NOP 区的 0x140001029 写入 5 字节 `call sub_140001031`（覆盖 1029–102D；102E 起仍是 nop）；因此 `call` 压入的返回地址为 0x14000102E（紧随其后的 3 个 nop 处）。调试栈窗口在 `retn` 前可见栈顶正是 0x…102E。
- **改写目标**：
  - `add rbx, 46`（十进制 46 = 0x2E）：0x102E + 0x2E = 0x105C，跳到源程序流程（0x14000105C 的 `lea rcx, Str; call puts; lea rcx, Str; call puts`），即跳过伪造区、回到原逻辑；
  - `add rbx, 19h`：0x102E + 0x19 = 0x1047，落到 0x1046 处 `jmp short loc_…1033`（字节 EB EB）的位移字节 0xEB 上；从 0x1047 解码 `EB 13` = jmp +0x13 → 0x105C。同样回到源程序流程，但静态反汇编器看不到这条 jmp（见「同文加花变体」）。
- **为什么静态分析看不出**：返回地址由运行时 `call` 压栈，静态 F5 按栈槽 v0 读取（`JUMPOUT(__CS__, v0 + 25)`），不知道子函数里的 `pop/add/push` 对它做了加法；IDA 不会把子函数对返回地址槽的改写与父函数的调用点关联起来。
- **去花**：该手法不含反调试，动态单步到 `retn`、看寄存器 rbx 与栈顶即可得到真实目标；去花只需帮 IDA 正确识别代码与数据（在真实目标地址按 `c` 重新定义指令）。

## 触发条件

- x86/x86-64 PE/ELF，使用 IDA/Ghidra 等静态分析工具；
- 存在 `call sub_xxx`，且被调子函数（或用 call 进入的伪造子函数）里出现 `pop reg`（取返回地址）→ `add reg, imm` → `push reg` → `retn` 的组合，函数体内常见 nop 填充（原文 4 个 nop）；
- 需要还原真实控制流（静态 F5 或动态调试前）；
- 分析者未动态跟踪 `retn` 目标时容易丢失真实流程。

## 利用步骤

（混淆/样本构造视角）

1. 选一条长度相等的原指令（原文 `lea rcx, Str`，7 字节）用 NOP 覆盖，腾出 `call` 位置；
2. 把附近的 `nop` 改成 `call sub_xxx`，指向伪造子函数（原文 0x140001029 `call sub_140001031`）；
3. 在目标地址写伪造子函数模板（`push rbp` + 4×nop + `pop rax; pop rbx; add rbx, Δ; push rbx; push rax; pop rbp; retn`）；
4. 计算 Δ = 目标地址 − call 下一条指令地址：回流到源程序 0x105C 取 Δ=0x2E；要落到 0x1047 的 EB 字节取 Δ=0x19；
5. 用 Keypatch / 十六进制编辑改 `add rbx, imm` 的立即数，重新用 IDA 分析确认静态识别结果（配合加花步骤）；
6. 分析者视角：在 `retn` 处下断看 rbx / 栈顶，或单步越过 retn 看 RIP，即得真实目标；对目标地址按 `c` 重建代码，必要时在 `add rbx, imm` 处直接算出 Δ。

## PoC

```asm
; 调用点（静态地址，image base 0x140000000）
; 0x140001022  call cs:puts
; 0x140001028  nop                  ; 原 7 字节 lea rcx, Str 被 Keypatch 填成 NOP（1028–102E）
; 0x140001029  call sub_140001031   ; 覆盖 1029–102D 的 5 个 NOP 字节（5 字节，伪造子函数调用）
; 0x14000102E  nop / nop / nop      ; call 的下一条指令 = 返回地址
; ...
; 0x140001031 伪造子函数：
sub_140001031:
    push    rbp
    nop
    nop
    nop
    nop
    pop     rax          ; 保存原 rbp
    pop     rbx          ; rbx = 返回地址 0x14000102E
    add     rbx, 0       ; 46(0x2E) → 0x14000105C 源程序流程
                         ; 19h       → 0x140001047（jmp 位移字节 EB）
    push    rbx
    push    rax
    pop     rbp
    retn
```

（原文为 IDA 手工 patch + 动态调试截图，无独立脚本；以上为按截图整理的最小骨架。）

## 变体与关联

- **同文加花变体**：`add rbx, 19h` 使返回地址落在 `EB EB 13` 的第二个字节 EB 上（0x1047），从该处解码 `EB 13` 跳到 0x105C；静态视图只见指回 nop 区的 `jmp short loc_1033` 与乱码，F5 出 `JUMPOUT(__CS__, v0 + 25)`，见 [[code-analysis-reverse-obfuscation-retn-jmp-disp-byte-eb-eb13-overlap-jumpout]]。
- **关联**：[[code-analysis-reverse-obfuscation-call5-retaddr-jump-eb-e9-rebuild]]（`call $+5` 自取 EIP 后改写返回地址的 jmp 花指令）、[[ctf-reverse-oep-junk-code-call-add-retn]]（`call $+5; add [esp], 7; retn`）、[[code-analysis-reverse-obfuscation-jmp-self-middle-eb-ff-mov-ax-5eb-jz-operand-eb]]（跳入指令中间 / 立即数 EB）、[[code-analysis-reverse-obfuscation-ida-f5-callee-overwrite-parent-stack-arg]]（子函数改父函数栈参数）、[[code-analysis-reverse-obfuscation-broken-code-alignment-opcode-swallow]]。
- **边界**：要求子函数能按自己的栈帧取到返回地址（`push rbp` 与 `pop rax` 必须配对）；编译器的 prologue 不同则需相应调整；`retn` 前必须恢复 rbp 与栈平衡，否则父函数继续执行会异常；该手法只是反分析花指令，不是安全边界；与反调试组合可进一步拉高分析成本。

## 检测与防御

- 分析侧：扫描「`pop reg; add reg, imm; push reg; … retn`」且并非正常返回用途的序列；F5 出现 `JUMPOUT(__CS__, v0 + n)` 时动态单步 `retn`，或在调用点后检查被压入的返回地址；遇到返回目标落在指令中间（IDA 弹 “RIP points inside a previously defined instruction”）按 Yes / 按 `c` 重新定义指令。
- 检测侧（样本/反混淆）：反汇编里短小的「子函数」只有栈操作 + add + retn 而无实际逻辑，或 `call` 之后紧跟 nop 填充，属于可疑模式；`add rbx, imm` 紧跟 `push rbx; … retn` 的序列可批量筛出。
- 防御（开发侧）：花指令只提高静态阅读成本，不能作为安全边界；真正的完整性/反调试保护需另行设计。
