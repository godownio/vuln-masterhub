---
id: binary-pwn-sandbox-escape-high-nibble-zero-add-selfmodify-shellcode
title: 字节受限 shellcode（每字节 ≤0x0F）：只用 add 类指令自修改，运行时合成 execve /bin/sh 第二阶段
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: high-nibble-zero-add-selfmodifying-shellcode
tags:
- pwn
- shellcode
- self-modifying
- byte-constraint
- x86-64
- execve
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V867
  verified_at: '2026-11-16T16:31:39+08:00'
  notes: 已对照 9981 CreateCode 反汇编与 exp 核对：1000 字节 RWX、0xF012F012 魔数、+4 起字节 >0x0F 置 0、call 缓冲区+4；第一阶段 add 系列（00-05/0C/0D）自修改、第二阶段 xor ecx,ecx/push 0x3b/pop rax/xor esi,esi/xor edx,edx/syscall+/bin/sh 与文章 exp 一致；rbox 与寄存器现场（rdx=缓冲区+4）描述正确；exp 未本地复现
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-high-nibble-zero-add-selfmodify-shellcode/
draft: false
kb_aliases:
- 0xF 字节限制 shellcode
- 高半字节为 0 的 shellcode
- add 指令自修改
- CreateCode 约束 shellcode
- badchar 全字节受限
---

## 一句话结论

当题目分配 RWX 内存并要求 payload 从第 5 字节起每个字节都 ≤0x0F（高 4 位必须为 0）时，可直接使用 x86-64 中以 `0x00`–`0x0F` 为操作码/ModRM 的 `add` 系列指令（`00/01/02/03/04/05/0C/0D`），一边调整寄存器（`al` 累加出目标字节值、`rcx` 指向暂存区），一边用 `add byte ptr [rdx+rax], al` 把自己的数据区逐字节改写成任意指令，最终写出 `xor ecx,ecx; push 0x3b; pop rax; ...; syscall` 与 `/bin/sh` 并跳入执行，绕过“所有字节 ≤0xF”的限制。

## 原理

- **程序约束**：样例程序申请 1000 字节 RWX 内存，读入后要求开头 4 字节为魔数 `0xF012F012`；随后遍历第 4 字节之后的所有输入字节，凡大于 `0x0F` 一律置 0，最后直接跳到缓冲区 +4 执行。也就是说：魔数之后的可执行代码只能由 `0x00`–`0x0F` 组成，否则被清零破坏。
- **为什么 add 系列可用**：x86-64 的 `add` 指令编码集中在低操作码区：`00 /r`（add r/m8, r8）、`01 /r`（add r/m32, r32）、`02 /r`（add r8, r/m8）、`03 /r`（add r32, r/m32）、`04 ib`（add al, imm8）、`05 id`（add eax, imm32）、`0C ib`（or al, imm8）、`0D id`（or eax, imm32）。当 ModRM 也取 `0x00`–`0x0F` 时，可选择寄存器 `eax/ecx/edx/ebx/esp/ebp/esi/edi` 及 `[rax]/[rcx]/[rdx]/[rbx]/[rdx+rax]/[rcx+rax]` 等简单寻址——这些编码的所有字节天然 ≤0x0F。
- **自修改合成任意字节**：思路是把“要执行的第二阶段代码”放到缓冲区另一区域（如偏移 0x200），第一阶段反复执行：
  - `add al, imm8`（`04 xx`）把 `al` 累加/调整到想要的字节值；
  - `add byte ptr [rdx+rcx], al`（`00 04 0A`/`00 04 01` 等）把 `al` 加到目标地址上——通过“目标处初值 + al = 期望值”的方式写入任意字节，即使该字节本身（如 `0x6a`、`0x3b`、`0x68`）不等于输入中的任何字节；
  - `add ecx, dword ptr [rip+disp]`（`03 0D xx xx xx xx`，disp 也需 ≤0xF 或由低位构造）推进指针。
  逐字节写完后，第一阶段跳转/落入第二阶段，执行完整的 `execve("/bin/sh", NULL, NULL)`。
- **为什么成立**：自修改代码把“可输入字节集”和“可执行指令集”解耦——输入只负责算术与内存写，真正的指令在运行时被算出来；只要有一条可用的写内存指令，理论上就能合成任意 payload。
- **实现细节**：跳转时 `rdx` 指向代码起点（缓冲区 +4），可直接作为基址；`rcx` 初值经 `add ecx, [rip+disp]` 调整到第二阶段区域；字符串 `/bin/sh` 与 `syscall`（`0F 05` 本身 ≤0x0F）等也可用同样方式合成。样例中第二阶段目标字节含 `xor ecx,ecx`（`31 C9`）、`push 0x3b`（`6A 3B`）、`pop rax`（`58`）、`xor esi,esi`（`31 F6`）、`xor edx,edx`（`31 D2`）、`syscall`（`0F 05`）等。

## 触发条件

- CTF/sandbox 题对 shellcode 做字节集限制（本例：魔数后所有字节 ≤0x0F，超限置 0）。
- 提供 RWX 内存且跳转到用户输入区执行（本例跳缓冲区 +4）。
- 架构为 x86-64，允许执行自修改代码（无 W^X、无 CFG/沙箱拦截）。
- 若还有 seccomp，则第二阶段需按允许的 syscall 构造（如 ORW）。

## 利用步骤

1. 反汇编确认限制逻辑：魔数校验、逐字节 `cmp al,0xF / jbe / mov byte [..],0`、最终 `call 缓冲区+4`。
2. 确认寄存器现场：`rdx = 缓冲区+4`、`rax` 可用于寻址、栈可写。
3. 用仅含 ≤0x0F 字节的 `add` 指令编写第一阶段：累加 `al`、设置 `rcx` 指向第二阶段区域、循环/展开地把第二阶段字节逐个“add 写入”。
4. 第一阶段末尾构造跳转或让控制流落入第二阶段；第二阶段为 `execve("/bin/sh",0,0)`（或 seccomp 下的 ORW）。
5. 发送 payload：`magic(0xF012F012) + 第一阶段 + 数据/第二阶段占位`，触发执行。

## PoC

约束示意（输入布局）：

```text
[0:F012F012 魔数] [4: 全 ≤0x0F 的第一阶段代码] [..: 被改写出的第二阶段区]
```

第一阶段使用的写入原语（示意，编码字节全部 ≤0x0F）：

```text
add  al, imm8                     ; 04 xx     调整 al 到目标字节值
add  byte ptr [rdx+rcx*1], al     ; 00 04 0A   把 al 加到暂存区目标字节
add  ecx, dword ptr [rip+disp]    ; 03 0D xx xx xx xx  推进 rcx
```

第二阶段目标指令（由上述原语在运行时合成）：

```text
xor ecx, ecx      ; 31 C9
push 0x3b         ; 6A 3B
pop  rax          ; 58
xor esi, esi      ; 31 F6
xor edx, edx      ; 31 D2
syscall           ; 0F 05
"/bin/sh"
```

样例完整 exp 通过 `asm('add al,0x0d')`、`asm('add BYTE PTR [rdx+rax*1], al')`、`asm('add ecx, DWORD PTR [rip+0x30f]')` 等语句拼接第一阶段，并在缓冲区 `0x200` 处逐字节合成上述第二阶段与字符串，最终反弹/取 shell。

## 变体与关联

- **同族字节限制绕过**：可见字符 shellcode（ALPHA3）、syscall 字节扫描规避、极短长度预算（`read` 覆盖自身再跳回）分别见 [[binary-pwn-sandbox-escape-alpha3-visible-shellcode-seccomp-orw]]、[[binary-pwn-sandbox-escape-self-modifying-shellcode-seccomp-orw]]、[[binary-pwn-sandbox-escape-tiny-shellcode-read-self-loop-staging]]；本卡是“高半字节为 0”这一更强的字节集约束下的自修改构造。
- **通用思路**：任何“只允许某字节子集”的 shellcode 限制，都可以先找该子集内可用的读/写/算术指令，把任意 payload 作为数据在运行时合成；子集越小，指令选择与寄存器调度越复杂。
- **边界**：若内存不可写、目标页 W^X、或限制改为“字节上界”与长度同时收紧，需要把第二阶段压缩或改用 ROP。

## 检测与防御

- **沙箱设计**：不要依赖单一“坏字节黑名单”；应禁止 RWX 页（W^X）、启用 seccomp 限制 syscall、必要时对自修改行为做完整性校验。
- **检测**：对极短且 `add` 指令密集、含大量 `00/04/02` 等编码的 payload 提高评分；监控 `mprotect(PROT_EXEC)` 与向代码区写入的行为。
- **防御有效性**：字节集限制只能提高门槛，不能单独作为安全边界；示例说明只要有内存写指令即可合成任意代码。
