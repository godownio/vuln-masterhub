---
id: code-analysis-reverse-obfuscation-retn-jmp-disp-byte-eb-eb13-overlap-jumpout
title: 返回地址落在 jmp short 位移字节 EB 上的错位双跳：EB EB 13 从第二字节解出 EB 13=jmp 回真流程，静态 IDA 只见假 jmp 与乱码、F5 出 JUMPOUT
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: retn-into-jmp-disp-byte-eb-overlap-jumpout
tags:
- reverse
- obfuscation
- anti-disassembly
- junk-code
- x64
- ida
- jumpout
- overlapping-instruction
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1337
  verified_at: '2026-12-16T23:31:55+08:00'
  notes: 已对照原文与 7 张截图核对：0x1040 起 6×nop、0x1046 EB EB（静态 jmp short 0x1033）、0x1048 13 90…、0x1047 处 EB 13 解出 jmp 0x105C，RBX/栈顶 0x1047、IDA 弹 RIP points inside a previously defined instruction、F5 输出 JUMPOUT(__CS__, v0 + 25) 均与截图一致；未独立复现。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-retn-jmp-disp-byte-eb-eb13-overlap-jumpout/
draft: false
kb_aliases:
- jmp 位移字节 EB 错位跳转
- EB EB 13 花指令
- 返回地址落到 jmp 中段
- retn 落入 jmp 位移字节
- RIP points inside a previously defined instruction
- JUMPOUT v0 + 25
---

## 一句话结论

x86 变长指令下，一条 `jmp short` 的位移字节 0xEB 可以同时充当另一条 `jmp short` 的操作码：字节序列 `EB EB 13` 中，静态反汇编从 0x1046 解出 `jmp short loc_1033`（指回 nop 区的假循环），而把 `retn` 目标算到第二字节 0x1047 后，CPU 从 0x1047 解出 `EB 13` = jmp +0x13 → 0x105C 的真实流程。IDA 动态调试时弹 “RIP points inside a previously defined instruction”，F5 反编译失败并输出 `JUMPOUT(__CS__, v0 + 25)`；去花只需帮 IDA 正确识别代码与数据（按 `c` 重新定义 0x1047）。

## 原理

- **变长指令 + 重叠解码**：同一段字节从不同起点解码得到不同指令流；只要动态跳转目标落在某条已定义指令的中间，静态反汇编视图就必然与真实执行不一致。
- **字节布局**（静态地址 0x1400010xx，运行时 0x7FF63D8A10xx，低 16 位偏移一致）：

```text
0x1040: 90 90 90 90 90 90   ; 6 个 nop
0x1046: EB EB               ; 静态：jmp short -0x15 → 0x1048 - 0x15 = 0x1033（指回子函数 nop 区）
0x1048: 13 90 90 90 90 90   ; 静态：被当数据 / 误译为 adc edx, [rax-…]
```

  - 静态视图只有 0x1046 的 `jmp short loc_…1033` 假循环；0x1047 位于这条 2 字节指令的中间，静态反汇编器不会从 0x1047 起解码；
  - 动态路径：从 0x1047 起字节为 `EB 13`，即 `jmp short +0x13`，目标 0x1047 + 2 + 0x13 = 0x105C = 源程序流程（0x14000105C 的 `lea rcx, Str; call puts; lea rcx, Str; call puts`）。
- **如何让 RIP 落到 0x1047**：由同文的伪造子函数完成——`call sub_140001031` 压入返回地址 0x102E，子函数里 `pop rbx; add rbx, 19h; push rbx; …; retn`，0x102E + 0x19 = 0x1047。原文描述「在 0x1047 处的 jmp 指令的前一个 byte 改成了 0xEB」（即把 0x1046 处写成 EB），让静态反汇编引擎把它分析成错误的 jmp（目标 0x1033），从而看不到 0x1047 起的那条真 jmp。
- **动态调试现象**：断在 `retn` 时 RBX 与栈顶均为 0x7FF63D8A1047；单步后 IDA 弹框 “IDA has detected that RIP points inside a previously defined instruction. This can perhaps indicate that: an error occured during the analysis; the code modified itself during the execution. Would you like to directly create an instruction at RIP?”，说明 RIP 落进了已定义指令内部。
- **F5 结果**：`sub_7FF63D8A1000()` 被反编译为 `system("pause"); getchar(); puts("nop me"); JUMPOUT(__CS__, v0 + 25);`——静态只能看到 retn 目标取自栈槽 v0（v0 + 25 = v0 + 0x19），无法解析出 0x1047 处 `EB 13` 的 jmp，控制流断裂。
- **去花**：调试弹窗选 Yes，或对 0x1047 按 `c`（必要时先在 0x1046 按 `u` 取消原 jmp 定义）重新定义指令，IDA 会解出 `jmp short 0x105C`，F5 恢复；无 anti-debug 时动态单步也能看清。

## 触发条件

- x86-64 PE，IDA 静态分析（F5）或调试；
- `retn`（或任意跳转）的目标恰好落在一条已定义 `jmp short` 指令的位移字节上（本例由伪造子函数改写返回地址实现：`add rbx, 19h`）；
- 该位移字节为 0xEB 且后随一个字节，使从该字节解码出的 `EB xx` 相对位移正好落到真实流程（本例 0x13 → 0x105C）；
- 分析者只看静态反汇编 / F5、不动态单步时。

## 利用步骤

（混淆/样本构造视角）

1. 在伪造子函数中把返回地址偏移设为 Δ，使 `retn` 目标 = `jmp short` 的位移字节地址：0x102E + 0x19 = 0x1047；
2. 在 0x1046 放 `EB EB`（jmp short -0x15 → 0x1033，目标选在无用 nop 区制造假循环），让静态反汇编器在 0x1046 定义一条 jmp 并吞掉 0x1047 的 EB；
3. 在 0x1048 放 0x13 及若干 0x90，使从 0x1047 起 `EB 13` 跳到 0x105C（真实流程入口），并保证 0x105C 附近是正常代码；
4. 动态调试验证：retn 后 RIP = 0x1047，IDA 弹 “RIP points inside a previously defined instruction”，F5 出 `JUMPOUT(__CS__, v0 + 25)`；
5. 分析者去花：动态单步看 RIP；或静态在 0x1047 按 `c` 重建指令（必要时先 `u` 掉 0x1046 的 jmp），得到 `jmp short 0x105C` 后 F5 即可恢复。

## PoC

```text
; 0x14000102E = call 的下一条指令（返回地址）
; 伪造子函数节选：
    pop     rbx
    add     rbx, 19h          ; 0x102E + 0x19 = 0x1047
    push    rbx
    ...
    retn                      ; RIP = 0x1047

; 0x140001040 起字节（运行时 0x7FF63D8A1040，同偏移）：
1040: 90 90 90 90 90 90       ; 6 nop
1046: EB EB                   ; 静态：jmp short 0x1033（0x1048 - 0x15）
1048: 13 90 90 90 90 90       ; 从 0x1047 解码：EB 13 → jmp 0x1049 + 0x13 = 0x105C
105C: lea rcx, Str            ; "nop me" 真实流程
1063: call cs:puts
```

F5 反编译结果（原文 patched2 版本）：

```c
void sub_7FF63D8A1000()
{
  __int64 v0; // [rsp+0h] [rbp-28h]

  system("pause");
  getchar();
  puts("nop me");
  JUMPOUT(__CS__, v0 + 25);
}
```

## 变体与关联

- **同文母体**：返回地址由伪造子函数 `pop rbx; add rbx, imm; push rbx; …; retn` 改写而来（Δ=0x19），见 [[code-analysis-reverse-obfuscation-x64-callee-pop-retaddr-add-push-retn-hijack-caller]]；Δ=0x2E 变体直接跳回源程序流程。
- **关联**：[[code-analysis-reverse-obfuscation-jmp-self-middle-eb-ff-mov-ax-5eb-jz-operand-eb]]（EB FF 跳自身中段、mov ax,5EBh 立即数 EB + jz 跳入）、[[code-analysis-reverse-obfuscation-call5-retaddr-jump-eb-e9-rebuild]]、[[code-analysis-reverse-obfuscation-broken-code-alignment-opcode-swallow]]、[[code-analysis-reverse-obfuscation-junk-code-stack-imbalance-sp-analysis-altk]]、[[code-analysis-reverse-obfuscation-idapython-wildcard-binsearch-patch]]。
- **边界**：要求返回目标精确命中位移字节，且该字节为 0xEB、后续字节构成能落到真实流程的 jmp；`retn` 目标是动态算出的，静态 IDA 会先报 JUMPOUT；手工 `c` 后在 0x1046 / 0x1047 两种解码里应按动态执行路径取舍（本例为从 0x1047 解码）。

## 检测与防御

- 分析侧：F5 出现 `JUMPOUT(__CS__, v0 + n)`（栈上返回地址加常数）时不要停在静态，动态单步到 retn 看 RIP；IDA 弹 “RIP points inside a previously defined instruction” 时按 Yes 或对目标地址按 `c` / `u` 重新定义代码；扫描 `EB EB`、短跳位移落入相邻指令操作数字节的模式。
- 检测侧：`jmp short` 的目标落在 nop 填充区、后继字节为 `13 90…` 之类疑似数据的情况值得怀疑；`add reg, 19h` 这类返回值偏移紧跟 `push; retn` 亦可批量筛出。
- 防御（开发侧）：花指令只提高静态阅读成本，不是安全边界；结合反调试会进一步加大动态分析成本。
