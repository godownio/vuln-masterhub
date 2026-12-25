---
id: code-analysis-reverse-obfuscation-call5-add-esp-jnz-jz-pop-jmp-eax-junk
title: call $+5; add dword ptr [esp], 11h; jnz/jz 同一落点; pop eax; jmp eax —— 改写返回地址式入口反汇编花指令，中间夹 E9 28 14 垃圾字节让静态线性反汇编错位
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: call5-add-esp-jnz-jz-junk-pop-eax-jmp-eax
tags:
- reverse
- obfuscation
- anti-disassembly
- junk-code
- x86
- ida
- windows
- gandcrab
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T18:59:59+08:00'
  notes: 已对照原文与图 16-18 核对：0x4041A1 call $+5/add [esp],11h/jnz-jz 同落点 0x4041B5/pop eax;jmp eax/E9 28 14 垃圾字节、0x2F4148 同构（→0x2F4164，续 0x2F5008/0x2F690D 版本检查/0x2F69B3 token）、去混淆前后 IDA 视图（img 16 jmp near ptr 0FF385BF1h；img 17 db 0E9h/28h/14h、loc_4041B5 pop eax;jmp eax、add cl,ch）均一致；dedup 的两个 likely_duplicate（EB FF 自跳中段；jz 跳过 E8 垃圾）字节布局不同，理由成立；未复现
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-call5-add-esp-jnz-jz-pop-jmp-eax-junk/
draft: false
kb_aliases:
- call $+5 花指令
- add dword ptr [esp] 花指令
- jnz/jz 同一落点
- pop eax; jmp eax 跳转
- 反静态反汇编
- GandCrab 入口花指令
- 改写返回地址跳转
---

## 一句话结论

样本入口（0x4041A1）与二级函数入口（0x2F4148）用同一段反静态反汇编花指令：`call $+5` 把下一条指令地址压栈，`add dword ptr [esp], 0x11` 把返回地址改成真正的跳转目标，随后 `jnz`/`jz` 两条互补条件跳转指向同一个 `pop eax; jmp eax`，中间夹着永不执行的 `E9 28 14`（与错位的 `add cl, ch`）垃圾字节；只有 `pop eax; jmp eax` 真正把控制流带到 0x4041BA（第二处 0x2F4164）继续执行。

## 原理

- **地址算术**：`call $+5`（E8 00 00 00 00）压入下一条指令地址 0x4041A9；`add dword ptr [esp], 0x11`（83 04 24 11）把栈顶改成 0x4041A9 + 0x11 = 0x4041BA。
- **互补条件跳转恒成立**：0x4041AE 的 `jnz short 0x4041B5`（75 05）与 0x4041B0 的 `jz short 0x4041B5`（74 03）互斥且同落点——无论 ZF 为何，总有一条跳到 0x4041B5 的 `pop eax`，弹出 0x4041BA 到 EAX，`jmp eax`（FF E0）跳过去。
- **垃圾字节让线性反汇编错位**：0x4041B2 的 `E9 28 14` 是 3 字节 jmp near 立即数，但永远不会被执行；0x4041B8 的 `add cl, ch`（00 E9 重叠字节）也是数据。条件跳转在 IDA 里有 taken 与 fall-through 两个后继：jnz 落到 jz，而 jz 的 fall-through 落到 0x4041B2 的 E9，于是 IDA 把 `E9 28 14` 连同后续字节一起读成 5 字节 `jmp near ptr 0FF…h`（远超模块的乱目标，img 16 显示为 `jmp near ptr 0FF385BF1h` 一类），把真实目标 0x4041B5 的 `pop eax; jmp eax`（58 FF E0）吞进操作数，之后按 `db 0E0h` / `dd ...` 处理（原文去混淆前 img 16）；去混淆并 `C` 重定义后（img 17）才恢复成 `db 0E9h` `db 28h` `db 14h`、`loc_4041B5: pop eax; jmp eax`、`add cl, ch`、`call loc_40414B`。
- **第二处同构**：0x2F4148 处是 `call 0x2F4153; add dword ptr [esp], 0x11; jnz 0x2F415F; jz 0x2F415F; db E9 28 14; pop eax; jmp eax`，0x2F4153 + 0x11 = 0x2F4164，从 0x2F4164 的 `call 0x2F5008` 继续（随后是 0x2F690D 版本检查、0x2F69B3 token 权限等）。
- **为什么能骗过静态分析**：条件跳转有 taken 与 fall-through 两个后继——jnz 落到 jz，jz 的 fall-through 落到 0x4041B2 的 E9；IDA 从那里按 jmp near 继续解码、吃掉 0x4041B5 的 pop eax/jmp eax，后续只能按 db/dd 处理（img 16）。而 CPU 的真实路径是 jnz/jz → 0x4041B5 的 pop eax → jmp eax → 0x4041BA，0x4041BA 这个由栈值计算出来的目标静态交叉引用看不到，要按 `add dword ptr [esp], 0x11` 的常量算出来才能在去混淆后（img 17）接上。单靠 jnz/jz 同目标本身并不一定骗过 IDA，关键是 fall-through 位置放了 E9 垃圾字节、且真目标是寄存器计算跳转。

## 触发条件

- 样本入口点 0x4041A1 被调用（外层加载器 `leave; jmp eax` 跳入）即执行该花指令；
- 二级函数 0x2F4148 被调用时再执行一次同构花指令；
- 分析场景：用 IDA 静态打开样本，未修正花指令时入口附近反汇编错位。

## 利用步骤

1. 在 0x4041A1 处按字节看：`E8 00 00 00 00`（call $+5）、`83 04 24 11`（add dword ptr [esp], 0x11）、`75 05 74 03 E9 28 14`、`58 FF E0`（pop eax; jmp eax）。
2. 算目标：call 压入 0x4041A9，加 0x11 得 0x4041BA。
3. 在 IDA 里把 0x4041B2 起的 `E9 28 14` 与 0x4041B8 的 `add cl, ch` 从代码改为数据/未定义（U 或 Undefine），在 0x4041BA 处重新创建代码（C），花指令即被剥离。
4. 重新反汇编后可见 `0x4041BA call loc_40414B; push 0; call ExitProcess; pop ebp; retn`。
5. 同法处理第二处：0x2F4148 的 `call 0x2F4153` + `add dword ptr [esp], 0x11` → 0x2F4164，修正后继续分析 0x2F5008 / 0x2F690D / 0x2F69B3。
6. 判据：凡「call $+5（或 call 下一地址）→ 对 [esp] 加常量 → jnz/jz 同目标 → pop reg; jmp reg」的模式都可按同一算法求目标地址（压栈地址 + 增量）。

## PoC

无 PoC（原文为 IDA 截图）。字节级还原（第一处）：

```
004041A1  push ebp
004041A2  mov ebp, esp
004041A4  call $+5                     ; E8 00 00 00 00, pushes 0x4041A9
004041A9  add dword ptr [esp], 11h     ; 83 04 24 11 -> 0x4041BA
004041AE  jnz short 0x4041B5           ; 75 05
004041B0  jz  short 0x4041B5           ; 74 03
004041B2  db 0E9h, 28h, 14h            ; junk (never executed)
004041B5  pop eax                      ; eax = 0x4041BA
004041B6  jmp eax                      ; -> 0x4041BA
004041B8  ; (00 E9 ... = add cl, ch)   junk
004041BA  call loc_40414B
004041BF  push 0
004041C1  call ExitProcess
```

第二处（0x2F4148）：`call 0x2F4153; add [esp], 0x11; jnz/jz 0x2F415F; db E9 28 14; pop eax; jmp eax` → 0x2F4164。

## 变体与关联

- [[code-analysis-reverse-obfuscation-call5-pop-add-jmp-rax-eb-prefix-misaligned-jmp]]：call $+5 后 pop 寄存器 + add + jmp 寄存器的近亲花指令。
- [[code-analysis-reverse-obfuscation-call5-retaddr-jump-eb-e9-rebuild]]、[[code-analysis-reverse-obfuscation-retn-jmp-disp-byte-eb-eb13-overlap-jumpout]]：同样针对返回地址/重叠字节做文章的反汇编花指令。
- [[code-analysis-reverse-unpacking-shellcode-hash-api-mem-pe-rebuild-atexit-oep]]：用该花指令的 loader 链。
- 变体：把 `add dword ptr [esp], imm` 换成 `pop reg; add reg, imm; jmp reg`；或把 jnz/jz 换成 `jmp short $+2` + 垃圾字节；或把增量改成负数回到前面的真实代码。
- 边界：0x11 增量、0x4041A9 → 0x4041BA 与 0x2F4153 → 0x2F4164 的目标都是该样本地址，换样本要按字节重算。

## 检测与防御

- 分析侧：对入口做字节模式匹配（`E8 00 00 00 00 83 04 24 ?? 75 ?? 74 ?? E9` 或 `pop reg; jmp reg`），或用模拟器执行到 jmp 寄存器；IDA 脚本可自动把 `add [esp], imm` 的目标改为交叉引用。
- 检测侧：这类花指令常出现在恶意样本入口/关键函数，静态引擎遇到「call $+5 + 对 [esp] 加常量 + jnz/jz 同落点」可打标为反汇编花指令。
- 防御：此类手法只对抗静态反汇编，动态单步（在 jmp eax 处看 EAX）即可绕过；配合调试器单步与内存断点，不要依赖静态交叉引用。
