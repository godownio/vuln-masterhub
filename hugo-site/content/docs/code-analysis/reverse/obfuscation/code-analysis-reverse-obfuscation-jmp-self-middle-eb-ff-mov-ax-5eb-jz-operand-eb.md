---
id: code-analysis-reverse-obfuscation-jmp-self-middle-eb-ff-mov-ax-5eb-jz-operand-eb
title: 反汇编 patch 花指令：EB FF 跳入 jmp 自身中段配 inc/dec eax，与 jz 跳进 mov ax,5EBh 立即数内 EB 的错位解码
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: x86-jmp-self-middle-eb-ff-and-operand-eb-jz-overlap-junk
tags:
- reverse
- obfuscation
- anti-disassembly
- junk-code
- ida
- x86
- patch
- eb-ff
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1328
  verified_at: '2026-12-16T17:46:16+08:00'
  notes: 已对照原文核对（content.md 全文 + 12 张 IDA 静态/动态调试与 Patch Bytes 截图）：式1 EB FF 跳入自身第二字节 FF→FF C0/FF C8(inc/dec eax)、式2 mov ax,5EBh(66 B8 EB 05)+xor eax,eax+74 FA 跳入立即数 EB→EB 05、0x14000100D 假 EB、sp-analysis failed、动态单步 RIP 落入中段按 c 恢复、IDAPython NopBytes 片段均与原文一致；失败尝试 jz/jnz 同目标已在原理中如实记录。dedup 除自身外 top 为 code-analysis-reverse-obfuscation-jz-skip-e8-junk-ida-repair(likely_duplicate 0.922)，其字节模式为 31 C0 74 02 E8 05(jz 跳过 E8)，与本卡 EB FF 自身跳转及立即数 EB 跳板机制/PoC 不同，force 新增理由可接受；原文无受影响版本、无 CVE。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-jmp-self-middle-eb-ff-mov-ax-5eb-jz-operand-eb/
draft: false
kb_aliases:
- EB FF 花指令
- jmp 到 jmp+1
- 跳入指令中间
- mov ax,5EBh 花指令
- 74 FA jz 回跳
- 错位解码花指令
- 反-反汇编 patch
---

## 一句话结论

x86 变长指令的中间字节可以被解释成另一条指令：`EB FF`（jmp -1）会跳到 jmp 自己的第二字节 `FF`，按 `FF C0`=inc eax、`FF C8`=dec eax 组成净效果为零的第二解码流，使线性/递归反汇编与栈分析错位；更复杂的一式是在 `mov ax,5EBh`（66 B8 EB 05）后接 `xor eax,eax` 并 patch `74 FA`（jz -6）跳到 mov 立即数里的 `EB` 字节，再按 `EB 05`=jmp +5 跳回正常流程，旁边再放一个假 `EB` jmp 进一步迷惑反汇编器。无 anti-debug 时动态调试单步即可看清真实流，去花把整段 NOP 或用 IDAPython PatchByte(0x90)+MakeCode。

## 原理

- **线性扫描 vs 递归下降**：x86 指令变长，从不同起点解码同一段字节会得到不同的指令流；若跳转落入指令中间（misaligned），静态视图就可能把后续真指令吞进操作数或解出乱码，而 CPU 按真实跳转目标执行。
- **式 1：jmp 落入自身中段（EB FF）**
  - 在一堆 nop 里 patch `EB FF`（jmp rel8 -1）：目标 = 下一条指令地址 -1 = jmp 指令自己的第二个字节。IDA 显示 `jmp short near ptr loc_xxx+1`（目标落在指令中间）。
  - 从 0x…19 的 `FF` 字节起继续解码，紧跟的字节组成 `FF C0` = inc eax，再接 `FF C8` = dec eax（两者净效果为零），随后回到正常指令。
  - 若把 0xEB 手动按 `d` 当数据处理，会导致 IDA 栈平衡分析失败（`main endp ; sp-analysis failed`）。
  - 动态调试时单步到 `FF` 字节，IDA 会弹 “IDA has detected that RIP points inside a previously defined instruction … Would you like to directly create an instruction at RIP?”，按 Yes 或 `c` 可把中段识别成 `inc eax` / `dec eax`。
- **式 2：借操作数里的 EB 字节做跳板**
  - `mov ax, 5EBh`（66 B8 EB 05）的立即数里带一个 `EB`；随后 `xor eax,eax`（31 C0，清零 EAX，无副作用）。
  - 在其后 patch `74 FA`（即 `jz jz-6`，位移 -6），让 `jz` 跳回 `mov ax,5EBh` 的第二个立即数字节（那个 `EB`）：从那里开始解码是 `EB 05` = `jmp +5`，落到后面的正常指令（nop 之后接 `lea rcx, Str` / `call puts`）。
  - 在 `jz` 之后（0x…100D）再 patch 一个 `EB` 假 jmp，使静态视图里 jz 落入 mov 中间 + 假 jmp 指向远处（原文重开 IDA 后显示 `jmp short near ptr 140000F9Fh`），反汇编视图错乱。
  - 动态调试：在 `jz` 下断，步过后 RIP 落到 `0x…1007`（按字节显示 db 0EBh、db 5、31h、0C0h…）；按 `c` 识别为 `jmp short loc_…100E`，执行流回到 `EB 05` 之后的正常代码。
- **失败的尝试**：`jz` 与 `jnz` 跳到同一地址在原文实验中并没有骗过 IDA 的反汇编引擎（两者目标一致，IDA 仍正常展示后续计算）；除非再跳到前面提过的 EB 花指令上，作者认为无新意。
- **去花**：这类花指令不含反调试，动态调试单步即可看清真实执行逻辑；确认净效果后把花指令整段 nop（N 连），并用 IDAPython 批量：`PatchByte(start+i, 0x90)` 之后 `MakeCode(start)`。

## 触发条件

- 目标为 x86/x86-64 二进制并被 IDA 加载；存在跳转落入指令中间的花指令 patch。
- 分析者可动态调试（原文此例无 anti-debug）。

## 利用步骤

（分析 / 去花视角）

1. 静态发现 `jmp short loc_xxx+1` 或 `jz short loc_xxx+2` 等跳转落入指令中间，或 sp-analysis failed 等异常。
2. 动态调试：在可疑 jz/jmp 处下断点，单步观察 RIP 落入的字节；IDA 弹窗选 Yes 或按 `c` 把中段识别为指令。
3. 确认真实执行流：`EB FF` → `FF C0`(inc eax)、`FF C8`(dec eax)；式 2 的 `jz -6` → `EB 05`(jmp +5) → 正常流程。
4. 将整段花指令（含假跳转）`nop`：手工改字节或 IDAPython：
   ```python
   def NopBytes(start, length):
       for i in range(0, length):
           PatchByte(start + i, 0x90)
       MakeCode(start)
   NopBytes(addr, n)
   ```
5. 重新 `c`/`p` 分析、F5 验证反编译恢复。

## PoC

原文无完整 PoC 脚本（手工 IDA patch + 动态调试截图）。去花 IDAPython 片段：

```python
def NopBytes(start, length):
    for i in range(0, length):
        PatchByte(start + i, 0x90)
    MakeCode(start)
NopBytes(addr, n)
```

字节布局示意（式 1，地址依原文 0x140001018；重叠字节为从中间解码）：

```text
140001018: EB FF        ; jmp -1，目标 = 140001019（jmp 指令自己的第二字节 FF）
140001019: FF C0        ; 从 FF 起解码 = inc eax
14000101B: FF C8        ; dec eax
14000101D: 90 ...       ; 接原代码
```

字节布局示意（式 2，地址依原文 0x140001005）：

```text
140001005: 66 B8 EB 05  ; mov ax, 5EBh（立即数含 EB）
140001009: 31 C0        ; xor eax, eax
14000100B: 74 FA        ; jz -6 -> 跳到 140001007 的 EB
14000100D: EB xx        ; 假 jmp（迷惑反汇编器）
14000100F: 90 90        ; nop
140001011: lea rcx, Str ; "nop me" 原流程
; 从 140001007 解码: EB 05 ; jmp +5 -> 14000100E
```

## 变体与关联

- 同系卡：`code-analysis-reverse-obfuscation-call5-retaddr-jump-eb-e9-rebuild`（call $+5 取 EIP 型 jmp）、`code-analysis-reverse-obfuscation-jz-skip-e8-junk-ida-repair`（jz 跳过 E8 垃圾字节）、`code-analysis-reverse-obfuscation-broken-code-alignment-opcode-swallow`、`code-analysis-reverse-obfuscation-x86-64-instruction-overlap-dual-stream`、`code-analysis-reverse-obfuscation-junk-instruction-equivalence-cancellation`、`code-analysis-reverse-obfuscation-junk-code-stack-imbalance-sp-analysis-altk`、`code-analysis-reverse-obfuscation-idapython-wildcard-binsearch-patch`。
- 变体：`jz`/`jnz` 同目标（对 IDA 无效，未单独成卡）；可与前面的 EB 花指令组合成多级跳转。
- 边界：本例人工分析后发现花指令净效果为零（inc/dec 抵消、xor eax,eax 无副作用），直接 NOP 即可；若花指令中夹着真实跳转/假 jmp，需先还原执行流再处理，不能盲 NOP 掉必要跳转。

## 检测与防御

- 检测（分析侧）：扫描跳转目标落在指令中间（`EB FF`、`74 FA` 等短跳负位移指向操作数/指令内字节）、sp-analysis failed、可疑 db 字节后接正常指令的模式。
- 去花：动态单步确认执行流后，对花指令字节批量 NOP（PatchByte 0x90 + MakeCode），保留并重建真实 jmp 目标。
- 防御（开发侧）：花指令只提高静态阅读成本，不能作为安全边界。
