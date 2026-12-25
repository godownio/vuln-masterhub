---
id: code-analysis-reverse-obfuscation-x86-function-instruction-shatter-relink
title: X86 函数级指令粉碎混淆：每条指令拆块随机乱序到新 text 段，popfd/pushfd + call/pop/add/push/ret 链回执行顺序并修复重定位
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: x86-function-instruction-shatter-relink-obfuscation
tags:
- reverse
- obfuscation
- anti-disassembly
- anti-decompilation
- x86
- pe
- udis86
- asmjit
- relocation
- control-flow
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1224
  verified_at: '2026-12-14T06:49:02+08:00'
  notes: 已对照原文全文与15张图核对：图01/02 IDA基本块与流图、图03函数窗口、图04/05 _WinMain@16起止0x45D840-0x45E6B4、图06自研Obfuscater识别sub_0045D840 size:3700与IDA一致、图07 Procmon2.exe 2.02MB、图08混淆后程序正常运行、图09/10混淆前反汇编与F5、图11入口jmp _WinMain@16_0;retn+垃圾字节、图12/14 chunk模板（pushfd;mov[esp-4],reg;add esp,-4;call $+5;pop reg;add reg,负偏移;add reg,已patch的下块偏移;push reg;retn）与块间垃圾字节、图13 F5仅余__readeflags();JUMPOUT(CS,6286710)、图15为demo发布配图。卡片所述chunk结构与原文代码逐行一致（pop/popfd前缀、jcc/call改长指令+0xAAAAAAAA占位、add reg,-(13+前缀+指令长)、0xdeadbeaf占位、函数体*100空间随机放置、5-20字节垃圾、入口E9 jmp+C3、新text段插reloc前合并重建reloc）均核实。原文自述为玩具demo（未做代码变形/常量隐藏/导入表加密）但procmon2.exe实测正常运行，confidence high成立。无比赛名与source字段，无版本信息。dedup候选call5卡为同源原语但本卡为整函数粉碎+PE段/重定位重建，非同链。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-x86-function-instruction-shatter-relink/
draft: false
kb_aliases:
- 函数粉碎
- 代码块粉碎
- 指令乱序混淆
- 控制流粉碎
- 指令块随机乱序
- call $+5 链接指令块
- PE 新 text 段混淆
---

## 一句话结论

以函数为单位把每条指令拆成独立 chunk，随机乱序写入新建的 text 段，chunk 之间插入 5–20 字节随机花指令；每个 chunk 用 `pop reg; popfd` 恢复状态、执行原始指令后用 `pushfd; call $+5; pop reg; add reg,<块内偏移>; add reg,<下块偏移占位>; push reg; ret` 跳到下一 chunk，最后统一修复 jcc/call 目标与 PE 重定位表，并把原函数入口改成 `jmp` 到首 chunk。效果是程序照常运行，但 IDA 的块级控制流与 F5 伪代码被粉碎（只剩 `readeflags`/`JUMPOUT`）。

## 原理

- **基本块与控制流平坦化**：常规混淆按 jcc 把函数切成基本块，再用分发器打乱块间关系；本文走更细的粒度——以单条指令为块。
- **chunk 链接原语**：每条指令生成一个自包含 chunk：
  - `pop reg; popfd`：从栈恢复进入本块时保存的寄存器与标志位；
  - 原始指令：若是 jcc/call，换成 6/5 字节长编码并把 4 字节位移填 `0xAAAAAAAA` 占位；
  - `pushfd; mov [esp-4], reg; add esp,-4`：保存标志位并压入寄存器；
  - `call $+5; pop reg`：取得当前 EIP；
  - `add reg, -(13+前缀长度+指令长度)`：回算出本 chunk 起始地址；
  - `add reg, 0xdeadbeaf`：占位，稍后 patch 为到下一 chunk 的偏移；
  - `push reg; ret`：ret 跳到下一 chunk，下一 chunk 开头 `pop reg; popfd` 正好消费。
- **随机乱序与花指令**：申请 `function.size*100` 的新空间，按随机顺序放置各 chunk，chunk 间写入 5–20 字节随机垃圾，使相邻空间指令与执行顺序无关。
- **跳转修复**：遍历原始指令序列，把 `0xdeadbeaf` 改为下一 chunk 地址差；jcc/call 的 `0xAAAAAAAA` 若目标在函数内则指向对应 chunk，在函数外则按原 VA 重算 rel；函数最后一条指令随机跳到前面某块（正常不会执行到）。
- **重定位修复**：混淆前扫描函数内所有重定位项；新 chunk 的 VA 由新段基址计算，重写 RVA/typeOffset；PE 布局上把新 text 段插到原 reloc 段之前、向下合并 reloc，再在其后新建 reloc 段。
- **原函数入口**：入口 6 字节改为 `E9 <jmpoffset> C3`（jmp 到首 chunk + retn），剩余函数空间填随机字节；IDA 看到的是入口 jmp、一堆垃圾字节与互不相连的 chunk。
- **函数识别前提**：从入口点启发式分析——记录 jcc 最大跳转目标、遇 ret 比较当前位置、向上无条件 jmp 结束、nop/连续 int3/`add [eax],al` 结束、函数首条 jmp、下一函数特征（push esp; mov ebp,esp）、call 立即数入待分析队列。

## 触发条件

- 目标为 PE32 x86 程序，函数边界可被上述启发式识别（有调试信息/符号更准）。
- 混淆目标是阻碍静态反编译/控制流分析，而非对抗动态调试（该方案不抗单步/跟踪）。
- 混淆器需正确修复 jcc/call 与重定位，否则程序崩溃；代码与数据混杂（如 Delphi）或花指令导致函数识别失败时不适用。

## 利用步骤

1. 用 udis86 从入口点启发式分析，建立函数表（起始地址、大小）。
2. 对目标函数抽取指令流，记录地址、长度、类型、操作数类型、跳转目标与重定位项。
3. 用 asmjit 为每条指令生成 chunk（上述前后缀；jcc/call 用长编码 + 占位偏移）。
4. 申请大空间，随机顺序放置 chunk 并插入随机花指令字节。
5. 按原始顺序 patch chunk 间偏移（0xdeadbeaf）与 jcc/call 目标（0xAAAAAAAA）。
6. 计算新 RVA，重建重定位表与新 text 段，合并/重建节表。
7. 原函数入口写 `jmp` 到首 chunk，其余字节填随机；保存新 PE。
8. 验证程序运行；IDA 中确认函数被拆成大量孤立块、F5 伪代码失效。

## PoC

chunk 生成核心（asmjit，原文）：

```cpp
// 每条原始指令生成一个自包含 chunk
assember.pop(registers[index]);
assember.popfd();                                   // 恢复标志位
assember.embed(insn, insn_len);                     // 原始指令；jcc/call 换长编码+0xAAAAAAAA
assember.pushfd();
assember.mov(x86::dword_ptr(x86::esp, -4), registers[index]);
assember.add(x86::esp, -4);                         // 压入 reg
Label label = assember.newLabel();
assember.call(label);
assember.bind(label);
assember.pop(registers[index]);                     // call $+5; pop reg
assember.add(registers[index], -(13 + prexCodeSize + insn_len)); // 回算 chunk 起始
assember.add(registers[index], 0xdeadbeaf);         // 到下一 chunk 的偏移占位
assember.push(registers[index]);
assember.ret();
```

跳转修复与入口改写（原文节选）：

```cpp
// 相邻 chunk 执行顺序
offset = chunkbox[i + 1].memoryAddress - chunkbox[i].memoryAddress;
memcpy(SearchBytes(begin, end, &offset_flag, 4), &offset, 4);

// jcc/call 目标：函数内指向对应 chunk，函数外按原 VA 重算
offset = addr - ((DWORD64)begin + chunkbox[i].prexCodeSize) - 5; // jmp/call 5 字节，jcc 6 字节

// 原函数入口：jmp 首 chunk + retn，剩余填随机
char opcode[] = { 0xe9, 0, 0, 0, 0, 0xc3 };
DWORD jmpoffset = firstCodeVa - function.loadImageAddress - 5;
memcpy(opcode + 1, &jmpoffset, 4);
memcpy(function.memoryFileAddress, opcode, 6);
GetRandomBytes(function.memoryFileAddress + 6, function.size - 6);
```

原文对 procmon.exe 的 WinMain（0x45D840，大小 3700）粉碎后生成 Procmon2.exe（1.95MB → 2.02MB），程序正常运行；IDA 中入口变为 `jmp _WinMain@16_0; retn` + 垃圾字节，函数体由大量 `pop/popfd/…/call $+5/pop/add/add/push/ret` 的 chunk 与随机字节组成，F5 只剩 `__readeflags(); JUMPOUT(CS, 6286710)`。

## 变体与关联

- 链接原语与 call5 花指令同源（`call $+5; pop; add; …; ret`），单条花指令的重建见 [[code-analysis-reverse-obfuscation-call5-retaddr-jump-eb-e9-rebuild]]；本卡把该原语扩展为整函数的指令块调度。
- 控制流平坦化（分发器）路线见 [[code-analysis-reverse-obfuscation-ollvm-cff-bcf-substitution]]、[[code-analysis-reverse-obfuscation-js-ast-control-flow-flattening-restore]]；本卡是"无分发器、逐指令块随机放置"的极端形态。
- 花指令/等价抵消类混淆见 [[code-analysis-reverse-obfuscation-junk-instruction-equivalence-cancellation]]；IDA 修复思路见 [[code-analysis-reverse-obfuscation-jz-skip-e8-junk-ida-repair]]、[[code-analysis-reverse-obfuscation-x86-64-instruction-overlap-dual-stream]]。
- 分析侧变体：hook ret/单步记录 chunk 地址序列，或模拟执行重建原始指令顺序；也可识别 `popfd` 后紧跟原始指令、`call $+5` 后 `add reg, imm` 的固定模板批量定位 chunk。

## 检测与防御

- 分析/检测：PE 中出现新增 text 段与重建的 reloc 段、函数入口为 `jmp` + 随机字节、函数体内大量 `popfd/pushfd` 与 `call $+5; pop; add; push; ret` 模板、孤立小块间填充随机字节；静态签名应针对这些模板，动态侧用单步/模拟执行还原执行顺序。
- 防御（对使用该混淆的恶意样本）：该方案只抗静态反编译，不抗调试/沙箱；以行为与内存检测为主，静态规则仅作辅助。
- 局限：函数识别是启发式的，代码/数据混杂或花指令会让分析失败；未实现代码变形、常量隐藏、导入表加密，配合其他混淆层效果更强。
