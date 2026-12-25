---
id: code-analysis-reverse-obfuscation-ollvm-cff-ida-debug-f9-f4-buffer-anchor
title: OLLVM 控制流平坦化动态调试提效：分派链尾块下断 F9 跳块、F4 越过重复块、盯索引数据缓冲区定位 XOR 与比较
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: ollvm-cff-ida-debug-f9-f4-buffer-anchor
tags:
- reverse
- obfuscation
- ollvm
- control-flow-flattening
- dynamic-debugging
- ida
- x86-64
- xor
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T20:54:58+08:00'
  notes: 已对照原文全文与 17 张截图（抽验 02/03/04/07/08/09/10/11/12/13/14/15/16/17：strings 含 Obfuscator-LLVM clang 4.0.1、.data 明文串、loc_400979 读输入写入 dword_6130D0[index*4]、loc_4009A9 index++、loc_40095C cmp index,20h cmovb、loc_4009C6 首段 buffer[index]+=buffer[index-1] 累加、0x40F13D add 68h/1Ch、index-- 0xFFFFFFFF、0x411A4A xor eax, ds:dword_6130D0[rcx*4]、0x6130D0 全 0x61 与 XOR 后前 0x10 dword 变化、loc_412385 cmp esi,edi cmovnz）核对一致；小修正：.data 明文串为 31 字符（截图长度 0x1F，12345…z），原文脚本里 dic 是补前导 0 的 32 字符串，已在卡内注明并同步 staging 草稿。卡内无比赛名/题目名/作者名/来源 URL/文章 ID/附件链接；domain=code-analysis 与 path 首段一致；原文未声明受影响版本（Obfuscator-LLVM 4.0.1 为样本编译器版本，非受影响版本），未填 affected_versions 正确；dedup duplicate 仅自身，related 的 microcode 去平坦化与 deflat/angr 卡非同链。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-ollvm-cff-ida-debug-f9-f4-buffer-anchor/
draft: false
kb_aliases:
- OLLVM 动调提效
- 控制流平坦化动态调试
- 分派链尾块下断
- F9 跳块
- F4 运行到光标
- 数据缓冲区锚点
- Obfuscator-LLVM 4.0.1
---

## 一句话结论

面对 Obfuscator-LLVM 控制流平坦化（-fla）的 64 位 ELF，不必先静态去平坦化：先用 strings/xref 锁定输入提示与全局数据缓冲区，再从 main 动态调试——平坦化区里过渡块只有 jmp/jz 且与输入无关，所以在每条分支链的最后一个基本块下断点后按 F9 在块间跳跃；进入 IDA 画不出 CFG 的超大块后，用 F4（运行到光标处）越过重复的拷贝与 index 自增/自减循环，并始终以循环计数器 `ds:index` 和按 index*4 索引的 dword 缓冲区为锚点，就能快速找到读输入、常量初始化、XOR 变换和最终逐字节比较这几处关键点。

## 原理

- **平坦化形态**：OLLVM 的 -fla 把函数拆成大量小基本块，每块末尾把常量状态写进栈上状态槽（原文为 `mov [rbp+var_44], <常量>; jmp loc_412455`）再跳到统一分派器；分派器按状态值选下一块，带条件时用 `cmovb`/`cmovnz` 在状态常量间选择（如 `cmp ds:index, 20h; cmovb eax, ecx`）。IDA 的 CFG 因此呈“蜘蛛网”状；同函数里还混有花指令/不透明谓词块（`E9 00 00 00 00 jmp $+5`、`sub eax, 常量; jz loc_xxx`）和指令替换痕迹（如 `sub eax,20h; add eax,20h` 相互抵消）。
- **为什么能按 F9 跳块**：从当前块到下一关注块之间，程序走的是“块尾 → 分派器 → 下一块”的纯跳转链，其中只有 jmp/jz，不读取输入、也不修改除指令指针外的状态。把断点下在每条分支链的最后一个基本块上并按 F9 直达该块，等价于单步穿过中间所有分派块，却省掉了反复的 `jmp` 与状态搬运。
- **为什么用 F4 越过重复块**：平坦化把普通循环（拷贝、index++、index--）拆成大量语义重复的基本块，它们不产生新的数据语义。在重复片段末尾（出现新立即数、xor、cmp 的地址）把光标放好后 F4 运行到光标处，可一次跳过成百上千次重复迭代。
- **为什么盯数据缓冲区**：混淆改变的是控制流，数据流仍写回原地址（原文：循环计数器 `ds:index`，`ds:dword_6130D0[index*4]` 为变换缓冲区，`byte_613050` 为最终比较表）。用可辨识的输入（如 32 个 'a'）跑一遍，缓冲区立刻出现 32 个 0x61 的 dword，即可确认“读输入→写缓冲区”循环；之后缓冲区每次出现新变化，就是一段新变换的边界。
- **为什么看到 XOR 就可转离线**：XOR 自逆且逐位线性。看到 `xor eax, ds:dword_6130D0[rcx*4]` 时，在指令前后 dump 两个操作数数组即可在 Python 中复现，无须继续单步剩下的大量平坦化代码。

## 触发条件

- 样本由 Obfuscator-LLVM（原文 4.0.1）或类似 LLVM 混淆器以平坦化（-fla，可叠加 -sub/-bcf）编译；`strings` 可见 `Obfuscator-LLVM clang version`。
- 目标为 64 位 Linux ELF，IDA 能识别 main 与全局变量，可连远程调试服务（linux_server64 等）或本地调试。
- 程序有输入提示/成功失败提示等字符串可做 xref 锚点；核心校验在单一被平坦化的大函数内，并按固定循环计数器读写全局 dword 数组。
- 逐条单步代价过高（CFG 巨大，存在 IDA 无法绘制 CFG 的超大基本块）。

## 利用步骤

1. `file` 看架构；`strings` 找 `Obfuscator-LLVM clang version`、输入提示（长度 32）与成功/失败串，并留意 .data 中的可读明文串（原文 31 字符 `12345abcdefghijklmnopqrstuvwxyz`）；对提示串交叉引用，先记下它引用的全局数据（原文：变换缓冲区 `ds:dword_6130D0`、最终比较表 `byte_613050`）。
2. 从 main 开始 F8，进入平坦化区后确认每块尾部都是 `mov [rbp+var_44], <常量>; jmp loc_412455`，块间只有 jmp/jz 且没有依赖输入的分支；在每个分支链的最后一个基本块下断点、取消中间断点，F9 在块间跳跃。
3. 用全 'a' 的 32 字节输入试跑，到读输入块（原文 `loc_400979`）：`movsx eax, [rbp+rcx+var_30]` 读第 index 个字符 → `sub eax,20h; add eax,20h`（抵消）→ `mov ds:dword_6130D0[rcx*4], eax`。随后 `index++`（`loc_4009A9`）与 `cmp ds:index, 20h; cmovb`（`loc_40095C`）确认这是 32 次循环；内存窗口可见 0x6130D0 起 32 个 0x61。
4. 循环退出后进入超大基本块 `loc_4009C6`（IDA 不画 CFG）：盯 `ds:index` 与缓冲区，用 F4 跳过重复片段。前段是 `buffer[index] += buffer[index-1]` 式累加（用 `ds:dword_6138F4/F8` 暂存 index-1/index）；接着是大量 index++，滚到 0x40F13D 出现常量写入（`mov eax,68h`、`add eax,1Ch` 等写进 `buffer[...]`），0x613850 起出现常量数组 [0x68,0x1C,…]。
5. 继续 F4 跳过大段 index--（`add eax,0FFFFFFFFh`）；其后又有一块数据被拷到缓冲区高偏移处（原文 0x1d0*4）。
6. 到 0x411A06 的 XOR 段：`add eax,1E0h` 定位常量区，`xor eax, ds:dword_6130D0[rcx*4]` 后写回。在 xor 前后 dump 缓冲区：只有前 0x10 个 dword 变化（0x16,0x15,0x7B,0x36,0x67,0x32,0x33,0x32,0x63,0x3C,0x6D,0x3C,…），记录参与的常量数组。
7. 末尾 `loc_412385` 是比较：`mov esi, ds:dword_6130D0[rdx*4]; movsx edi, byte_613050[rdx]; cmp esi, edi; cmovnz eax, ecx`，即逐 dword 与字节表比较并用 cmovnz 选成功/失败状态。至此校验链确认：输入 → dword 缓冲 → 累加/常量变换 → XOR → 与表比较。
8. 因 XOR 可逆，后续不必再单步：直接按 XOR 关系离线还原输入（见 PoC 与关联卡）。

## PoC

```text
# 关键观察点（IDA 动态调试）
# 1) 分派形态
loc_400979: ... mov [rbp+var_44], 19142DA4h ; jmp loc_412455
loc_4009A9: mov eax, ds:index ; add eax,1 ; mov ds:index,eax ; ... ; jmp loc_412455
loc_40095C: cmp ds:index, 20h ; cmovb eax, ecx ; ... ; jmp loc_412455
# 2) 读输入 -> dword 缓冲（全 'a' 试跑后 0x6130D0 起 32 个 0x61）
loc_400979: movsx eax, [rbp+rcx+var_30] ; sub eax,20h ; add eax,20h ; mov ds:dword_6130D0[rcx*4], eax
# 3) 超大块内用 F4 跳重复片段，XOR 处下断 dump
0x411A4A: xor eax, ds:dword_6130D0[rcx*4] ; mov ds:dword_6130D0[rcx*4], eax
#   前 0x10 个 dword 变化: 0x16 0x15 0x7B 0x36 0x67 0x32 0x33 0x32 0x63 0x3C 0x6D 0x3C ...
# 4) 最终比较
loc_412385: mov esi, ds:dword_6130D0[rdx*4] ; movsx edi, byte_613050[rdx] ; cmp esi, edi ; cmovnz eax, ecx
```

说明：本卡是调试方法，没有可直接运行的独立 PoC；上列为原文动调观测点。原文给出的还原脚本见 [[ctf-reverse-ollvm-flat-xor-dict-template-recover]]。

## 变体与关联

- 静态去平坦化互补路线：deflat/debogus 符号执行、IDA microcode 去 OLLVM CFF、Frida 动态追踪，分别见 [[code-analysis-reverse-obfuscation-ollvm-deflat-bss-opaque-predicate-d810]]、[[code-analysis-reverse-obfuscation-ida-microcode-ollvm-cff-unflatten]]、[[code-analysis-reverse-obfuscation-ollvm-cff-frida-trace]]；本卡是不依赖符号执行、纯 IDA 动调的轻量路线。
- OLLVM 原理与其它混淆形态见 [[code-analysis-reverse-obfuscation-ollvm-cff-bcf-substitution]]。
- 同类“控制流膨胀但数据流不变”的样本可套同一思路：movfuscator 以 SIGILL 为停顿点读栈 [[code-analysis-reverse-obfuscation-movfuscator-sigill-stack-char-output]]；VM 保护则改为对 handler 的数据效果下断。
- 若无法连远程调试，可用 gdb/pwndbg 在等价地址下断并用 `x/` 看缓冲区；F4 可用“在目标地址设临时断点再 F9”代替。
- 还原阶段见 [[ctf-reverse-ollvm-flat-xor-dict-template-recover]]（在 dump 常量数组后以 .data 字典串为模板 XOR 反推 32 字节输入）。

## 检测与防御

- 这是逆向分析与软件保护场景，不对应生产系统的攻击面。
- 样本侧的识别信号：`strings` 可见 `Obfuscator-LLVM clang version`；函数内大量 `mov [rbp+var_XX], imm; jmp <同一目标>` 与 `cmov` 状态选择；CFG 蜘蛛网；同函数混有 `jmp $+5` 与常量比较 `jz` 花指令块。蓝队可用于判断样本是否经 OLLVM 混淆。
- 对保护方：平坦化只增加动态分析成本；宜叠加反调试/反附着、代码完整性与字符串加密，并把关键校验放到服务端或改用不可逆校验（哈希 + 签名），避免校验变换中存在可离线复现的线性步骤与明文模板。
- 对分析方：先静态锚点（strings/xref）再动调；优先识别与输入无关的分派过渡；以数据缓冲区为锚、少单步；遇可逆运算立即转离线脚本。
