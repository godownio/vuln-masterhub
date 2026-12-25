---
id: code-analysis-reverse-obfuscation-ollvm-deflat-bss-opaque-predicate-d810
title: OLLVM 反混淆流水线：deflat/debogus 符号执行去平坦化 + .bss 零初值清理不透明谓词 + d810 插件化简
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: ollvm-deflat-debogus-bss-opaque-predicate-d810
tags:
- reverse
- obfuscation
- ollvm
- control-flow-flattening
- bogus-control-flow
- opaque-predicate
- angr
- ida
- deobfuscation
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1071
  verified_at: '2026-12-11T17:52:32+08:00'
  notes: 已通读全文并核对全部12张图片：图02五类块结构、图03 debogus 用法、图04 deflat 输出（prologue 0x400620/main_dispatcher 0x40063f/pre_dispatcher 0x4020cc/retn 0x401f54）、图05/09/10 谓词公式与 dword_603054/603058、图08 .bss 布局、图11 d810 配置（default_unflattening_ollvm.json/Unflattener/JumpFixer/Z3禁用提示）、图12 化简结果均与卡片一致。dedup 唯一 duplicate 为卡片自身，related 为混淆侧卡非同链。OLLVM 通用工具无受影响版本标记。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-ollvm-deflat-bss-opaque-predicate-d810/
draft: false
kb_aliases:
- OLLVM 反混淆
- 控制流平坦化还原
- deflat 去平坦化
- debogus 去虚假控制流
- 不透明谓词手工清理
- bss 永假条件
- d810 插件
---

## 一句话结论

对 OLLVM 控制流平坦化/虚假控制流保护的函数，先按“序言→主分发器→预处理器→相关块→retn”的特征识别平坦化布局，用基于 angr 符号执行的 deflat.py（CFF）与 debogus.py（BCF）在指定函数地址上恢复真实块间跳转并输出补丁后的二进制；重载 IDA 后利用 `.bss` 未初始化全局变量初值为 0 手工求值不透明谓词（恒假 while 整段删除、恒真 break 保留），最后用 d810 插件的 Unflattener/JumpFixer 规则对 F5 伪代码做模式化化简，得到可读逻辑。

## 原理

- **CFF 结构特征**：控制流平坦化把真实基本块拆散，用状态变量 + 主分发器（switch/while）串联；IDA 中呈“蜘蛛网”形状。可辨识的五类块：函数入口为序言（prologue）；序言后继为主分发器（main dispatcher）；后继为主分发器的块为预处理器（pre-dispatcher）；后继为预处理器的块为相关块（relevant blocks，即真实逻辑块）；无后继的块为 retn 块；其余为无用块（junk）。
- **deflat 原理**：deflat 用 angr 从序言开始符号执行，沿真实语义路径收集相关块之间的实际转移关系，再据此把分发器逻辑（状态变量赋值/switch）patch 成直接跳转，输出 recovered 二进制。因此必须用 `--addr` 告诉它目标函数地址，它无法自行判断要处理哪个函数。
- **debogus 原理**：虚假控制流用不透明谓词保护永不执行/恒执行的分支；同仓库的 debogus.py 用符号执行找出不可达块并 patch 掉，恢复真实分支。
- **`.bss` 不透明谓词可手工求值**：BCF 常用全局变量构造谓词，例如 `(((byte)b - 1) * (byte)b & 1) != 0`。若这些全局变量位于 `.bss` 且程序从未显式初始化，运行时初值为 0：代入 b=0 得 `(0-1)*0 & 1 = 0`，谓词恒假。组合式 `b2 >= 10 && 谓词` 恒假 → while 循环体从不执行；`b2 < 10 || 谓词 == 0` 恒真 → break 恒发生。由此无需符号执行，直接在伪代码里按初值 0 做常量传播即可删除死分支。
- **d810 原理**：IDA 反编译器插件，按规则集对 microcode 做模式匹配替换。`default_unflattening_ollvm.json` 中包含 Unflattener（还原 OLLVM CFF）、JumpFixer（修复跳转）以及 HackersDelight/AddXor 等指令化简规则；未安装 Z3 时部分规则禁用，但去平坦化仍可用。
- **为什么可行**：混淆只改变控制流形态，不改变运行时数据流与语义；符号执行/常量传播针对的是“分发器 + 不透明谓词”这一层，恢复语义等价的控制流后再读伪代码，与原逻辑一致。

## 触发条件

- 目标二进制由 OLLVM（或 Hikari/Pluto 等 fork）以 `-fla`（平坦化）/`-bcf`（虚假控制流）混淆，且需要静态还原逻辑（CTF 题或样本分析）。
- 能定位目标函数地址：deflat/debogus 需要 `--addr` 参数。
- 分析机具备 python + angr 环境（deflat 依赖），IDA 可安装 d810 插件。
- 不透明谓词引用的全局变量未被显式初始化（落在 `.bss`）：若谓词使用运行时不变量或已初始化全局变量，按 0 求值的技巧失效。
- 目标没有强反符号执行/反调试干扰（deflat 依赖 angr 对二进制建模）。

## 利用步骤

1. IDA 打开样本，按结构特征定位 prologue / main dispatcher / pre-dispatcher / relevant blocks / retn（示例函数地址 0x400620）。
2. 运行 `python deflat.py -f ./attach --addr 0x400620`：输出 prologue、main_dispatcher、pre_dispatcher、retn 与 relevant_blocks 列表，符号执行后生成 patch 过的 recovered 文件；若为虚假控制流，改用 `python3 debogus.py -f target_x86_bogus --addr 0x80483e0`。
3. IDA 重载 recovered 文件并 F5：CFG 从“蜘蛛网”变成近乎线性的窄条，但伪代码中仍残留大量形如 `while ((byte)dword_xxx >= 10 && ((((byte)dword_xxx - 1) * (byte)dword_xxx & 1) != 0))` 的谓词。
4. 在 IDA 中确认谓词引用的 `dword_xxx` 位于 `.bss`（未初始化，初值 0），代入求值：恒假谓词对应的 while/分支整段删除；`if (b2 < 10 || ... == 0) break;` 恒真，break 恒执行。
5. 依次清掉全部恒假/恒真条件后，伪代码收敛到几十行真实逻辑（示例为逐 8 字节、64 轮的可逆位变换，最后 `memcmp` 与目标常量比较）。
6. 或者改用 d810：把插件放入 IDA plugins 目录，加载 `default_unflattening_ollvm.json`，勾选 Unflattener/JumpFixer 等规则后 Start，回到目标函数 F5，得到等价化简结果。

## PoC

```bash
# 1) CFF 去平坦化（deflat 仓库，需 angr 环境；--addr 为目标函数地址）
python deflat.py -f ./attach --addr 0x00400620
# 输出 prologue/main_dispatcher/pre_dispatcher/retn/relevant_blocks，
# 符号执行后生成 recovered 二进制

# 2) 虚假控制流去除
python3 debogus.py -f samples/bin/target_x86_bogus --addr 0x80483e0
```

```c
// 3) 手工化简：谓词引用的 dword_603054 / dword_603058 在 .bss，初值 0
while ((byte)dword_603058 >= 10 &&
       ((((byte)dword_603054 - 1) * (byte)dword_603054 & 1) != 0)) { ... }
// 代入 0：条件恒假，整个 while 可删除

if ((byte)dword_603058 < 10 ||
    ((((byte)dword_603054 - 1) * (byte)dword_603054 & 1) == 0)) break;
// 代入 0：条件恒真，break 恒执行
```

## 变体与关联

- 动态路线：CFF 下不还原 CFG，直接 Frida hook 关键函数用数据流反推算法，见 [[code-analysis-reverse-obfuscation-ollvm-cff-frida-trace]]；指令替换/字符串加密的动态还原见 [[code-analysis-reverse-obfuscation-ollvm-instruction-substitution-frida-register]] 与 [[code-analysis-reverse-obfuscation-ollvm-string-decrypt-frida]]。
- 符号化路线：Triton 提取 AST 后用 AI/Z3 化简 MBA 混淆，见 [[code-analysis-reverse-obfuscation-ollvm-triton-ast-ai-z3-mba]]。
- 混淆侧原理（CFF/BCF/SUB、Hikari/Pluto）见 [[code-analysis-reverse-obfuscation-ollvm-cff-bcf-substitution]]。
- 局限：deflat 对复杂分发器/间接跳转可能失败；d810 规则集需与混淆器变体匹配（规则名 default_unflattening_ollvm 针对 OLLVM 系）；`.bss` 零初值技巧只对未初始化全局变量型谓词有效，遇到初始化过的谓词仍需符号执行或常量传播引擎。

## 检测与防御

- 混淆方：不透明谓词改用运行时不变量或已初始化的全局状态，避免 `.bss` 零初值被静态求值；分发器状态加密、间接跳转（跳转表/函数指针）；叠加反调试与反符号执行，提高 deflat 类工具建模成本。
- 分析方：先结构识别再选工具；对每一处谓词做常量传播交叉验证，不要盲信工具输出；用动态 trace（Frida 或调试器）验证还原后的伪代码行为与样本一致后再下结论。
