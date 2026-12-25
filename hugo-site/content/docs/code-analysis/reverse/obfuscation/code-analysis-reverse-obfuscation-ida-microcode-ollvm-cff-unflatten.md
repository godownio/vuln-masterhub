---
id: code-analysis-reverse-obfuscation-ida-microcode-ollvm-cff-unflatten
title: IDA microcode 去除 OLLVM 控制流平坦化：常量熵启发式识别 + 双状态变量提取 + CMOV 条件块改写 + 支配树回溯常量
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: ida-microcode-ollvm-cff-heuristic-unflatten
tags:
- reverse
- obfuscation
- ollvm
- control-flow-flattening
- ida
- microcode
- hexrays
- deobfuscation
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1244
  verified_at: '2026-12-14T11:23:14+08:00'
  notes: 已对照原文与33张截图核对：JZCollector 的 jz/jg 常量比较统计与 1-bit 熵 0.4–0.6 判定（img01-04）、RemoveSingleGotos 两遍遍历与防环（img06-09）、GetFirstBlock/双状态变量 HandoffVarFinder（img12-15）、ExtractKeyToBlockMap（img16）、单常量与 CMOV 两分支改写（img17-22）、支配树 bitset 迭代（img23-29）、FindNumericDefBackwards 与 FindForwardStackVarDef 兜底（img30-33）均与原文一致。原文为插件实现+截图，无独立漏洞 PoC；pyhexraysdeob 开源实现与关联卡均在库中。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-ida-microcode-ollvm-cff-unflatten/
draft: false
kb_aliases:
- IDA microcode 去 OLLVM
- pyhexraysdeob
- microcode 去平坦化
- JZCollector 熵检测
- 块更新变量与块比较变量
- RemoveSingleGotos
- 支配树回溯常量
---

# 一句话结论

对 OLLVM 控制流平坦化（`-fla`）函数，可以不走符号执行，直接在 IDA Hex-Rays microcode 层实现去平坦化：先用「某个变量被大量 `jz`/`jg` 与伪随机常量比较、这些常量按位统计 1 的占比接近 0.5（0.4–0.6）」启发式识别被展平函数；化简 goto 链；区分「块更新变量」与「块比较变量」并从 switch 比较中提取「平坦块编号 → mblock_t」映射；再对每个平坦块回溯块更新变量的常量赋值（CMOV 条件分支按两分支分别改写），配合支配树确定平坦区域边界、后向常量定义搜索与栈变量前向搜索兜底，最终把分发器 goto 重写为真实块间跳转。

# 原理

- **平坦化特征**：OLLVM CFF 用状态变量 + 分发器串联真实块，状态变量在 `jz`/`jg` 中与伪随机数字常量比较；因此「一个变量被大量常量比较 + 常量位模式近似随机」是展平函数的稳定特征。
- **启发式识别**：遍历函数全部 microcode（`for_all_topinsns`），`JZCollector` 只收集 `jz`/`jg` 且一侧为数字常量的比较，记录（变量、比较次数、常量集合）；选被比较次数最多的变量，统计其所有常量中 1 的比特数占总位数的比例，熵在 0.4–0.6 之间判定为展平函数，否则拉黑。
- **简化图结构（RemoveSingleGotos）**：第一遍为每个块记录 `forwarderInfo`：块首条非 assert 指令是 `goto` 时记录目标，否则记 `GOTO_NOT_SINGLE`；第二遍对每个「唯一后继且末尾非 call」的块，沿 goto-to-goto 链找到最终目标（用 visited 集合防环，遇到非单一 goto 块停止），把原 goto 目标改写为最终目标；末尾不是 goto 的块需显式追加 goto，并同步前驱/后继信息，否则 Hex-Rays 会报 INTERR。
- **定位分发器（GetFirstBlock）**：从函数头沿唯一后继前进，直到某块的后继有多个前驱；此时当前块是 switch(block) 之前的第一个块，其后继是 dispatch 块。
- **双状态变量**：OLLVM 常用两个变量——块更新变量（case 代码里被赋常量）与块比较变量（switch 比较用）。switch 开头把更新变量拷贝给比较变量，之后都用比较变量比较。若第一个块直接给比较变量赋常量，则只有一个变量；否则用 `HandoffVarFinder` 找「第一个块中被赋常量的变量 → 拷贝进比较变量」的那一个作为更新变量（要求拷贝来源唯一）。
- **常量→块映射**：在 dispatch 块中找「`jz` 比较块比较变量（或更新变量）、且目标为块」的指令，记录 key→block 与 block→key 双向映射（ExtractKeyToBlockMap），即平坦块编号到 mblock_t 的对应关系。
- **取消平坦化**：对每个平坦块确定块更新变量被赋的数值（`FindBlockTargetOrLastCopy`/`FindNumericDefBackwards`），把块尾 goto 改为对应 mblock_t。平坦块有两种形态：① 无条件分支——更新变量被赋单个常量；② 条件分支——用 x86 `CMOV` 在 Z/NZ 两个常量间选择。对 CMOV 形态，分别确定 jz 真/假两分支的目标，把 jz-true 块复制到 jz-false 块（复制指令插到尾部），并分别把两块的 goto 改写为映射后的目标（`dgm.Replace`/`ChangeGoto`），最后删除中间的赋值指令（ProcessErasures）。
- **区域边界与常量搜索**：HexRays 会在函数调用边界切分基本块，单个平坦块可能对应多个 mblock_t，因此需要知道平坦区域末尾：计算支配树（每个块用 bitset 表示支配关系，迭代与前驱 bitset 求交直到收敛），找「受平坦块头支配且会回到 switch(block)」的块。`FindNumericDefBackwards` 从块底向上找更新变量的常量赋值，支持寄存器/栈变量递归；当常量经指针写入内存、别名无法判定时返回失败，改用 `FindForwardStackVarDef` 从平坦块开头向前搜索栈变量的常量赋值（原文称不安全，但对样本内所有函数有效）。
- **为什么可行**：平坦化只改变控制流形态，语义仍由「状态变量取值 → 真实块」的映射决定；恢复该映射并直接改写跳转，等价于还原原始 CFG。该方法的开源 Python 实现为 pyhexraysdeob，亦有研究用于处理 APT10 样本的同类混淆。

# 触发条件

- 目标由 OLLVM（或 Hikari/Pluto 等 fork）以 `-fla` 展平，需要在 IDA 静态还原逻辑。
- IDA 版本支持 Hex-Rays microcode API（`mba_t`/`mblock_t`/`minsn_t` 等），可编译运行 C++ 插件或使用 pyhexraysdeob。
- 分发器采用「状态变量 + 常量比较」的典型实现；若状态被加密或使用间接跳转，需调整启发式与常量映射。
- 可接受启发式阈值误差（0.4–0.6 熵）；对未展平函数需先拉黑避免误改。

# 利用步骤

1. 运行 microcode 插件：`JZCollector` 统计所有 `jz`/`jg` 变量-常量比较，选出比较次数最多的变量，计算常量比特熵；0.4–0.6 判定展平，否则跳过。
2. `RemoveSingleGotos` 化简 goto-to-goto 链（跳过 call 结尾块与多后继块，防环）。
3. `GetFirstBlock` 定位 switch(block) 前块与 dispatch 块；判断单变量或双变量（块更新变量/块比较变量）。
4. `ExtractKeyToBlockMap` 建立「常量 ↔ mblock_t」映射。
5. 对每个平坦块用 `FindNumericDefBackwards` 回溯更新变量的常量赋值；条件分支（CMOV）分别处理两个目标，复制 jz-true 块到 jz-false 块并改写 goto，删除中间赋值。
6. 计算支配树确定平坦区域末尾，处理跨多个 mblock_t 的平坦块；后向搜索失败时用 `FindForwardStackVarDef` 从栈变量兜底。
7. 完成后 F5 查看恢复后的控制流，必要时用 pyhexraysdeob 现成实现对照验证。

# PoC

原文为插件实现与截图，无独立漏洞 PoC；关键算法骨架：

```text
JZCollector:  for each jz/jg (var, mop_n const) -> record (var, count, consts)
entropy:      ones(bits of consts) / total_bits; 0.4..0.6 -> flattened
RemoveSingleGotos:
    forwarderInfo[b] = (first insn is goto) ? target : GOTO_NOT_SINGLE
    for each block with 1 successor and no call tail:
        follow forwarderInfo chain (visited set, stop at non-single-goto)
        rewrite goto to final target; append goto if tail isn't one
GetFirstBlock:  walk single-successor chain until next block has >1 pred
                first = current; dispatch = succ(first)
HandoffVarFinder: copies into comparison var from const-assigned vars of first block
ExtractKeyToBlockMap: jz (comparison/assign var, const) -> block; record both directions
FindNumericDefBackwards: backwards search assignment to assign var; stack fallback
CMOV:  two targets -> copy jz-true block into jz-false block,
       rewrite both gotos to mapped targets, erase intermediate assignments
```

# 变体与关联

- 符号执行路线：deflat/debogus（angr）+ d810 插件化简，见 [[code-analysis-reverse-obfuscation-ollvm-deflat-bss-opaque-predicate-d810]]；本卡是 microcode 层自实现路线，不依赖 angr。
- 动态路线：Frida trace 不还原 CFG，直接跟踪数据流，见 [[code-analysis-reverse-obfuscation-ollvm-cff-frida-trace]]。
- 化简路线：Triton AST + AI/Z3 化简 MBA，见 [[code-analysis-reverse-obfuscation-ollvm-triton-ast-ai-z3-mba]]。
- 混淆侧原理：CFF/BCF/SUB 与 Hikari/Pluto 见 [[code-analysis-reverse-obfuscation-ollvm-cff-bcf-substitution]]。
- 边界：启发式对非典型分发器（加密状态、间接跳转、多分发器）可能失效；`FindForwardStackVarDef` 的栈变量前向搜索不做别名证明，换样本可能误判；需动态 trace 交叉验证。

# 检测与防御

- 混淆方（提高 microcode 还原成本）：状态变量加密/运行时派生、分发器改用间接跳转或跳转表、叠加 MBA 与虚假控制流、拆分多个分发器、在调用边界插入噪声块。
- 分析方：先用熵启发式与 CFG 形态筛出展平函数，再按 microcode 算法改写；对每处常量映射做动态 trace（Frida/调试器）交叉验证，不要盲信启发式结果。
- 工程建议：参考 pyhexraysdeob 等开源实现；对栈变量/指针别名场景保留人工复核；处理 APT10 一类样本时可与 deflat/d810 路线组合。
