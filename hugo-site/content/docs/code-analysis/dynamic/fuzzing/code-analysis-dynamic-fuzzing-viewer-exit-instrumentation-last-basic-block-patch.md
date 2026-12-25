---
id: code-analysis-dynamic-fuzzing-viewer-exit-instrumentation-last-basic-block-patch
title: 闭源 GUI 查看器 fuzz 的退出检测：DynamoRIO drcov 轨迹找最后公共基本块，LIEF 新增 PE 节放退出桩并用 push SectionAddress;ret 改原块（或 9 字节内联补丁 / 断点），让解析完自然退出
type: scenario
domain: code-analysis
path: code-analysis/dynamic/fuzzing
technique: closed-source-viewer-exit-instrumentation-last-basic-block
tags:
- fuzzing
- dynamorio
- drcov
- exit-instrumentation
- basic-block
- lief
- pe-patch
- closed-source
- viewer
- windows
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1282
  verified_at: '2026-12-15T03:09:54+08:00'
  notes: 已对照原文全文与 6 个图片资源（含 04.gif 抽帧）核对：DynamoRIO drcov 轨迹找最后公共基本块、9 字节退出桩/LIEF 新增 section + push SectionAddress;ret/1 字节断点、FoxitReader/PDFXChangeViewer/XNView 三目标均与原文一致；原文为方法论译文无组件版本，affected_versions 留空正确。dedup 其余候选均 new，非重复。
url: /docs/code-analysis/dynamic/fuzzing/code-analysis-dynamic-fuzzing-viewer-exit-instrumentation-last-basic-block-patch/
draft: false
kb_aliases:
- exit instrumentation
- 退出检测
- 最后基本块
- last basic block
- 非终止目标 fuzz
- drcov 轨迹
- DynamoRIO drcov
- LIEF 添加 section
- 9 字节补丁
- PDF 查看器 fuzz
---

## 一句话结论

对闭源 GUI 目标（PDF/图像查看器）fuzz 时程序不会自己结束，fuzzer 缺少"本次输入已处理完且没崩溃"的信号；做法是用 DynamoRIO drcov 对多份不同但有效的 PDF 各生成一次基本块轨迹，找出轨迹末端共同执行的"最后一个基本块"，再给它打终止补丁——用 LIEF 在 PE 里加一个可执行节放退出桩，原基本块改成 `push SectionAddress; ret`（块够大时直接 9 字节内联 `xor eax,eax; push eax; push ExitProcess; ret`；或用 1 字节断点），这样查看器完整解析渲染后自己调用 ExitProcess，fuzzer 以正常退出作为迭代结束信号。

## 原理

- **为什么需要退出检测**：Fuzzer 把"进程正常终止"当作本次输入已处理完、无崩溃的标志，然后开始下一轮。PDF 查看器是交互式 GUI，解析渲染完保持窗口不退出 → 常见做法是硬编码超时或轮询 CPU 阈值猜结束时刻，早了可能误杀正在崩的样本（丢 crash）、晚了浪费时间。
- **假设**：查看器只有在完整解析并呈现给定 PDF 时才会执行某个"最后一个基本块"。给不同有效 PDF 各测轨迹，轨迹末端共同出现的基本块就是它。
- **无源码测轨迹**：编译期插桩（如 ASAN）不可用，改用 DynamoRIO 的动态二进制检测：`drrun.exe -t drcov -dump_text Program.exe`，输出按基本块顺序的 drcov 文本轨迹（列：id/base_end/entry/checksum/timestamp/path，以及 `BB Table: 18467 bbs` 的 module id/start/size 表），按 `对应模块+基本块` 统计即可看出多条轨迹末端共同的那个块。drcov 只在进程退出后才把轨迹落盘，所以第一步仍要一次较高超时（仅用于离线找块）。
- **终止补丁**：在最后基本块注入
  ```
  xor eax, eax
  push eax
  push Address_Of_ExitProcess
  ret
  ```
  需 9 字节；若该基本块不足 9 字节，直写会破坏后面的指令 → 用 LIEF 给 PE 新增一个可执行 section 放这段桩，原基本块只改 5 字节 `push SectionAddress; ret` 跳过去（ID 中出现 `push offset loc_4C19000; retn` 这种形态）。
- **断点替代**：用单字节 `int 3` 断点补丁让调试器处理退出更简单（1 字节，不担心块大小），很多 fuzzer 依赖崩溃终止，但查看器需要"正常终止"信号，故退出检测比崩溃检测更关键。
- **效果**：原文对 FoxitReader、PDFXChangeViewer、XNView 三个闭源查看器自动化应用成功。

## 触发条件

- 目标为闭源/无源码 GUI 查看器（PDF、图像等），解析完成后不自行退出。
- 目标为 Windows PE（DynamoRIO 与 LIEF 改 PE 的前提），可运行若干有效样本。
- 目标是反复 fuzz 的迭代流程，需要"完成/崩溃"二分信号。

## 利用步骤

1. 准备多份不同但有效的 PDF，用 `drrun.exe -t drcov -dump_text Program.exe` 逐个生成轨迹（临时用较大超时等它退出）。
2. 对比各轨迹末端的公共基本块，定位最后基本块（原文工具链同样列在 drcov 输出的 BB 表中）。
3. 反汇编该基本块确认大小：≥9 字节 → 内联 9 字节退出桩；<9 字节 → LIEF 新增可执行节放桩 + 原块改 `push SectionAddress; ret`。
4. 验证：喂有效 PDF → 程序正常退出（fuzzer 侧为"完成"）；喂畸形样本 → 崩溃仍以异常形式出现，不干扰崩溃检测。
5. 把补丁后的版本交给 fuzzer 反复迭代（配合语料蒸馏的覆盖率测量）。

## PoC

```text
drrun.exe -t drcov -dump_text Program.exe
```

PE 补丁思路（原文未附完整脚本）：

```asm
; 新增可执行节中的退出桩（9 字节）
stub:   xor eax, eax
        push eax
        push ExitProcess      ; 地址
        ret

; 原最后基本块（< 9 字节时）：
        push SectionAddress   ; 跳入 stub
        ret
```

## 变体与关联

- **断点法**：1 字节 `int 3` 让调试器代做退出/检测，无需新节与块大小约束。
- **配套的覆盖率测量**：该文的语料库蒸馏用自定义调试器静态 int3 打点、命中即还原（见 [[code-analysis-dynamic-fuzzing-corpus-distillation-static-int3-debugger-amortized-coverage]]）；同类断点覆盖率 fuzzer 见 [[code-analysis-dynamic-fuzzing-homebrew-breakpoint-coverage-fuzzer]]。
- **通用性**：所有"不会自己退出"的 GUI 目标（Office 查看器、浏览器、媒体播放器）都可用这套 exit instrumentation；同一查看器要到"最后一个基本块"需按版本重找。
- **局限**：drcov 轨迹在进程退出后才写盘（最初仍需高超时）；要求 PE 可加节；每次换目标/版本都要重做定位。

## 检测与防御

- 本条是 fuzz 方法论；防御视角：这类退出补丁只在离线分析副本上做，不改变产品。软件方的长期缓解是内存安全修复与启用 DFS/CFG/ASLR 等缓解，增加 fuzz 发现的可利用性门槛。
- 工程注意：内联 9 字节会破坏短基本块后续指令，必须用新增节跳转或断点法；`ExitProcess` 地址在带 ASLR 的目标上要用相对/导入方式解析。
