---
id: ctf-reverse-minesweeper-win-check-jz-jnz-patch
title: 扫雷游戏通关校验 patch：把通关判定函数返回后的 jz 改为 jnz 跳过「雷全部扫完」检查，随便点开一格即进 You win 分支输出 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: minesweeper-win-check-jz-jnz-patch
tags:
- ctf
- reverse
- patching
- conditional-jump
- game
- ida
- win-branch
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T23:04:25+08:00'
  notes: 已对照原文核对：IDA 字符串引用找到 sub_4023C8（You win+flag 输出）、把 sub_4021AC 返回后的 jz 改 jnz 条件取反、运行后扫一个雷即可通关均与原文一致；PoC 为手工 patch 步骤（无脚本），操作码 0x74/0x75、0F84/0F85 为通用说明。
url: /docs/ctf/reverse/ctf-reverse-minesweeper-win-check-jz-jnz-patch/
draft: false
kb_aliases:
- 扫雷通关 patch
- jz 改 jnz 跳过通关判定
- 游戏通关检查取反
- 扫一个雷通关
- minesweeper win check jz jnz patch
---

## 一句话结论

目标是扫雷类小游戏：每次运行布雷随机，全部扫完才会走到打印 flag 的通关函数（`sub_4023C8`，内含 `You win` 打印与 flag 输出）。用字符串引用找到通关函数，把进入通关函数前的检查 patch 掉——本篇这一步是 `call sub_4021AC` 之后的 `jz` 改为 `jnz`（条件取反）——运行游戏后随便点开一格即可进入 win 分支拿到 flag。

## 原理

- 扫雷游戏每局随机布雷，手玩不现实；但通关后的输出逻辑就写在二进制里，也就是「胜利」状态一定能触达 flag 输出。
- 在 IDA 中字符串搜索 `You win` 引用，找到通关处理函数（`sub_4023C8`）：它打印 You win 并调用一段复杂的 flag 输出逻辑。
- 它之前有一个通关条件检查：`call sub_4021AC` 返回后紧跟条件跳转 `jz`（未通关时跳走/跳过）。把该 `jz` 改成 `jnz` 把条件取反，即使没扫完全部雷，只要满足进入检查调用的时机（点开一格后触发判定）就会落入通关分支。
- 为什么用 patch 而不是运行时强制改 RIP：强行把执行流指到通关函数容易破坏栈帧/寄存器/环境（避免破坏栈帧/寄存器/环境），静态改分支条件码更稳。
- 反向：也可把 `call` 后条件跳转 NOP 掉，或改检查函数返回值（`xor eax,eax; ret`/`mov al,1; ret`），视反汇编而定。

## 触发条件

- 目标是交互式游戏（扫雷/迷宫等），胜利后直接调用输出 flag 的函数，可从提示字符串（You win 等）的 xref 定位。
- 胜负判定为条件跳转（`jz/jnz/je/jne` 短跳 74/75 或长跳 0F 84/0F 85），且判定函数返回后紧跟分流。
- 二进制可写，无自校验/签名；或可在调试器中内存改字节。

## 利用步骤

1. 运行观察：确认游戏机制（扫雷、雷随机），记住胜利提示字符串。
2. IDA 中 Shift+F12 找 `You win` 字符串，看 xref 找到通关处理函数 `sub_4023C8`（含 flag 输出调用）。
3. 向上看谁调用它、调用前哪个判定阻止了进入：本篇是 `call sub_4021AC` 后接 `jz` 条件跳转。
4. 在文本段选中该 `jz`，把操作码 0x74 改为 0x75（或长跳 0x0F 0x84 改 0x0F 0x85），应用 patch 到文件（Edit → Patch program → Apply patches to input file）。
5. 运行 patched 程序，随便点开一格触发判定，观察是否打印 You win 与 flag。
6. 若一次没进：检查是否还有前序条件（如点击次数、首次翻格）需满足；或把 `sub_4021AC` 改为 `mov al,1; ret`。

## PoC

无 PoC 脚本（手工步骤见上：IDA 里把 `call sub_4021AC` 后的 `jz` 操作码 0x74 改 0x75 / `0F 84` 改 `0F 85`，并把修改应用到输入文件后运行、点开一格）。也可用 x64dbg 在 `jz` 处改 ZF/反转条件后继续执行。

## 变体与关联

- 关联：[[ctf-reverse-always-true-cmp-patch-win-branch]]（同为 patch 条件进入 win 分支，但那张是改 `cmp` 立即数让恒不成立的比较恒真；本卡是在交互式游戏里把通关判定函数返回后的 `jz` 取反）；[[ctf-reverse-cccha-flower-patch-chacha20]]、[[ctf-reverse-divzero-seh-tea-rand-sum-key-patch]]（patch 改变校验执行流的同类思路）。
- 变体：判定是函数返回值时，可改函数体 `xor eax,eax; inc eax; ret` 或 `mov al,1; ret`；是全局变量时改初值/比较常量。
- 变体：若无法 patch 文件，可用调试器在判定处把 RIP 直接设为 win 函数入口（需要注意栈平衡与调用约定，通常在 `call` 之前改）。
- 边界：若有反调试/自校验（CRC 校验代码段），patch 会被检测；此时用硬件断点+改标志位/寄存器在内存层绕过。

## 检测与防御

- 分析方：带字符串提示的本地游戏类 RE 题，直接找胜利/失败字符串的 xref，优先考虑「patch 通关判定 + 触发一次」而不是真解游戏；用条件取反（74↔75、0F 84↔0F 85）或改判定函数返回值。
- 出题/防护方：不要把胜负判定做成单条条件跳转；可在赢分支里再做算法校验（真正解题才输出 flag）、加入代码段完整性校验或反调试。
- 检测特征：胜利字符串附近存在「call check; jcc」的固定结构；游戏状态随机（时间种子）导致无法手玩；校验函数只看返回值不做复杂运算。
