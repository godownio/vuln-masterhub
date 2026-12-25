---
id: ctf-reverse-gameboy-rom-ida-z80-bgb-compare-breakpoint-flag
title: Game Boy ROM 逆向：IDA 选 z80 处理器，按 LOSER/DEAD 字符串交叉引用定位校验与碰撞死亡分支，z80 nop(0x00) 补丁绕过死亡判定，bgb 断在 cp 比较处读寄存器 a(输入) 与 c(正确值) 逐位录出答案
type: scenario
domain: ctf
path: ctf/reverse
technique: gameboy-rom-ida-z80-bgb-compare-breakpoint-flag
tags:
- ctf
- reverse
- gameboy
- z80
- ida
- bgb
- rom
- patching
- breakpoint
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1350
  verified_at: '2026-12-17T07:26:36+08:00'
  notes: 已对照原文与图13-18核对：bgb 运行显示 LOSER/DEAD、IDA 选 z80 搜字符串、碰撞死亡分支引用 71Eh、z80 nop=0x00、bgb 在 ROM:055E cp c 下断点看 a 与 c，均与原文及截图一致；已按图15/17修正地址表述：LOSER 串在 ROM:0734，0x568 是引用它的代码 loc_568（原文口述有误），DEAD 串在 ROM:071E。原文未写受影响版本，未设；无 CVE；无比赛名/题目名/flag 原值。
url: /docs/ctf/reverse/ctf-reverse-gameboy-rom-ida-z80-bgb-compare-breakpoint-flag/
draft: false
kb_aliases:
- Game Boy ROM 逆向
- Gameboy ROM 逆向
- bgb 调试器逆向
- IDA z80 逆向
- Gameboy 交叉引用
- Game Boy 断点读寄存器
- z80 cp 比较 断点
---

## 一句话结论

Game Boy ROM 逆向用 bgb（可调试）+ IDA（处理器选 z80）即可：先运行看游戏逻辑（输入错误显示 `LOSER`、碰到隐形的线显示 `DEAD`），再在 IDA 里搜 `DEAD`/`LOSER` 字符串、查其地址与引用定位碰撞死亡判断（`DEAD` 串在 ROM:071E，引用它的代码如 `ld hl, 71Eh`）和输入校验（`LOSER` 串在 ROM:0734，其前的 `cp c` 在 ROM:055E、`jp nz, loc_568`）；把死亡分支用 z80 的 `nop`（字节 `0x00`）nop 掉就不会再被撞死，然后在 bgb 里对校验处下断点，断下时输入与正确值分别在寄存器 `a`、`c`，反复改寄存器/重跑逐位记录正确值，拼出完整答案。

## 原理

- **Game Boy 架构与工具**：Game Boy 用 Sharp LR35902（与 z80 高度兼容的 8 位 CPU）。IDA 支持用 z80 处理器类型反汇编 ROM（也可参考已有的 Game Boy 逆向 writeup 做法）；bgb 模拟器自带调试器，可在 ROM 地址上下断点、看寄存器/内存。
- **字符串定位关键逻辑**：ROM 里的可见文本（`LOSER`、`DEAD`、标题字符串等）以 ASCII 存在 ROM 固定偏移。IDA 中搜索字符串得到地址，再搜「引用该字符串地址的代码」（如 `ld hl, 734h` / `call sub_1328` 之类的打印函数）即可找到判断分支：
  - `DEAD` 字符串在 ROM:071E（引用它的代码如 `ld hl, 71Eh; call sub_1328`）→ 撞线（隐形线）死亡的判定；
  - `LOSER` 字符串在 ROM:0734，引用它的 `loc_568`（ROM:0568 起 `ld hl, 734h; call sub_1328`）及其之前的 `cp c`（ROM:055E）/`jp nz, loc_568`（ROM:055F）→ 输入 A/B/C/D 是否正确的判定（原文口述为“LOSER 的地址 568”，实为引用 LOSER 串的代码地址）。
- **z80 nop 是 0x00**：把死亡判定处的条件跳转/调用改成 `nop`（在 z80 里 NOP 的机器码是 `0x00`，不是 x86 的 0x90），即可绕过碰撞死亡逻辑，方便继续探索。
- **断点读正确值**：在输入校验附近（截图里是 `cp c` 比较指令，位于 `jp nz, loc_568` 之前）用 bgb 下断点；断下时寄存器 `a` 是自己输入的值、`c` 是正确值。每次重跑、随便输入一个值，把 `a` 改成 `c` 的值让程序继续，即可让程序按正确顺序走到下一步、并记录下这一位正确答案。
- **为什么可行**：游戏把判定和比较都做在本地 ROM 里，没有服务端；比较指令处两个操作数必然同时在场（寄存器/内存），断点停住即可见。绕过死亡分支后，程序流程才能被完整走到最后的校验点。
- **辅助细节**：碰到隐形线会死，意思是地图上有不可见的碰撞体；从题面描述可先知道这一点，方便理解 `DEAD` 分支的意义。

## 触发条件

- 目标是 Game Boy ROM（.gb），可在 bgb 等模拟器运行，且模拟器带调试功能。
- ROM 中有可读字符串（如失败提示）可用于交叉引用定位。
- 有 IDA（或可反汇编 z80/LR35902 的工具）。
- 判定逻辑在本地 ROM 内（无服务端校验）。

## 利用步骤

1. 在 bgb 运行 ROM，观察交互：四个框输入 A/B/C/D；输错显示 `LOSER`，碰到隐形线显示 `DEAD`。
2. 用 IDA 打开 ROM，处理器选 z80；搜索字符串 `DEAD`、`LOSER` 及其引用。
3. 在 `DEAD` 字符串所在地址附近找到打印/判断的代码（如地址 0x71E 处），确认碰撞死亡分支；把该处指令改成 `nop`（z80 机器码 `0x00`）绕过死亡。
4. 搜索 `LOSER`（字符串在 ROM:0734，引用它的 `loc_568` 在 ROM:0568）找到输入校验代码，定位其前的比较指令 `cp c`（ROM:055E）。
5. 在 bgb 中于比较指令处下断点，输入任意值运行到断点。
6. 观察寄存器：`a` 为当前输入，`c` 为正确值；将 `a` 改为 `c`（或直接记录 `c`），继续运行让流程前进到下一次校验。
7. 重复第 5~6 步逐位记录，按顺序拼出完整答案。

## PoC

```text
# IDA（z80）伪代码节选：输入比较
ROM:055C  add  hl, bc
ROM:055D  ld   a, (hl)
ROM:055E  cp   c        ; <-- bgb 在此下断点：a=输入，c=正确答案
ROM:055F  jp   nz, loc_568   ; 不等则跳 LOSER
...
ROM:0568  loc_568: ... 打印 LOSER

# 绕过死亡分支：把跳转/调用改成 nop（z80 NOP = 0x00）
```

```text
# 操作流程（bgb 断点）：
1. 断点命中后改寄存器 a = c（或记录 c 的值）
2. 继续运行 -> 到达下一位比较 -> 记录 c
3. 重复直到完整答案（示例为 16 位 A/B/C/D 序列）
```

## 变体与关联

- **网页模拟器改内存**：若题目是网页 GameBoy 模拟器 + 改内存（非静态逆向），属于另一类场景：[[ctf-misc-gameboy-emulator-rom-memory-best-score-patch-flag]]。
- **patch 比较分支 / 断点读期望值**：把 `!=` patch 成 `==` 或在比较断点读寄存器的通用思路，参见 [[ctf-reverse-patch-cmp-gdb-breakpoint-dump-matrix-expected-password]]、[[ctf-reverse-always-true-cmp-patch-win-branch]]。
- **嵌入式小游戏校验**：同类"在 ROM/固件里找校验逻辑"的变体，参见 [[ctf-reverse-embedded-game-validator-pipe-snake-path-solve]]。
- **架构提示**：Game Boy CPU 不是 x86，nop 是 `0x00`；其他架构需按对应指令集改补丁字节。

## 检测与防御

- 这是逆向/CTF 分析场景，不针对生产系统。
- 对软件保护方：本地 ROM 里的判定与"正确答案"可被断点/改寄存器直接读出，不应把秘密放在客户端；需要时用签名/服务端校验。
- 检测（一般性）：ROM 中出现的明文失败提示是逆向的绝佳锚点；对模拟器而言可正常反汇编调试，无需防御。
