---
id: ctf-reverse-angr-antidebug-blank-state-post-check-stack-layout
title: angr 绕过入口反调试：blank_state 从反调试代码之后的地址起跑，手工设 rbp=rsp 并按 rbp 负偏移补齐 fgets 长度与函数表指针栈槽
type: scenario
domain: ctf
path: ctf/reverse
technique: angr-antidebug-blank-state-post-check-stack-layout
tags:
- ctf
- reverse
- angr
- symbolic-execution
- anti-debug
- obfuscation
- stack-layout
- x86_64
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1359
  verified_at: '2026-12-17T12:33:03+08:00'
  notes: 已对照原文与12张图核对：入口反调试（fs:28h 金丝雀、cmp eax,0/jz __exit）、从 0x4007C2 起跑、[rbp+var_70/-68/-60/-58] 函数表槽与 [rbp+n] 作 fgets 长度槽、rbp=rsp 及 rbp-0x74 写 0x40、rbp-0x70..-0x58 写 0x1000/0x1008/0x1010/0x1018 与原文初始化片段一致；原文正文称 [rbp+n] 应为 21 与代码 0x40 不一致、函数表槽值与反汇编 off_6060xx 不同，卡内已如实标注；原文未给 find/avoid 地址，运行日志仅输出可打印答案串（卡内未写出答案）；未在本库复跑。
url: /docs/ctf/reverse/ctf-reverse-angr-antidebug-blank-state-post-check-stack-layout/
draft: false
kb_aliases:
- angr 反调试绕过
- angr 跳过反调试
- angr 线性混淆
- angr blank_state 反调试
- angr 手工修复栈帧
- angr rbp rsp 栈槽补齐
- angr state.mem rbp 负偏移
---

## 一句话结论

对入口处带反调试、控制流又被线性混淆（IDA 的 CFG 是一条斜线）的程序，可以不 patch 二进制，而是用 angr 的 `blank_state` 把起始地址设到反调试代码之后的指令（如 `mov rdx, cs:stdin` 所在的 `0x4007C2`），再手工复现被跳过的那段函数序言产生的栈帧：`state.regs.rbp = state.regs.rsp`，按 IDA 里 `[rbp+var_XX]` 的负偏移用 `state.mem[state.regs.rbp - off].uint32_t / .uint64_t = ...` 填好 fgets 长度参数（`[rbp+n]`）和函数表指针槽（`off_606018` 等），之后正常 `explore` 求值即可。

## 原理

- 程序开头做了反调试；angr 若从入口 `entry_state` 直接跑，会执行到反调试并走错/退出。常规做法是 patch 程序，这里改用 angr：把起始状态设到反调试代码之后（原文取 `mov rdx, cs:stdin` 所在 `0x4007C2`）。
- 跳过了反调试，就同时跳过了这段函数序言对栈帧的初始化，因此要手工补齐（原文：「这几步是必不可少的，因为跳过反调试，需要一定的代价」）：
  - 反汇编里 `mov [rbp+var_70], offset off_606018`、`mov [rbp+var_68], offset off_606020`、`mov [rbp+var_60], offset off_606028`、`mov [rbp+var_58], offset off_606038` —— 原文判断这是在设置函数表；
  - `mov [rbp+n], eax` 之后 `mov ecx, [rbp+n]; lea rax, [rbp+s]; mov rdx, cs:stdin; ... call _fgets` —— 即 fgets 的长度参数取自 `[rbp+n]`；
  - 还需要 `mov rbp, rsp` 的等价效果。
- 手工初始化：`state.regs.rbp = state.regs.rsp`；`state.mem[state.regs.rbp - 0x74].uint32_t = 0x40`（对应 `[rbp+n]` 长度槽；原文正文另称该值应为 21，与代码中的 0x40 不一致，此处按原文代码照录）；四个指针槽 `rbp-0x70/-0x68/-0x60/-0x58` 用 `uint64_t` 依次写 `0x1000/0x1008/0x1010/0x1018`（原文代码值，非反汇编里的 `off_6060xx` 地址，照录）。
- 线性混淆把基本块连成一条斜线，每块只顺序跳下一块，对 angr 没有影响；补好状态后正常 `explore` 即可（原文未给出 find/avoid 地址，运行日志显示 solver 逐字节约束并最终输出可打印答案串）。

## 触发条件

- 程序入口带反调试（如读取 fs:[0x28] 金丝雀/环境检测/`__exit` 分支），且主体是线性展开的混淆代码。
- 已用 IDA 确认：反调试结束后的第一条指令地址、跳过后缺失的栈帧局部变量/函数表槽的 rbp 偏移与宽度。
- angr 可加载该 ELF 并能正常 `explore` 目标程序（无未建模系统调用阻断）。

## 利用步骤

1. IDA 定位反调试代码的结束点（示例 `mov rdx, cs:stdin`，地址 `0x4007C2`），并记下其后用到的 `[rbp+var_XX]`/`[rbp+n]` 栈槽。
2. `blank_state(addr=0x4007C2)`（或先 `entry_state` 再 `state.regs.rip = addr`）。
3. 重建序言被跳过后的栈帧：
   ```python
   state.regs.rbp = state.regs.rsp
   state.mem[state.regs.rbp - 0x74].uint32_t = 0x40
   state.mem[state.regs.rbp - 0x70].uint64_t = 0x1000
   state.mem[state.regs.rbp - 0x68].uint64_t = 0x1008
   state.mem[state.regs.rbp - 0x60].uint64_t = 0x1010
   state.mem[state.regs.rbp - 0x58].uint64_t = 0x1018
   ```
4. `simulation_manager(state)` 后 `explore(find=成功地址, avoid=失败地址)`（或配合输出字符串判定），`solver.eval` 取输入。

## PoC

```python
# 仅初始化片段（原文给出）；state 由 blank_state(addr=0x4007C2) 创建
state.regs.rbp = state.regs.rsp
state.mem[state.regs.rbp - 0x74].uint32_t = 0x40
state.mem[state.regs.rbp - 0x70].uint64_t = 0x1000
state.mem[state.regs.rbp - 0x68].uint64_t = 0x1008
state.mem[state.regs.rbp - 0x60].uint64_t = 0x1010
state.mem[state.regs.rbp - 0x58].uint64_t = 0x1018

sm = p.factory.simulation_manager(state)
sm.explore(find=FIND_ADDR, avoid=AVOID_ADDR)   # 原文未给具体地址
```

说明：原文只给出初始化片段与最终运行日志截图（输出一个可打印答案串），未给出 find/avoid 地址与完整脚本；未在本库环境复跑。

## 变体与关联

- 输入建模的其它载体：[[ctf-reverse-angr-symbolic-registers-manual-stack-input]]、[[ctf-reverse-angr-symbolic-global-bss-memory-store-direct-address]]、[[ctf-reverse-angr-windows-check-func-blank-state-manual-stack-args]]。
- 混淆题用 avoid 自动扫描减少路径爆炸：[[ctf-reverse-angr-obfuscated-opcode-scan-auto-avoid-list]]。
- 变体：也可以保留 `entry_state` 再 `state.regs.rip = 反调试后地址`；若反调试只影响分支，可 `explore(avoid=<反调试退出分支>)` 让 angr 自己绕。
- 边界：跳过反调试后凡是被跳过代码写入的寄存器/栈槽（包括 canary、函数表指针、长度参数）都必须手工补齐，否则后续校验的约束不成立；64 位槽用 uint64_t、32 位用 uint32_t。

## 检测与防御

- CTF 场景无防御。
- 工程对抗：把反调试结果渗透进后续大量计算（而非单独分支），使跳过入口后栈/寄存器状态难以复原；混入外部调用、环境依赖与超长循环提高符号执行成本。
