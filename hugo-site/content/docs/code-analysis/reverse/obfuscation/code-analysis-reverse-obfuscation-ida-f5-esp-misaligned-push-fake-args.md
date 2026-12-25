---
id: code-analysis-reverse-obfuscation-ida-f5-esp-misaligned-push-fake-args
title: ESP 非 4 字节对齐压栈欺骗 IDA F5 参数识别：sub esp,9 / inc esp 让实参字节错位（F5 显示 12345678 实际 0xbc61），push+xor [esp]+dec esp 可精确控制假象与真值
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: ida-f5-esp-misaligned-push-fake-args
tags:
- reverse
- ida
- hex-rays
- decompiler-deception
- obfuscation
- anti-analysis
- x86
- stack-pointer
- misalignment
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1320
  verified_at: '2026-12-16T13:49:13+08:00'
  notes: 已对照原文全文与15张截图逐张核对：基础错位 sub esp,9/push 0BC614Eh/inc esp/push 0BC614Eh/call func 的 F5 显示 func(12345678,12345678)、gdb call 前 [esp]=0xbc614e [esp+4]=0xbc61、运行输出 12345678 48225 与图02/03/04/07/08一致；精确控制版 push 11111111h/xor dword ptr [esp],98765432h/dec esp/dec esp 后 F5 显示 func(0x89674523, v3=188)、gdb arg[0]=0x4523614e [esp+4]=0xbc618967、输出 1159946574 -1134458521 与图12/13/14/15一致；十六进制数值换算复核无误。无组件版本/CVE；卡片无 source/sources 字段。未在 IDA/gdb 复现实验。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-ida-f5-esp-misaligned-push-fake-args/
draft: false
kb_aliases:
- 欺骗 IDA F5 参数识别
- esp 不对齐 压栈混淆
- IDA F5 伪参数
- push 错位 参数识别
- 反编译器参数欺骗
- esp 错位 隐藏实参
---

## 一句话结论

x86 32 位程序中，在 call 前用「让 esp 暂时不按 4 字节对齐」的补丁指令序列（如 `sub esp,9; push 0BC614Eh; inc esp; …; push 0BC614Eh; call func`），可以让 IDA Hex-Rays（F5）仍按 4 字节栈槽模型把 `push 0BC614Eh` 的立即数当成实参显示 `func(12345678, 12345678)`，而运行时 CPU 按真实 esp 读到的两个参数分别是 `0x0BC614E` 与 `0x0BC61`（48225）；进一步用 `inc/dec esp`、`add esp,2`、`push`、`xor dword ptr [esp], imm` 组合，可让 `23 45 67 89` 这串字节跨到两个参数槽：F5 显示 `func(0x89674523, v3)`（v3=188），实际运行参数却是 `0x4523614e` 与 `0xbc618967`。

## 原理

- **反编译器栈模型 vs 真实 CPU**：IDA 的调用参数重建以 4 字节对齐的栈槽（dword）为前提，`call` 前的 `push imm` 立即数会被当成对应实参；而 x86 的 `push/add/inc/dec esp` 并不要求 esp 4 字节对齐。只要 call 前把 esp 错开 1~3 字节，CPU 在 `[esp]`/`[esp+4]` 读到的实参就是「跨槽拼接」的字节，不再是 push 的完整立即数。
- **基础错位**（原文把 main 末尾 `0x0804846C~0x0804847E` nop 掉后改写成 `sub_8048474`）：
  - 序列：`sub esp,9; push 0BC614Eh; inc esp; nop…; push 0BC614Eh; call func; add esp,10h; …`。
  - 设原 esp=E：`sub esp,9` → E-9；`push 0BC614E` 把 `4E 61 BC 00` 写到 E-13..E-10；`inc esp` → E-12；再 `push 0BC614E`（E-16..E-13）；call 压返回地址到 E-20。函数入口 `[esp+4]=[E-16]=0x0BC614E`，而 `[esp+8]=[E-12]` 读到 `61 BC 00 ??` = 0x0BC61（最高的第 4 字节来自老栈字节，实测为 0）。
  - 实测：gdb 在 call 前显示 `[esp]=0xbc614e`、`[esp+4]=0xbc61`，运行输出一行 `12345678 48225`；但 IDA F5 的 main 显示 `func(12345678, 12345678)`，sub_8048474 的反编译也显示 `func(12345678, 12345678)`。IDA 对该函数报 `sp-analysis failed`（栈不平衡），文章称并不影响 F5，F5 仍采信 push 的立即数。
- **尝试精确控制**：`push 0ABCD6789h; add esp,2; push 55556666h; add esp,2; nop; push 0BC614Eh; call func` —— 先压大立即数再 `add esp,2`，让后续 push 覆盖前面数据的部分字节（栈上 `0x55556666` 改变两字节），可把参数低字节改成想要的值；但这一版改动被 F5 识别出了意图。
- **效果较好的一版**：`… inc esp; push 0BC614Eh; dec esp; … add esp,2; push 11111111h; xor dword ptr [esp], 98765432h; dec esp; dec esp; call func`：
  - `push 0x11111111` 后紧跟 `xor dword ptr [esp], 0x98765432`，栈上那 4 字节变为 `23 45 67 89`（小端即 0x89674523）；
  - IDA 按其 4 字节对齐模型读这 4 字节，F5 显示 `func(0x89674523, v3)`（`v3 = 188`，来自另一处 `push 0BC614Eh` 的数据）；
  - 但 `dec esp; dec esp` 把参数槽起点前移 2 字节：运行时 slot0 由 `4E 61` 与 `23 45` 拼成 `0x4523614e`，slot1 由 `67 89 61 bc` 拼成 `0xbc618967`；gdb 显示 `arg[0]: 0x4523614e`、`[esp+4]=0xbc618967`，运行输出 `1159946574 -1134458521`（0x4523614e 与 0xbc618967 的有符号十进制）。
- **本质**：把「字节序列」与「dword 参数槽」的边界错开，使反编译器的 4 字节对齐模型看到漂亮的立即数（12345678、0x89674523），CPU 实读的 4 字节却跨越两个 push 的数据而完全不同；配合 xor 立即数等可把真实参数精确设计成任意 32 位值。

## 触发条件

- x86 32 位二进制（原文 `gcc -m32`），在 call 前存在/被 patch 进 esp 非 4 字节对齐的指令序列（如 `sub esp,9`、`inc/dec esp`、`add esp,2` 与 push/xor [esp] 组合）。
- 分析者依赖 IDA Hex-Rays 静态 F5 结果而不做动态调试或手工跟踪 esp。
- IDA 对该函数报 `sp-analysis failed` 时作者仍可 F5（原文环境以 2019 年 IDA 为准；新版本 sp 跟踪/微码行为可能不同）。

## 利用步骤

（混淆者视角，构造欺骗）

1. 编译原始程序（`func(a,b)` 打印两参数；main 连续调用 func(12345678,12345678)），IDA 打开后按原文把 `0x0804846C~0x0804847E` nop 掉并把执行落到改写的 `sub_8048474`。
2. 写入基础错位序列：`sub esp,9; push 0BC614Eh; inc esp; nop…; push 0BC614Eh; call func`（1 字节错位让第一个 push 只剩 3 字节进入参数槽）。
3. F5 得到 `func(12345678, 12345678)`；gdb 断在 call 前看 `[esp]`/`[esp+4]` 得真实参数 0xbc614e / 0xbc61，运行输出 `12345678 48225`。
4. 进阶：用 `push imm; add esp,2` 覆盖字节实现部分控制；再进一步用 `push 0x11111111; xor dword ptr [esp], 0x98765432; dec esp; dec esp` 把 0x23456789 拆成两半跨槽，得到完全可控的真实参数（最终例：F5 显示 `func(0x89674523, v3=188)`，实际 0x4523614e / 0xbc618967）。
5. （分析者视角）对 F5 显示的整齐参数起疑时：gdb/x32 栈 dump 核对 call 前 [esp]、[esp+4]、[esp+8]，或手算每条 `sub/inc/dec/add esp` 的精确偏移重推参数；`sp-analysis failed` 的提示本身就是信号。

## PoC

```text
; 基础错位（IDA 反汇编，0x8048474 改写后）
sub esp, 9
push    0BC614Eh
inc esp
nop ... (多个 nop)
push    0BC614Eh
call    func
; IDA F5:  func(12345678, 12345678)
; gdb:     [esp]=0xbc614e  [esp+4]=0xbc61   → 运行输出 "12345678 48225"

; 精确控制（原文效果最好的一版）
inc esp
push    0BC614Eh
dec esp
nop ...
add esp, 2
push    11111111h
xor     dword ptr [esp], 98765432h
dec esp
dec esp
call    func
; IDA F5:  v3 = 188;  func(0x89674523, v3)
; gdb:     arg[0]: 0x4523614e   [esp+4]=0xbc618967
; 运行输出 "1159946574 -1134458521"（=0x4523614e 与 0xbc618967 的 int32）
```

说明：以上为原文补丁/调试截图与输出整理；本会话未在 IDA/gdb 复现。

## 变体与关联

- 关联：[[code-analysis-reverse-obfuscation-jsr-ret-pop-swap-decompiler-deception]]（JVM 运行时真码/反编译假码的同类反编译欺骗）、[[code-analysis-reverse-obfuscation-junk-code-stack-imbalance-sp-analysis-altk]]（花指令/栈不平衡压制 IDA sp-analysis 与 Alt+K 修复）、[[tools-ida-positive-sp-stack-imbalance-altk]]（positive sp value 处理）。
- 前作：原文提到同系列“混淆 IDA F5 的一个小技巧 x64 / x86”（让 F5 无法识别函数参数），本篇是让 F5 **正常显示但显示假参数** 的变体。
- 变体：错位 1~3 字节、`add esp,2` 覆盖、`xor dword ptr [esp], imm` 精确改写字节、多次 `inc/dec esp` 组合；x64 下同样可对 rsp 错位类推。
- 局限：动态调试（gdb 栈 dump）或手算 esp 即可识破；IDA `sp-analysis failed` 是提示；不同 IDA 版本/栈跟踪精度可能不同。

## 检测与防御

- 分析侧：发现 F5 参数“异常整齐”（如两个 12345678、0x89674523）+ `sp-analysis failed` 时，改用动态调试核对 call 前的 `[esp]/[esp+4]/[esp+8]`，或按指令级跟踪 esp（含非 4 倍数的 sub/add/inc/dec）手推参数；不要仅凭 F5 结果判断样本里函数真实调用了什么（可防伪造 API 参数/常量误导）。
- 工具侧：可用 IDAPython 扫描 call 前的 `sub esp, imm(imm%4!=0)`、`inc/dec esp`、`add esp,2` 与 `push`/`xor dword ptr [esp]` 组合并告警；在 IDA 中手工修正 SP 差值后再反编译。
