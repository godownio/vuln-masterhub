---
id: code-analysis-reverse-obfuscation-ida-f5-flat-func-push-to-sub-esp-arg-reuse
title: x86 调用点 patch push→sub esp 让被调函数复用上层参数槽：IDA F5 显示 vuln(v3)（平级函数参数借用），gdb-peda Guessed arguments 失效
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: ida-f5-flat-func-arg-slot-reuse
tags:
- reverse
- ida
- hex-rays
- decompiler-deception
- obfuscation
- anti-analysis
- x86
- stack-args
- patch
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1325
  verified_at: '2026-12-16T15:59:27+08:00'
  notes: 已对照原文与图 01-07 核对：main 调用序列 push 1; call func_wrapper; add esp,10h; sub esp,0Ch; push 2; call vuln（img01），原 F5 显示 vuln(2)（img02），Keypatch 将 sub esp,0Ch 改 sub esp,10h 并把 push 2 NOP（img04），F5 变 vuln(v3)（img05）；peda 原 arg[0]=0x2 -> patch 后 No argument、0xffffcfd0->0x1（img06/07）。PoC 与原文一致；无 CVE、无版本。dedup 判 likely_duplicate/append_scenario 指向 esp 非对齐压栈卡（cosine 0.9027），但两者机制不同（槽复用 vs 字节错位跨槽），dedup_review 理由成立，保留两张。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-ida-f5-flat-func-push-to-sub-esp-arg-reuse/
draft: false
kb_aliases:
- 平级函数参数复用混淆
- push 改 sub esp 复用参数
- 混淆 IDA F5 参数
- 平级函数
- vuln(v3) 假象
- IDA F5 参数复用欺骗
---

## 一句话结论

x86 32 位程序参数全走栈：把对 `vuln(2)` 的调用点 patch 成不再 `push 2`，而是把预留栈空间从 `sub esp, 0Ch` 改成 `sub esp, 10h`（等效于 `sub esp, 4` 顶掉 4 字节的 `push 2`），被调 `vuln` 的参数槽就落回了前面 `func_wrapper(1)` 参数 1 曾占用的栈位置——运行时 `vuln` 实际收到 1，而 IDA F5 会把 main 反编译为 `func_wrapper(1); vuln(v3);`（看似传入的是上一层变量 v3），gdb-peda 的 `Guessed arguments` 也因 call 前没有 push 而失效（显示 No argument）。

## 原理

- **x86 传参全在栈上**：`func_wrapper(1)` 先把 1 `push` 到栈上调用；返回后 `add esp,10h` 只调整 esp，栈内存里仍保留着 1；随后原本是 `sub esp,0Ch; push 2; call vuln`（预留 12 字节 + push 4 字节 = 16 字节调参空间）。
- **patch 手法**：把 `sub esp, 0Ch` 改为 `sub esp, 10h`（多减 4 字节），并把 `push 2`（4 字节）NOP 掉（Keypatch 注释显示 "modified this from: sub esp, 0Ch" 与 "modified this from: push 2 / padded NOP"）。调用 `vuln` 前栈帧大小为 16 字节但不再写入新值，参数槽 `[esp+4]` 恰好读到之前 `push 1` 遗留的 1。
- **IDA F5 的误判**：反编译器按 esp 的加减和调用约定追栈槽，把 `sub esp,10h` + `call vuln` 解析为「参数来自此前压入/使用的栈变量」，于是把 main 反编译成 `func_wrapper(1); vuln(v3);`——看起来 `vuln` 接收的是可复用的上一级变量 `v3`（"平级函数"），掩盖了真实实参是常量。
- **动态调试的破绽**：gdb-peda 断在 `call vuln`：patch 前 `Guessed arguments: arg[0]: 0x2`、栈 `0xffffcfd0 -> 0x2`；patch 后显示 `No argument`、栈 `0xffffcfd0 -> 0x1`——参数值对不上 F5 的显示，且 peda 的猜参逻辑失效。
- **原文对照**：
  - 源码：`func_wrapper(1); vuln(2);`（`vuln` 只是命名，不是漏洞）；
  - 原始反汇编（img01）：`push 1; call func_wrapper; add esp,10h; sub esp,0Ch; push 2; call vuln; add esp,10h; mov eax,0; ...`
  - 原始 F5（img02）：`func_wrapper(1); vuln(2);`
  - patch 后（img04 Keypatch）：`sub esp, 10h`（原 `sub esp, 0Ch`），`nop`（原 `push 2`）；
  - patch 后 F5（img05）：`func_wrapper(1); vuln(v3);`
  - peda：img06 原 `Guessed arguments arg[0]: 0x2` → img07 `No argument` 且 `0xffffcfd0 -> 0x1`。

## 触发条件

- x86 32 位二进制（原文 `gcc -m32 main.c -o test`，无优化，esp 的加减未被合并）；
- 调用点前有可改写空间/可 patch：被调函数的实参是常量 `push imm`，且前面的调用/栈帧留下可被复用且值不同的旧参数槽；
- 分析者只看 IDA F5 结果，不做动态调试或不手工核算 esp。

## 利用步骤

（混淆者视角）

1. 编译目标，确认 main 中调用序列：`push 1; call func_wrapper; add esp,10h; sub esp,0Ch; push 2; call vuln`；
2. 在 IDA/Patch 工具（原文 Keypatch）把 `sub esp, 0Ch` 改为 `sub esp, 10h`，把 `push 2` 的 4 字节改为 NOP（或用 `sub esp,4` 等价）；
3. 保存 patch 后重新用 IDA 打开，F5 得到 `func_wrapper(1); vuln(v3);`（参数显示为复用变量）；
4. 运行验证：`vuln` 实际收到 1；gdb-peda 断在 call 前见 `[esp+4]` 槽为 1、`Guessed arguments` 显示 `No argument`。
5. 分析者视角：遇到 F5 里「参数是上一层变量」与栈上实际值矛盾时，在 call 前看 `[esp]`/`[esp+4]` 并逐条核算 esp 的 sub/add。

## PoC

```asm
; 原始 main 调用序列
push    1
call    func_wrapper
add     esp, 10h
sub     esp, 0Ch
push    2
call    vuln
add     esp, 10h

; patch 后（Keypatch：sub esp, 0Ch -> sub esp, 10h；push 2 -> nop×4）
push    1
call    func_wrapper
add     esp, 10h
sub     esp, 10h
nop
nop
nop
nop
call    vuln
add     esp, 10h
; IDA F5:  func_wrapper(1); vuln(v3);   ；运行 arg0 = 1，gdb-peda: No argument
```

## 变体与关联

- 变体：同一思路可把 `push imm` 变成 `sub esp` 不写入，从而复用任意旧栈槽（如复用上一层函数的局部变量/参数槽，让 F5 显示成"平级函数共用变量"）；x64 下前几个参数走寄存器（fastcall），思路不同（原文另篇讲 x64）。
- 关联：[[code-analysis-reverse-obfuscation-ida-f5-esp-misaligned-push-fake-args]]（同系列混淆 IDA F5 的 esp 非 4 字节对齐压栈：F5 显示整齐假参数）、[[code-analysis-reverse-obfuscation-ida-f5-callee-overwrite-parent-stack-arg]]（同文第二招：子函数用 esp 偏移改写父函数栈参数）、[[code-analysis-reverse-obfuscation-junk-code-stack-imbalance-sp-analysis-altk]]（栈指针不平衡压制 F5/sp-analysis）。
- 边界：动态调试可直接看出实参为 1；F5 若开启更严格的栈跟踪/新版本 IDA 行为可能不同；无 `push imm` 可改的调用点或编译器优化掉栈传参时不适用。

## 检测与防御

- 分析侧：F5 出现「参数是上一层变量（v3）/ 平级函数」且与源码语义不符时，在 `call` 前用 gdb/x32dbg 查看 `[esp]`、`[esp+4]` 实际值；逐条跟踪 `sub esp, imm` / `add esp, imm` 与有没有对应 push；对比 patch 前后字节（Keypatch 记录、bindiff）。
- 工具侧：IDA 中留意 call 前「esp 调整量≠4×参数个数」或只有 sub esp 却无 push 的调用点；peda/gef 的 guessed arguments 失效（No argument）本身就是信号。
- 混淆方注意：该技巧仅在静态反编译上制造假象，动态调试或翻汇编即穿。
