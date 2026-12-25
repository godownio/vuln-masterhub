---
id: code-analysis-reverse-obfuscation-ida-f5-x64-callsite-lea-nop-lea-in-func
title: 混淆 IDA F5 参数（x64）：nop 掉调用点 `lea rcx`/`lea rdx` 参数装载，改在必被调用的 func() 的 nop 空隙里补同样的 lea，F5 显示 `scanf(v3)` 而程序仍能运行
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: ida-f5-x64-callsite-lea-nop-arg-hide-in-func
tags:
- reverse
- ida
- hex-rays
- decompiler-deception
- obfuscation
- anti-analysis
- x64
- fastcall
- register-arg
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1326
  verified_at: '2026-12-16T17:04:54+08:00'
  notes: 已对照原文与图01-11（04/05/07/08/09/10 读 img_small 缩放版）核对：main 两处 lea rcx,Str/call puts、直接 NOP 第二个 lea rcx 后 F5 显示 puts(v3) 且运行时 rcx=0xFFFFFFFF 崩溃（ucrtbase_puts 开头 mov [rsp+8],rcx…test rcx,rcx）、改进版 main/ func() 反汇编地址与 patch 字节数（lea rcx/rdx 各 6 字节、func 空隙 13 字节改 lea rcx,buf + lea rdx,Format）、F5 最终 scanf(v3) 均与原文一致；原文 lea 操作数顺序相反与后续换行细节已如实写入卡片；无 CVE/版本；dedup 除自身外无 duplicate/likely_duplicate（related 理由成立）；未执行 PoC。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-ida-f5-x64-callsite-lea-nop-lea-in-func/
draft: false
kb_aliases:
- 混淆 IDA F5 的一个小技巧 x64
- IDA F5 x64 参数隐藏
- 调用点 lea nop 混淆
- x64 fastcall 参数隐藏
- F5 显示 scanf(v3)
- func 里藏 rcx rdx
---

## 一句话结论

x64 fastcall 下第一个参数在 rcx、第二个在 rdx，IDA F5 靠 `call` 前的寄存器赋值指令推断实参；把调用点（如 main 第二个 `scanf`）的 `lea rcx, Format` / `lea rdx, buf` 直接 NOP 掉就能让 F5 显示 `scanf(v3)`，但运行时会因前一次调用破坏了 rcx 而崩溃（ucrtbase 的 puts 里 `test rcx, rcx` 把 rcx 清零）；原作者的办法是把这两个 `lea` 埋进另一个必被调用的 `func()` 的 NOP 空隙里（NOP 来自 nop 掉 func 末尾两个 `puts`），`func()` 返回时 rcx/rdx 已就位，main 里没有参数装载指令的 `call scanf` 照样执行。

## 原理

- **x64 Windows 调用约定**：前两个整型/指针参数放 rcx、rdx。IDA Hex-Rays 静态重建实参时，看的是 `call` 之前的 `lea rcx, ...`/`lea rdx, ...`；这些指令被去掉后，F5 认为实参未知，表现为 `scanf(v3)`（v3 注释 `// rcx`）。
- **失败尝试（为什么不直接 NOP）**：把第二个 `puts` 前的 `lea rcx, Str` NOP 掉，F5 变成 `puts(v3)`，看着成功；但运行时 `ucrtbase_puts` 开头就是 `mov [rsp+8], rcx; push rbp; mov rbp, rsp; sub rsp, 40h; test rcx, rcx`——rcx 在函数内部被改掉（调试显示第二次 puts 时 rcx=0xFFFFFFFF），第二个 `puts(v3)` 读非法地址崩溃。也就是说：**调用之间不能有会破坏 rcx/rdx 的 call**，必须找一处会让寄存器在 `call` 前保持正确值的指令来源。
- **改进思路**：让藏在别处的 `lea rcx/rdx` 在运行期“顺路”执行，而 IDA F5 不把该函数的局部指令和 main 的 call 关联起来。
- **构造步骤**（VS2019 x64 Release 编译的程序）：
  1. 程序里放一个函数 `func()`，函数体写 10 个 `puts("nop me")`（防内联），main 里调用 5 次（同样防内联）；
  2. 把 `func()` 最后两个 `puts` 的 `lea rcx, Str` + `call cs:__imp_puts` NOP 掉，腾出约 13 字节 NOP 空隙（不影响 func 的栈平衡）；
  3. 把 main 里第二个 `scanf` 前的 `lea rdx, buf` 和 `lea rcx, Format` 各 NOP 6 字节；
  4. 在 `func()` 的空隙里写入 `lea rcx, buf`（7 字节）+ `lea rdx, Format`（7 字节），其后是 nop、`add rsp, 28h`、`retn`（不再触碰 rcx/rdx）；
  5. 运行时 main 连续 `call func` 5 次，最后一次返回到 main 时 rcx=buf、rdx=Format 已在寄存器里，紧接着的 `call scanf` 无需自己的 lea 即可执行；F5 对 main 的伪代码变成 `scanf(v3)`（`v3 // rcx`），无法看出实参来源。
- **细节与边界**：原文第三步放入的是 `lea rcx, buf` + `lea rdx, Format`（与 `scanf(format, buf)` 的常规参数序相反，作者也观察到第二次 scanf 会把上一次输入的 `\n` 吃掉、认为在第一次 scanf 后加 `getchar()` 即可）；`xor eax, eax` 被 lea 覆盖后 eax 返回值不再清零。作者强调这些混淆在动态调试下会露出真面目，配合反调试可加倍难度；同为 x86 的不同变体见同系列后续文章。

## 触发条件

- x64 Windows PE（原文 VS2019 Release 编译），攻击者可对二进制做 patch；
- 目标调用点前有可 NOP 的参数装载指令，且存在（或能构造）一个被调用、不被内联、末尾可腾出 NOP 空间的函数用于藏 `lea`；
- 分析者只依赖 IDA Hex-Rays F5 静态结果，不做动态调试（调试器里可直接看到寄存器值）；
- 藏 `lea` 的函数返回路径上不能有其他会修改 rcx/rdx 的指令（`xor eax,eax`、`add rsp`、`retn` 均不影响）。

## 利用步骤

1. 编译源码（main: `scanf(s1, buf); puts(buf); func()×5; scanf(s1, buf); puts(buf);`，func 内 10 个 `puts` 防内联），IDA 打开定位 main 的第二个 `scanf`。
2. 确认直接 NOP 第二个 `scanf` 前的 lea 会崩：F5 显示 `scanf(v3)` 但运行时 rcx 被前一次 `puts` 破坏（0xFFFFFFFF），非法读崩溃。
3. 在 func() 中 NOP 掉最后两个 puts（lea rcx,Str + call puts），得到 NOP 空隙。
4. NOP 掉 main 第二个 scanf 的 `lea rdx, buf` 与 `lea rcx, Format`。
5. 在 func() 空隙写入 `lea rcx, buf`、`lea rdx, Format`（原文截图如此）。
6. 保存运行：main 调用 func 最后一次返回 → 直接 `call scanf`（rcx/rdx 已设好）→ 不报错；IDA F5 的 main 为 `scanf(v3)`，无法静态还原实参。

## PoC

```asm
; main（patch 前，节选）
sub     rsp, 28h
lea     rdx, buf
lea     rcx, Format          ; "%s"
call    scanf
lea     rcx, buf             ; Str
call    cs:__imp_puts
call    func                 ; ×5
lea     rdx, buf             ; <- NOP 6 字节
lea     rcx, Format          ; <- NOP 6 字节
call    scanf
lea     rcx, buf
call    cs:__imp_puts
xor     eax, eax
add     rsp, 28h
retn

; func() 末尾（patch 后：NOP 掉最后两个 puts 后写入两个 lea）
lea     rcx, Str             ; "nop me"（保留下来的前一次 puts）
call    cs:__imp_puts
lea     rcx, buf             ; 埋入的 lea（原为 nop）
lea     rdx, Format          ; 埋入的 lea（原为 nop）
nop
add     rsp, 28h
retn
```

```c
// IDA F5 对 main 的结果
int __cdecl main(int argc, const char **argv, const char **envp)
{
  const char *v3; // rcx
  scanf("%s", buf, envp);
  puts(buf);
  func();  /* ×5 */
  scanf(v3);
  puts(buf);
  return 0;
}
```

## 变体与关联

- 变体：若调用点前的 lea 被 NOP 后，跑在前面的函数本身就在返回时把 rcx/rdx 留成了正确值，也可直接利用（不必另埋 lea）；原系列后续 x86 变体用栈槽复用/错位实现同类欺骗。
- 关联：[[code-analysis-reverse-obfuscation-ida-f5-esp-misaligned-push-fake-args]]（同系列后续：esp 非 4 字节对齐让 F5 显示假参数）、[[code-analysis-reverse-obfuscation-ida-f5-flat-func-push-to-sub-esp-arg-reuse]]（x86 调用点 push→sub esp 参数槽复用）、[[code-analysis-reverse-obfuscation-ida-f5-callee-overwrite-parent-stack-arg]]（x86 子函数改写父函数栈参数）。
- 边界：动态调试（在 `call scanf` 前看 rcx/rdx）即可识破；编译器内联（func 不写大量语句/调用次数少）或调用次序变化会失效；`func()` 返回前若有触碰 rcx/rdx 的指令需调整位置；放入的 `lea` 操作数按 scanf 常规顺序应为 rcx=Format、rdx=buf，原文放入顺序相反（见上）。

## 检测与防御

- 分析侧：F5 中出现 `func(v3)`、`scanf(v3)` 这类「只有 vX 无来源」的调用参数，检查 call 前是否有被 NOP 的坑（`nop` 填充到函数边界、Keypatch 注释）、以及被调用函数（func）内部是否存在指向全局缓冲/格式化串的 `lea rcx/rdx`；用调试器在 call 前看 rcx/rdx 实际值。
- 工具侧：可脚本扫描「同一二进制中 lea rcx/rdx 设置后被无参数装载 call 复用」及 nop 填充区域；恢复被 NOP 的原指令（如根据 Keypatch 注释）后再 F5。
- 混淆者侧：如作者所言，这类隐藏对动态调试无效，需配合反调试/检测手段使用。
