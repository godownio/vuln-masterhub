---
id: code-analysis-reverse-obfuscation-movfuscator-libc-plt-breakpoint-highlevel-skeleton
title: movfuscator 全 mov 样本的高层逻辑还原：demovfuscator 简化后在 IDA 看调用，再在 libc 函数的 PLT 入口（memset/strcpy/strlen/srand/rand/printf）下断点看参数，还原出 C 伪代码骨架
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: movfuscator-libc-plt-breakpoint-highlevel-skeleton
tags:
- reverse
- obfuscation
- movfuscator
- x86
- gdb
- plt
- demovfuscator
- linux
- elf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T18:36:22+08:00'
  notes: 已对照原文核对：demovfuscator 简化后 IDA 看 external 调用（memset/strcpy/strlen，img 01-03）、在 memset@plt(0x8048340) 等 PLT 入口下断点读参数（img 04，x/10wx 0x85fa950 可见 0x085fa960/0/0x400）还原 C 骨架（srand 0x00c0ffee、rand 循环、printf guess the flag）均与原文一致；未复现
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-movfuscator-libc-plt-breakpoint-highlevel-skeleton/
draft: false
kb_aliases:
- movfuscator libc PLT 断点
- PLT 下断点还原逻辑
- 全 mov 混淆动态调试
- demovfuscator 简化
- srand(0xc0ffee) rand 循环
- movfuscator 高层逻辑还原
- libc 函数地址已知 下断点
---

## 一句话结论

对 movfuscator 全 mov 混淆的 32 位 Linux ELF，先用 demovfuscator 简化以便在 IDA 里反编译，再抓住「库函数地址已知」这一点，在 memset/strcpy/strlen/srand/rand/printf 的 PLT 表项下断点，从 gdb 实参还原出 C 语言骨架：`memset(0x85fa960,0,0x400)` → `strcpy(0x85fa960,0x08052044)` → `len=strlen(...)` → `srand(0x00c0ffee)` → `for(i<len) rand()` → `printf("guess the flag: %s", buf)`。

## 原理

- **全 mov 混淆识别**：反编译后除某些 jmp 和 call 外都是 mov（原文），即 movfuscator（mov is Turing-complete）混淆；IDA 直接 F5 基本看不懂。
- **先简化**：用 demovfuscator 简化 movfuscator 产物，IDA 里就能反编译，虽然整体仍难读，但能看出对 memset、strcpy、strlen 等的调用（img 01-03，external 调用处）。
- **借 PLT 断点还原骨架**：动态链接的 ELF 里库函数在 PLT 有固定入口（地址已知）。gdb 在 `memset@plt` 等入口下断（img 04：`breakpoint *0x8048340 <memset@plt>`，栈上 `x/10wx 0x85fa950` 可见 `0x085fa960` 等实参），每次停下看参数，即可列出调用序与实参，拼出 C 伪代码（见 PoC）。
- **为什么要这么做**：movfuscator 把算术/比较都展开成海量 mov，静态几乎不可读；但库函数调用仍走正常 call/PLT，是这套混淆里「没被混淆掉的窗口」，从这里能看到程序的高层结构（初始化缓冲、拷入数据、取长度、srand 固定种子、循环 rand、printf）。
- **局限**：原文说程序没有输入，单靠骨架仍不知道 rand 出来的数字做了什么，需要再用 qira 跟数据流（见关联卡）。

## 触发条件

- 样本为 movfuscator（或类似全 mov）混淆的 32 位 x86 Linux ELF，动态链接 libc（存在 PLT）；
- 可用 gdb 动态调试、demovfuscator 可跑；
- 静态字符串/交叉引用难以直接定位逻辑（全 mov）。

## 利用步骤

1. 看到汇编几乎全是 mov → 判定 movfuscator；用 demovfuscator 简化产物。
2. 在 IDA 里找 external 调用（memset、strcpy、strlen、printf、srand、rand）及对应 PLT 地址（img 01-03）。
3. gdb 在 `memset@plt`、`strcpy@plt`、`strlen@plt`、`printf@plt`、`srand@plt`、`rand@plt` 下断。
4. 每次停下读参数（`x/10wx $esp`、寄存器）并记录调用顺序与实参（img 04 的 `x/10wx 0x85fa950`）。
5. 汇总为 C 伪代码（PoC）；srand 为固定常量 → rand 序列可复现。
6. 对 rand 返回值的用途，换 qira 跟踪（关联卡）。

## PoC

```text
# gdb（原文 img 04）
b *0x8048340                # <memset@plt>
run
x/10wx 0x85fa950
```

```c
// 原文由 gdb 断点还原的伪代码
memset(0x85fa960, 0, 0x400);
strcpy(0x85fa960, 0x08052044);
int len = strlen(0x85fa960);
srand(0x00c0ffee);
for (int i = 0; i < len; i++) {
    int num = rand();
}
printf("guess the flag: %s", 0x85fa960);
```

## 变体与关联

- [[code-analysis-reverse-obfuscation-movfuscator-qira-trace-rand-dataflow-bss-xor-dump]]：同一思路的下一步——rand 返回值用 qira 跟踪并 dump 还原。
- [[code-analysis-reverse-obfuscation-movfuscator-all-mov-flag-immediate-scan]]：movfuscator 全 mov 混淆按 `C7 05` 立即数扫 flag 的静态路线。
- [[code-analysis-reverse-obfuscation-movfuscator-sigill-stack-char-output]]：movfuscator 样本靠 SIGILL 停栈顶逐字符输出 flag 的动态路线。
- 变体：用 ltrace 直接打印库函数调用与参数；strace 看 syscall；gdb 在 libc 符号地址下断（有符号时不用算 PLT）；Frida hook 库函数。
- 边界：静态链接/内联 libc、或去掉 PLT 时该窗口不存在；本卡示例地址来自该样本，换样本要重新找 PLT 与常量。

## 检测与防御

- 对分析者：这套「demovfuscator 简化 + PLT 断点还原骨架」对任何动态链接且被控制流/指令替换型混淆的 ELF 都适用（先拿到高层骨架再深入）。
- 对防护方：混淆样本可静态链接、去符号、避免调用显眼的 libc 函数，以提高还原成本；但库函数调用难以完全消除。
- 说明：本卡是逆向分析手法，不涉及攻击载荷。
