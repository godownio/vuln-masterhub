---
id: code-analysis-reverse-obfuscation-movfuscator-qira-trace-rand-dataflow-bss-xor-dump
title: movfuscator 无输入样本用 qira 做指令级 trace：跟 rand() 返回值在 mov 链里逐站搬运（0x8052060→0x805206c→0x81fb090→0x81fb004）与运算（&0xffff、not、+1），盯住结果被逐字节写入的内存，dump 24 字节与 bss 数组异或还原 flag
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: movfuscator-qira-trace-rand-dataflow-bss-xor-dump
tags:
- reverse
- obfuscation
- movfuscator
- qira
- tracing
- dataflow
- bss
- xor
- x86
- linux
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T18:36:26+08:00'
  notes: 已对照原文核对：qira trace 首次 rand 返回 0x16718b06（img 05）、mov 链 0x8052060→0x805206c→0x81fb090→0x81fb004（img 06 1466/1467、img 07 1584-1586、img 08 1604/1605 指令与序号一致）、mov ax/cx 与 not cx 运算（img 09-10）、0x8052060 单字节结果 87 00 00 00 41 00 00 00（img 11）、24 字节与 bss 数组异或脚本骨架均与原文一致；原文给出的完整数组未抄入卡内（以 [ ... ] 省略）；未复现
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-movfuscator-qira-trace-rand-dataflow-bss-xor-dump/
draft: false
kb_aliases:
- qira 指令级 trace
- qira 跟踪 rand 返回值
- mov 链数据流追踪
- 逐字节 dump 异或 bss
- movfuscator 无输入求解
- srand(0xc0ffee) 固定种子
- movfuscator 数据流分析
---

## 一句话结论

对没有输入、只做内部计算的 movfuscator 样本，qira 的指令级记录（每条指令时的寄存器与内存变化）可当数据流跟踪器：跟住 `srand(0xc0ffee)` 后第一次 `rand()` 的返回值 0x16718b06，它被 mov 链逐站搬运（0x8052060→0x805206c→0x81fb090→0x81fb004），随后经 `mov ax,[0x81fb008]; mov cx,[0x81fb004]; not cx` 等做 `&0xffff → 取反 → +1` 的运算；改盯结果被逐字节写入的内存（0x8052060 处 4 字节写变成 `87 00 00 00 41 00 00 00` 的单字节写），把 24 个结果字节 dump 出来与 bss 段数组逐字节异或，即得明文 flag。

## 原理

- **qira 是什么**：记录整个运行过程每条指令的内存与寄存器变化，可回看「运行到某条指令时某个内存/寄存器的内容」（img 05-10 的界面：指令序号、地址、指令、寄存器值）。
- **第一种跟法——沿指令跟值（img 05-09）**：第一次 rand 输出 0x16718b06（img 05 的 EAX/ECX）→ `mov [0x805206c], eax`（img 06，序号 1466/1467）→ `mov eax,[0x805206c]; mov [0x81fb090], eax`（img 07，序号 1584-1586）→ `mov ecx,[0x81fb090]; mov [0x81fb004], ecx`（img 08，序号 1604/1605）→ `mov ax,[0x81fb008]; mov cx,[0x81fb004]; not cx`（img 09）。原文归纳为等价运算：`r=0x16718b06; r=r&0xffff; r=~r; r=r+1`。
- **第二种跟法——改盯结果内存（img 11）**：原文觉得「这样跟下去没完没了」，改为观察结果被写进的 0x8052060 附近：内存从 4 字节值变成单字节（img 11 显示 `0x8052060: 87 00 00 00 41 00 00 00`，能把每个字符的单字节结果看出来）。
- **收尾——dump + XOR**：把每个字符结果的单字节（共 24 个）收集为 b[]，与 bss 段 24 字节数组 a[] 逐字节异或，得 24 字符明文（原文脚本 `c+=chr(a[i]^b[i])`）。
- **为什么可行**：movfuscator 虽把运算全展开成 mov，但数据仍要在寄存器/内存间流动，qira 的 trace 把这条链完整暴露；srand 种子固定（0xc0ffee）让 rand 序列可复现，dump 与 XOR 即可逆出明文。

## 触发条件

- movfuscator（全 mov）混淆的 Linux ELF，逻辑依赖 srand/rand 等内部计算且无外部输入；
- 可用 qira（或等价指令级 trace 工具）运行样本；
- 能定位 rand 返回值与结果写入的内存地址。

## 利用步骤

1. 用 qira 运行样本，在 `rand()` 调用后找到第一次返回值（如 0x16718b06）。
2. 沿指令序列跟该值：0x8052060 → 0x805206c → 0x81fb090 → 0x81fb004，记下每步 mov 与随后的运算（mov ax/cx、not cx 等）。
3. 归纳运算语义：`r = rand(); r &= 0xffff; r = ~r; r += 1; …`。
4. 改盯最终输出内存（0x8052060 附近），看 4 字节写如何变成逐字节写（`87 00 00 00`）。
5. 逐字节记录 24 个结果（b[]），在 IDA 里读 bss 段 24 字节表（a[]），写脚本逐字节异或得明文。
6. 用 srand(0xc0ffee) 固定种子复算 rand 序列校验运算归纳是否正确。

## PoC

无 PoC（原文为 qira 界面截图）。原文 XOR 解密脚本骨架：

```python
# b = 逐字节 dump 的 24 字节（0x8052060 附近的单字节结果）
# a = bss 段的 24 字节数组（IDA 中读取）
b = [ ... ]
a = [ ... ]
c = ''
for i in range(24):
    c += chr(a[i] ^ b[i])
print(c)
```

## 变体与关联

- [[code-analysis-reverse-obfuscation-movfuscator-libc-plt-breakpoint-highlevel-skeleton]]：同题的上一张卡——PLT 断点还原 C 骨架（srand/rand 循环、printf）。
- [[code-analysis-reverse-obfuscation-movfuscator-all-mov-flag-immediate-scan]]：movfuscator 全 mov 混淆的静态扫立即数路线。
- [[code-analysis-reverse-obfuscation-movfuscator-sigill-stack-char-output]]：movfuscator 样本靠 SIGILL 停栈顶逐字符输出的路线。
- 库内其他动态跟踪卡：[[code-analysis-dynamic-tracing-unicorn-int80-hook-shellcode-syscall-trace]]。
- 变体：用 gdb 脚本/单步 + `x/` 看内存代替 qira；Intel PT 记录指令流；用 angr 等符号执行（对 movfuscator 往往状态爆炸、慢）；直接复算 srand(0xc0ffee)+rand() 序列对照。
- 边界：0x8052060/0x81fb004 等地址与 0xc0ffee 种子是该样本的；qira 主要面向 Linux 用户态 ELF；原文称结果内存地址「玄学」，说明该写法依赖具体样本。

## 检测与防御

- 对分析者：movfuscator 把运算变成数据搬运，指令级 trace 是通用破解路线——先跟数据流，再在写内存处 dump。
- 对出题/防护方：固定 srand 种子 + 逐字节可 dump 的 XOR 很容易被 trace 还原；可改用输入相关状态、无固定种子的运算、拆分/延迟写入以提高难度。
- 说明：本卡是逆向分析手法，不涉及攻击载荷。
