---
id: binary-pwn-format-string-vsnprintf-star-width-count-write-puts-got-heap-shellcode
title: vsnprintf 格式化字符串无回显利用：%*d 以堆指针参数作宽度撑大 %n 计数、两轮参数槽植入把 puts GOT 写成堆 shellcode 地址
type: scenario
domain: binary
path: binary/pwn/format-string
technique: vsnprintf-star-width-count-write-puts-got-heap-shellcode
tags:
- pwn
- format-string
- vsnprintf
- star-width
- arbitrary-write
- got-hijack
- shellcode
- mprotect
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1120
  verified_at: '2026-12-13T05:34:48+08:00'
  notes: 已对照原文与图01-02核对；vsnprintf无回显、%*d取name堆指针作宽度、两轮%33$ln植入0x404000后%63$ln写puts GOT与exp一致；修正触发条件中“需预测堆地址”的错误表述(宽度取运行期指针值,无需泄漏)；两轮参数槽细节原文未逐句解释,按exp与$n语义还原,未复跑exp
url: /docs/binary/pwn/format-string/binary-pwn-format-string-vsnprintf-star-width-count-write-puts-got-heap-shellcode/
draft: false
kb_aliases:
- vsnprintf 格式化字符串
- snprintf 无回显格式化
- '%*d 动态宽度'
- 星号宽度取参数
- 参数槽植入目标地址
- puts GOT 改写堆地址
- mprotect 堆执行 shellcode
---

## 一句话结论

当格式化漏洞落在 `vsnprintf`/`snprintf` 这类"把结果写进内部缓冲区"的函数上时，`%p`/`%s` 的泄漏不会回显给攻击者，常规泄漏思路失效，但 `%n` 写原语仍然有效；利用 `*` 动态宽度——`%*d` 从可变参数取宽度，本例第一个可变参数恰好是存放 shellcode 的堆指针——打印计数就等于该堆地址，再用 `%<idx>$ln` 把计数写到目标指针。目标指针通过两轮实现：第一轮先把 puts@GOT 地址作为一个"值"写进某个栈参数槽，第二轮该槽被 `$ln` 当作指针解引用，于是 puts@GOT 被写成堆地址；堆已在 init 中被 mprotect 为可执行，随后 `puts("/bin/sh")` 直接跳进堆上 shellcode。

## 原理

- **无回显不等于无利用**：`vsnprintf(dst, size, fmt, ap)` 把格式化结果写入 `dst` 而不是 stdout，攻击者看不到 `%p` 输出的栈/堆地址，泄漏类手法失效。但 `%n` 类指令仍是"把当前计数写入参数指针"，完全不需要回显。
- **vsnprintf 的计数语义**：按 C 标准，`%n` 统计的是"若缓冲区足够大将会写出的字符数"（would-be output），即使 `dst` 很小、输出被截断，计数仍可非常大——这是能把接近 32 位的大数值写进目标的前提。
- **`*` 动态宽度取参数**：`%*d` 的宽度来自下一个可变参数（int）。样本中 `display_current_time` 把 `buf`（格式串）、`name`（malloc 的堆缓冲区指针）、`pwd` 等作为可变参数传给内部格式化函数，`name` 是第一个可变参数。构造格式 `%*d%<idx>$ln` 后，`*` 消费 `name` 指针值作为宽度，打印一个该宽度的整数，计数≈`name` 的数值（堆上 shellcode 的地址）。
- **两轮参数槽植入目标指针**：`%<idx>$ln` 写入的地址取自第 idx 个参数槽的**值**。第一轮用 `%<value>x%<slot>$ln` 把 puts@GOT 地址（本例 0x404000）写入某个栈槽（该槽的地址由第一轮 `$ln` 的指针参数给出）；第二轮该栈槽正好成为 `%<idx2>$ln` 的参数，其值 0x404000 被当作写入指针，于是 puts@GOT 被覆盖为堆地址。
- **堆可执行**：`init` 中 `malloc(0x100)` 后执行 `mprotect(buf - 672, 0x21000, 7)`，把整个堆区域改为 RWX，并在堆缓冲区中接收 0x10 字节"mprotect code"；后续 `name` 缓冲区装入 shellcode，因此把 puts@GOT 改为堆地址即可执行。
- **触发**：`display_current_time` 在格式化之后调用 `puts("/bin/sh")`；puts@GOT 已被改写为堆地址，`puts` 的调用变成 `call [puts@GOT]` → 跳入堆上 shellcode，rdi 仍指向 "/bin/sh"。
- **为什么成立**：vsnprintf 的"不回显"只影响读取原语，不影响写入原语；`*` 宽度让一个指针值直接变成计数；`$n` 的位置参数机制允许把目标地址以"值"的形式提前存放在参数区，绕开不能直接追加地址到格式串尾部的限制。

## 触发条件

- 格式化漏洞位于 `vsnprintf`/`snprintf` 等写入缓冲区的函数，且格式串可控；输出不回显（或回显受长度限制）。
- 存在可写且之后会被调用的函数指针（本例 puts@GOT，未 Full RELRO）。
- 堆区域可执行，或可控到 mprotect/VirtualProtect 等改权限原语。
- 能多次触发格式化漏洞（第一轮植入目标地址值、第二轮写指针），且可变参数布局允许把可控指针/值放到需要的参数槽。
- 无需预先泄漏或预测堆地址：`%*d` 的宽度直接取自程序运行期传入的堆指针参数，计数≈该指针值，这正是绕过“无回显无法泄漏”的关键。

## 利用步骤

1. 确认漏洞函数是 vsnprintf/snprintf 且结果不回显，放弃 `%p` 泄漏，转向 `%n` 写与 `*` 宽度组合。
2. 通过静态分析/调试确定可变参数布局：哪个参数是可控堆指针（可作宽度）、哪些参数槽的值/地址可控（可作写入指针）。
3. 第一轮：构造 `%<目标GOT地址十进制>x%<slot>$ln`，把 GOT 地址作为数值写进指定栈槽（该栈槽将在下一轮作为 `$n` 的参数值）。
4. 第二轮：构造 `%*d%<idx>$ln` 并让堆指针参数作为宽度；计数≈堆 shellcode 地址，`%idx$ln` 解引用上一轮植入的 GOT 地址并写入。
5. 准备可执行堆与 shellcode（本例 init 中 mprotect 堆 RWX，name 缓冲区填入 shellcode）。
6. 触发对被改写函数的调用（本例 `puts("/bin/sh")`），跳入 shellcode。

## PoC

```python
# 第一轮：把 puts@GOT 地址（示例 0x404000）作为值写入下一轮要用的参数槽
p.sendline(b"%4210688x%33$ln")
# 第二轮：%*d 宽度取自堆 shellcode 指针（name 缓冲区），%63$ln 写入已植入的 puts@GOT
p.sendline(b"%*d%63$ln")
# 触发 puts("/bin/sh")，执行堆上 shellcode
```

## 变体与关联

- **`%*` 同族**：`mg_snprintf` 中用 `%*<idx>$c` 以参数作宽度改写 HTTP 版本指针实现任意读，见 [[binary-pwn-format-string-synology-tc500-webd-http-version-leak-freehook-rce]]；本卡把宽度直接用于制造大计数并写 GOT。
- **scanf 侧计数写**：scanf 用 `%*s` 赋值抑制吞超长输入、以读入计数写 GOT，见 [[binary-pwn-format-string-scanf-suppressed-assignment-count-write]]。
- **常规 printf 写原语**：一/两次 `%n` 写返回地址、GOT 等见 [[binary-pwn-format-string-got-hijack]]、[[binary-pwn-format-string-one-shot-stack-return-address-two-n-writes]]。
- **调用链差异**：本卡写入目标是"后续会调用"的 GOT 项并依赖堆可执行；若堆不可执行，可改为写 `__free_hook`/`__malloc_hook` 或 ROP 链。

## 检测与防御

- **代码审计**：格式化函数一律使用固定格式串；业务需要动态格式时用白名单模板，不直接拼接用户输入。
- **编译期**：`-Wformat-security`/`-Wformat-nonliteral` 告警；启用 `_FORTIFY_SOURCE`；Full RELRO 使 GOT 只读；编译器/链接器开启 `-z noexecstack` 并对堆执行做限制（如 SELinux execmem、Windows ACG/CFG）。
- **运行期**：selinux/seccomp 禁止 RWX 内存与 mprotect 可执行；EDR 监控堆执行与 GOT 改写；限制单次格式化输出长度，避免大计数被用作写入值。
- **检测特征**：输入中出现 `%*d`/`%*c` 等星号宽度与 `$ln` 组合；程序对堆区执行 mprotect(PROT_EXEC) 后调用被改写 GOT 项。
