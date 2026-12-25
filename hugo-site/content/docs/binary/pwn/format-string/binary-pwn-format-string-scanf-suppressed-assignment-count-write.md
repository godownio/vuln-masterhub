---
id: binary-pwn-format-string-scanf-suppressed-assignment-count-write
title: scanf 作为格式化函数：%*s 抑制赋值吞下超长输入、%<idx>$lln 把读入计数写到目标指针（GOT）实现任意写
type: scenario
domain: binary
path: binary/pwn/format-string
technique: scanf-suppressed-assignment-count-lln-write
tags:
- pwn
- format-string
- scanf
- arbitrary-write
- got-hijack
- glibc
- x86-64
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1120
  verified_at: '2026-12-13T05:34:42+08:00'
  notes: 已对照原文与图01-02核对；read+__isoc99_scanf(buf)格式串可控、%*s赋值抑制吞超长输入、%8$lln计数写libc内部GOT(libcbase+0x1EC040)、目标值0x4012C2与exp一致；参数槽索引需按目标调试确认已在卡内说明；未复跑exp
url: /docs/binary/pwn/format-string/binary-pwn-format-string-scanf-suppressed-assignment-count-write/
draft: false
kb_aliases:
- scanf 格式化字符串
- scanf %n 任意写
- '%*s 赋值抑制'
- 超长输入计数写 GOT
- scanf 位置参数 $lln
- libc 内部 GOT 劫持
---

## 一句话结论

当程序把用户输入直接当作 `scanf` 的格式串时，scanf 同样支持 `%n`——含义是"到目前为止成功读入的字符数"；用 `%*s`（`*` 是赋值抑制，不是宽度）可以吞下数 MB 的多余输入而不写入任何固定缓冲区，避免 `%s` 造成的栈溢出，同时这些字符仍计入 `%n` 的计数。于是"发送恰好等于目标值 V 的字节数 + `%<idx>$lln`"即可把 8 字节值 V 写到第 idx 个参数指向的地址；本例把目标选为 printf 内部使用的一个 libc GOT 项，写入 backdoor 地址后触发 printf 即跳转执行。

## 原理

- **scanf 也是格式化函数**：`%n` 在 scanf 中把"已成功读入的字符数"写入对应指针参数；它与 printf 的"已输出字符数"语义类似但计数来源不同，是 scanf 侧常被忽略的任意写原语。
- **用户控制格式串**：样本逻辑为 `read(0, buf1, 0x20); __isoc99_scanf(buf1);`——读入 32 字节后直接作为格式串调用 scanf，攻击者完全控制格式指令。
- **`%*s` 的作用**：scanf 的 `*` 表示赋值抑制（suppress assignment），读入的字符串不会写入任何缓冲区；因此可以安全地让它吞掉多兆字节输入而不会像 `%s` 那样把固定缓冲区撑爆。被吞掉的字符仍逐个计数，`%n` 的计数会随输入长度线性增长。
- **位置参数取指针**：`%<idx>$lln` 使用第 idx 个可变参数作为写入指针。本例 scanf 只传入了格式串一个参数，其余参数槽来自调用点寄存器/栈残留；作者把 `p64(target)` 放在格式缓冲区偏移 0x10 处，使 8 号参数槽取到该地址（与调用点栈布局相关，索引和偏移必须按目标调试确认）。
- **把任意值变成计数**：想让 `%n` 写入 V，只要让 `%*s` 读入恰好 V 个字符（V 如 backdoor 地址 0x4012C2），计数即为 V，再落到目标指针。本例程序先 `printf("... %p", &printf)` 泄漏 printf 地址，进而得到 libc 基址并选定 libc 内部一个被 printf 使用的 GOT 项（libcbase+0x1EC040）作为目标；写入 backdoor 地址后，下一次 printf 经该 GOT 间接调用就跳转到 backdoor。
- **为什么比常规 printf 格式化更少见**：常规利用围绕 printf 的栈参数、`%p` 泄漏与 `%n` 写；scanf 场景下输入是"被读取的数据"而不是"已输出的字符"，计数可直接等于目标值，配合赋值抑制可以一次写全 64 位，不需要 `%hn` 分段或大量填充输出。

## 触发条件

- 程序把用户可控字符串作为 scanf 的格式参数（`scanf(buf)`、`scanf(user_input, ...)` 等）。
- glibc scanf 支持 `%<n>$` 位置参数语法。
- 存在可写且随后会被调用的函数指针（GOT 可写、非 Full RELRO；或 libc 内部 GOT 项）。
- 攻击者知道要写入的目标值（如二进制内 backdoor 地址），并能发送与之等长的超长输入（本例约 4 MB）。
- 有可用的地址泄漏（本例程序主动打印 printf 地址）用于定位 libc/GOT。

## 利用步骤

1. 确认漏洞点：read 后直接 `scanf(buf)`，格式串可控。
2. 获取地址信息：利用程序泄漏的 libc 函数地址（如 printf）算出 libc 基址，选定目标 GOT 项（须是后续会被调用的函数指针）。
3. 构造格式串 `%*s%<idx>$lln`，并调试确认目标地址应放在缓冲区的哪个偏移，才能让第 idx 个参数槽取到它（本例偏移 0x10、索引 8）。
4. 发送格式串后，再发送恰好 V 字节的填充（V 为目标值，如 backdoor 地址）；`%*s` 吞掉全部填充，`%n` 把计数 V 写入目标指针。
5. 触发被劫持的函数（本例随后的 printf），控制流跳到写入的地址（backdoor/shellcode）。

## PoC

```python
# 地址与索引按目标实际布局调整；V 为目标值（示例为 binary 内 backdoor 地址）
fmt = b'%*s%8$lln'.ljust(0x10, b'a') + p64(target_got)
p.send(fmt)          # scanf 以该内容为格式串，目标地址落在第 8 个参数槽
p.send(b'a' * V)     # %*s 抑制赋值吞掉 V 字节，%n 把计数 V 写入 target_got
```

## 变体与关联

- **printf 侧同类原语**：`%n` 任意写、GOT 劫持、`%hn` 分段写等，见 [[binary-pwn-format-string-got-hijack]] 等 format-string 系列卡。
- **scanf 无界写配相邻格式串**：`scanf("%s", buf)` 溢出覆盖相邻静态格式串，把安全的 printf 变成格式化漏洞，见 [[binary-pwn-format-string-scanf-overflow-adjacent-format-string]]；本卡是 scanf 自身作为格式化函数的另一条路径。
- **无回显的场景**：vsnprintf/snprintf 把结果写入内部缓冲区时无法用 `%p` 泄漏，但 `%n` 与 `%*` 动态宽度仍可组合出写原语，见 [[binary-pwn-format-string-vsnprintf-star-width-count-write-puts-got-heap-shellcode]]。
- **边界**：`%<idx>$` 参数槽与实际调用约定、编译器保存的寄存器区有关，同一源码不同编译选项可能改变索引；`%n` 写入长度受实际输入量限制，超大值需要发送等价字节数。

## 检测与防御

- **代码审计**：禁止把用户输入作为 scanf 格式串；使用固定格式串加宽度限制（`scanf("%31s", buf)`）或 `fgets` 读取。
- **编译期**：启用 `-Wformat-security`/`-Wformat-nonliteral` 告警；`_FORTIFY_SOURCE` 对部分格式化函数做检查；开启 Full RELRO 使 GOT 只读。
- **运行期**：限制单次输入大小并监控异常超长 stdin；ASLR/CFI 增加跳转难度；对格式化函数调用做审计日志。
- **检测特征**：输入中出现 `%*s`、`%<数字>$lln` 等组合后，程序控制流跳到非预期地址（GOT 被改写）。
