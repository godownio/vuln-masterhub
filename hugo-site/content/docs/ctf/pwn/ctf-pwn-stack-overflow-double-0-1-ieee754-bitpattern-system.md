---
id: ctf-pwn-stack-overflow-double-0-1-ieee754-bitpattern-system
title: 栈溢出把 double 变量覆盖为 0.1 的 IEEE754 位模式（0x3FB999999999999A）通过 v8 != 0.1 校验，进入 system("/bin/sh")
type: scenario
domain: ctf
path: ctf/pwn
technique: overflow-double-0-1-ieee754-bitpattern-pass-check
tags:
- pwn
- stack-overflow
- ieee754
- double
- float
- bitpattern
- ret2system
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1418
  verified_at: '2026-12-20T10:42:29+08:00'
  notes: 已对照原文核对：校验条件 v7!=0x7FFFFFFFFFFFFFFFLL || v8!=0.1、else 分支 system("/bin/sh")、payload p64(0)+p64(0xa39)+p64(0)+p64(0x7fffffffffffffff)+p64(0x3FB999999999999A) 均与原文一致；0x3FB999999999999A 经 struct 校验为 double 0.1 位模式；未独立复现。
url: /docs/ctf/pwn/ctf-pwn-stack-overflow-double-0-1-ieee754-bitpattern-system/
draft: false
kb_aliases:
- 浮点数 0.1 位模式绕过
- 栈溢出覆盖 double 变量
- IEEE754 0.1 p64
- '0x3FB999999999999A'
- 比较浮点数进入 system 分支
---

## 一句话结论

程序在 `if (v7 != 0x7FFFFFFFFFFFFFFFLL || v8 != 0.1) { puts("Try again!"); } else { system("/bin/sh"); }` 中要求栈上 double 变量 `v8` 等于 0.1、long 变量 `v7` 等于 0x7FFFFFFFFFFFFFFF 才进 `system("/bin/sh")`；利用栈溢出把这两个变量按 IEEE754 双精度位模式覆盖（0.1 = 0x3FB999999999999A，小端 p64 为 `9a 99 99 99 99 99 b9 3f`）即可通过校验。

## 原理

- 浮点数在内存中按 IEEE754 位模式存储，C 的 `v8 != 0.1` 直接按 double 的 8 字节位模式/数值比较；只要栈溢出能把 8 字节写成 0.1 的位模式，比较就为假。
- IEEE754 双精度 0.1 的位模式：符号 0、指数 0x3FB、尾数 0x999999999999A → `0x3FB999999999999A`；x86-64 小端写入字节为 `9a 99 99 99 99 99 b9 3f`。
- 同一次溢出先填充前面的 `v7` 为 `0x7FFFFFFFFFFFFFFF`（必须精确等于该 long 常量），再写 `v8` 的 8 字节。
- 校验通过后程序执行 `system("/bin/sh")`，无需控制返回地址/ROP。

## 触发条件

- 程序存在栈缓冲区溢出可覆盖相邻局部变量（v7 与 v8）。
- 安全决策依赖浮点数相等比较（`!= 0.1`）。
- 校验通过的分支直接给出命令执行（system("/bin/sh")）。

## 利用步骤

1. 反编译/反汇编确认局部变量布局与校验：`v7 != 0x7FFFFFFFFFFFFFFFLL || v8 != 0.1`，else 分支 `system("/bin/sh")`。
2. 计算 0.1 的 double 位模式：`struct.unpack('<Q', struct.pack('<d', 0.1))[0]` → 0x3FB999999999999A。
3. 构造溢出 payload：填充至 v7 前 + p64(0x7FFFFFFFFFFFFFFF) + p64(0x3FB999999999999A)。
4. 发送 payload，进入 else 分支拿 shell。

## PoC

漏洞代码（原文）：

```c
if ( v7 != 0x7FFFFFFFFFFFFFFFLL || v8 != 0.1 )
{
    puts("Try again!");
}
else
{
    printf("... after %g seconds...\n", v8);   /* 原文输出文案 */
    system("/bin/sh");
}
```

exp 片段（原文）：

```python
payload = p64(0) + p64(0xa39) + p64(0) + p64(0x7fffffffffffffff) + p64(0x3FB999999999999A)
```

位模式自校验：

```python
import struct
assert struct.unpack('<Q', struct.pack('<d', 0.1))[0] == 0x3FB999999999999A
```

## 变体与关联

- 关联 [[ctf-pwn-float-movss-bitpattern-negative-size-unlimited-write]]：同为“浮点位模式”技巧，用十进制输入构造 movss 写入的 float32 位模式（如 0x4009f3）；本卡是栈溢出直接覆盖 double 为 0.1 的 64 位位模式。
- 关联 [[ctf-pwn-i386-stack-overflow-overwrite-function-arg-magic-getshell]]：栈溢出覆盖变量/实参为 magic 值进入 system 分支的同类思路。
- 变体：float（32 位）版本用 `struct.pack('<f', 0.1)` 得 0x3DCCCCCD；`NaN` 比较只见于 `!=` 恒真场景；C++ `==` 重载/精度提升（float→double 比较 0.1f != 0.1）时位模式不同需按实际类型取。

## 检测与防御

- 检测（CTF 解题）：反编译里出现浮点立即数比较（0.1、3.14 等）与 `system` 分支，关注对应局部变量的覆盖路径。
- 防御（开发）：不要用浮点相等做安全判定；用整数/枚举表达状态；开启栈保护（canary）、编译期整数比较替代；避免把 `system("/bin/sh")` 类调用放在数据校验分支。
