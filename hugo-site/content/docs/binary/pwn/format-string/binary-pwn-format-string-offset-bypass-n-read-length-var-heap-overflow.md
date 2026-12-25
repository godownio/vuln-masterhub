---
id: binary-pwn-format-string-offset-bypass-n-read-length-var-heap-overflow
title: 格式化字符串绕过前缀 % 过滤并用 %19$n 改栈上 read 长度变量：0xa0 定长读变 0x23a0，0x100 chunk 被堆溢出
type: scenario
domain: binary
path: binary/pwn/format-string
technique: format-string-n-write-stack-read-length-variable-heap-overflow
tags:
- pwn
- format-string
- heap
- heap-overflow
- n-write
- stack-variable
- glibc
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1376
  verified_at: '2026-12-18T19:38:16+08:00'
  notes: 已对照原文与图01-03核对：getname 过滤循环仅查 i<=0x21，payload a*0x22+a%19$n 的 % 位于 0x23 绕过；第19个栈参数为 v5+1 非对齐地址，%19$n 写 0x23 使 v5 由 0xa0 变 0x23a0；new() 的 read(0,buf,*a1) 长度放大造成 0x100 chunk 堆溢出、同串 %7$p 泄栈地址，描述与PoC均与原文一致；无比赛名/题目名泄漏，domain与path一致，未设受影响版本（原文无组件版本声明）。
url: /docs/binary/pwn/format-string/binary-pwn-format-string-offset-bypass-n-read-length-var-heap-overflow/
draft: false
kb_aliases:
- 格式化字符串改 read 长度变量
- '%n 改栈上长度 堆溢出'
- 格式串绕过前缀过滤
- 短过滤 %n 放大 read
- format string length variable heap overflow
---

## 一句话结论

64 位堆题里 `getname` 先 `read(0, buf, 0x28)` 再 `printf(buf, buf)`，且只对前 `0x22` 字节（循环 `i <= 0x21`）查 `%`；把 `%19$n` 放到 0x22 字节之后即可作为格式串执行，利用第 19 个栈参数（恰好是栈上 `read` 长度变量 v5 地址 +1）把 v5 从 `0xa0` 写成 `0x23a0`，于是 `new` 的 `read(0, malloc(0x100) 的 buf, *(&v5))` 从定长 0xa0 放大成 0x23a0 字节——0x100 的 chunk 被写成堆溢出。

## 原理

- `getname(void *a1)` 的逻辑：`read(0, a1, 0x28); for (i = 0; i <= 0x21; ++i) if (*(a1 + i) == '%') exit(0); printf(a1, a1);`。
- 过滤循环只覆盖下标 0~0x21：把 payload 写成 `"a"*0x22 + "a%19$n"`，`%` 在偏移 0x23，循环结束时还没看到它 → 不 exit，`printf(a1, a1)` 将它作为格式串处理。
- 64 位 System V 调用约定前 6 个参数在寄存器，第 7 个起在栈上。原文在 printf 调用处下断：第 7 个参数是栈上指针（`%7$p` 可泄漏栈地址），第 19 个参数为 `0x...9c9`，正好是 v5 地址 +1（非对齐）。
- `%19$n` 把已输出字符数（`"a"*0x22 + "a"` → 0x23）按 4 字节写到该地址：写到 v5 的第 2 个字节起，v5 由 `0x000000a0` 变成 `0x000023a0`（低位 0xa0 保留 + 0x23 落在下一字节）。
- main 中 `int v5 = 0xA0` 被传进 `new(&v5)`：`read(0, buf, *a1)`，buf 来自 `malloc(0x100)`。v5 变成 0x23a0 后这次 read 从 0xa0 放大到 0x23a0 → 溢出 0x100 的 chunk 并改写后续 chunk 头，得到堆溢出原语。
- 同一格式串还顺带泄漏栈地址（`%7$p`），供后续（House of Orange 的 `_IO_OVERFLOW` 调到 `edit` 后往栈上读）构造 ROP 用。

## 触发条件

- 用户输入直接作为 printf 的格式串（`printf(buf, ...)`）。
- 对 `%` 的过滤只覆盖部分前缀或有限长度，可把 `%` 放到未检查的偏移。
- 栈上存在被 `read(..., size)` 使用的长度变量，且可通过某个栈参数位置的 `%n` 命中（落脚可能是地址 ± 偏移的非对齐位置）。
- 长度变量被放大后，目标缓冲区小于新长度（本例 0x100 chunk vs 0x23a0）。

## 利用步骤

1. 在 printf 调用处下断点看栈布局：确认 `%7$p` 的第 7 个参数（栈指针）、确认第 19 个参数是指向 v5+1 的地址。
2. 构造 `payload = b"a"*0x22 + b"a%19$n"`，让 `%` 位于偏移 0x23，绕开 `i <= 0x21` 的 `%` 检查。
3. printf 输出 0x23 个字符后 `%19$n` 把 0x23 写到 v5+1 字节 → v5 = 0x23a0。
4. 调 `new()`：`read(0, buf, *(&v5))` 读 0x23a0 字节 → 溢出 0x100 的 chunk，改写后续 chunk 头（接 House of Orange）。
5. 用同一次格式串泄漏的栈地址供后续 ROP 使用。

## PoC

```python
payload = "a"*0x22 + "a%19$n"   # '%' 位于偏移 0x23 > 0x21，绕过 % 过滤
# printf(a1, a1) 打印 0x23 个字符后 %19$n 写 0x23 到 v5+1 字节
# v5: 0x000000a0 → 0x000023a0
# 下一次 new(): read(0, malloc(0x100) 的 buf, 0x23a0) → 堆溢出
```

## 变体与关联

- 后续步骤：House of Orange（unsorted bin attack 改 `_IO_list_all`，size 0x61 进 smallbin，`main_arena+184` 的 chain 指向伪造 `_IO_FILE`，`_IO_OVERFLOW` 调 `edit` → 往栈读 → ROP）；库内已有 House of Orange 卡（`binary-pwn-heap-house-of-orange-*`），本卡只收"格式化字符串改长度变量造堆溢出"这一原子。
- ROP 阶段用了 ret2csu 类 gadget（`mov rdx, r13; mov rsi, r14; mov edi, r15d; call qword ptr [r12 + rbx*8]` 加 `pop rbx; pop rbp; pop r12-r15; ret`），见库内 ret2csu 卡。
- 一般化：所有"过滤只查前缀/长度有限"的格式串过滤都可以把 `%` 放后面绕过；格式化字符串改栈上长度/计数变量也是常见放大原语。

## 检测与防御

- 不要把用户输入直接当格式串：`printf("%s", buf)` 或 `fputs`。
- 过滤必须覆盖完整输入，且不能只靠"找到 % 就退出"这种不完整的检查；即使过滤了 `%` 也不能把原串送进 printf。
- `read` 的长度用常量或显式上限，不要把栈上可能被改写的变量直接当长度传入。
- 编译保护：启用 Canary/PIE 只提高后续利用门槛，不能堵住格式串本身。
