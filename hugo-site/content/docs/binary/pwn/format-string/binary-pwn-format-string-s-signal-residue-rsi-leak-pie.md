---
id: binary-pwn-format-string-s-signal-residue-rsi-leak-pie
title: printf 前一轮 signal(14, timeout) 在 RSI 残留指向 timeout 的指针，%s 解引用读出指针字节泄露 PIE 基址
type: scenario
domain: binary
path: binary/pwn/format-string
technique: fmtstr-percent-s-register-save-pointer-leak-pie
tags:
- pwn
- format-string
- stack-leak
- pie-leak
- amd64
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1305
  verified_at: '2026-12-15T18:58:28+08:00'
  notes: 已对照原文与唯一图 01.png 核对：printf 序言无条件保存 rsi 等寄存器、demo 源码 scanf/signal(14,timeout)/alarm(60)/printf(buf)、gdb 中 RSI=0x7fffffffd840→0x55555555483a(timeout)、echo %s 输出 3a a8 10 8d cc 55 均与原文一致。原文提示不同环境结果不同需调试确认。demo 程序无版本标记，不设 affected_versions；无 sources 字段，无竞赛名称。未实测复现。
url: /docs/binary/pwn/format-string/binary-pwn-format-string-s-signal-residue-rsi-leak-pie/
draft: false
kb_aliases:
- '%s 泄露程序基址'
- signal 参数残留 RSI
- printf %s 解引用寄存器残留指针
- PIE 基址泄露 %s
---

## 一句话结论

glibc printf 序言会无条件把 rsi/rdx/rcx/r8/r9 写入栈上的寄存器保存区；`printf(buf)` 只有一个格式串参数时，格式串里第一个 `%s` 取的就是进入 printf 时 RSI 的残留值。原文 demo 在 printf 前调用了 `signal(14, timeout)`，signal 的第二个参数（handler 指针相关）在 RSI 留下一个指向栈上存放 timeout 地址的指针，`%s` 把它当 `char *` 读出其指向内存的字节（含指向 timeout 的指针字节），从而泄露 PIE 程序基址。

## 原理

- printf 序言：`mov [rsp+..], rsi / rdx / rcx / r8 / r9`（无条件保存），随后格式串的 `%1$s`（或第一个 `%s`）从第 1 个可变参数槽读值，即 rsi 保存槽。
- 原文 demo：`char buf[0x10]; scanf("%15s", buf); signal(14, timeout); alarm(60); printf(buf);`——`signal(14, timeout)` 调用后，gdb 中看到 `RSI 0x7fffffffd840 —▸ 0x55555555483a (timeout)`，即 RSI 是指向「保存 timeout 地址的栈槽」的指针。
- `%s` 将 RSI 的值当字符串指针解引用，输出该栈槽起的一串字节（含 timeout 指针的字节），据此可还原程序基址。
- 原文输出（echo "%s" | ./a.out | hexdump -C）：`3a a8 10 8d cc 55 ...`；作者提示不同环境结果截然不同，需要自己按调试确定偏移。

## 触发条件

- printf(buf) 格式串可控。
- 进入 printf 前 rsi 上有指向可读内存（含指针/地址字节）的残留值（例如刚调用过 signal/alarm 等把指针经 rsi 传参的函数）。
- 该内存在 `%s` 解引用期间可读且不含提前截断的 0 字节（否则 %s 输出长度有限）。

## 利用步骤

1. 确认 printf 前的调用序列（如 signal(14, timeout)）。
2. 发 `%s`（或 `%1$s`/`%n$s` 试不同槽），把返回的原始字节做 hexdump。
3. 从字节还原出 64 位指针/函数地址，减去已知偏移得到 PIE 基址。

## PoC

```c
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>

void timeout()
{
    puts("Timeout!");
    exit(0);
}

int main()
{
    char buf[0x10];

    scanf("%15s", buf);
    signal(14, timeout);
    alarm(60);
    printf(buf);

    return 0;
}
```

```text
$ echo "%s" | ./a.out | hexdump -C
00000000  3a a8 10 8d cc 55                                 |:....U|
```

## 变体与关联

- 换 `%n$s`/`%p` 可试其它保存槽；先 `%p` 定位再 `%s`。
- 通用技巧：利用上一函数调用在 rsi 等寄存器保存槽里的残留指针，`%s` 解引用读取该指针指向的数据（如 GOT 内容、函数代码字节）→ 泄露基址。

## 检测与防御

- 禁止用户输入作格式串（`printf("%s", buf)`）；`-Wformat-security`。
- 检测：输入出现 `%s` 或 `%n$s` 位置参数。
