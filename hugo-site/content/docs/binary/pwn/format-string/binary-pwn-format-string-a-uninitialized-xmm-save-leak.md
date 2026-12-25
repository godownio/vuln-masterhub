---
id: binary-pwn-format-string-a-uninitialized-xmm-save-leak
title: printf 只有可控格式串且无浮点实参时 al=0 跳过 xmm 保存，%a 从栈上未初始化 xmm 槽泄露出 libc 等地址
type: scenario
domain: binary
path: binary/pwn/format-string
technique: fmtstr-percent-a-uninitialized-xmm-save-area-leak
tags:
- pwn
- format-string
- stack-leak
- amd64
- xmm
- libc-leak
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1305
  verified_at: '2026-12-15T18:58:26+08:00'
  notes: 已对照原文与唯一图 01.png 核对：printf 序言 sub rsp,0D8h; test al,al; 无条件保存 rsi/rdx/rcx/r8/r9; jz loc_64EDB 跳过 movaps xmm0-7 与产物输出 0x0p+0 / 0x0.07f92244610ep-1022（对应 (libc_addr+0x5f4000)>>8=7f92244610）均与原文一致。原文为 demo 程序无版本标记，不设 affected_versions；无 sources 字段，无竞赛名称。未实测复现。
url: /docs/binary/pwn/format-string/binary-pwn-format-string-a-uninitialized-xmm-save-leak/
draft: false
kb_aliases:
- '%a 泄露地址'
- 浮点型格式化字符串泄漏
- al=0 xmm 未保存
- xmm 保存区未初始化
- printf %a leak
---

## 一句话结论

x86-64 下调用 printf 前编译器把「浮点参数个数」放进 al；当 printf 的唯一参数是攻击者可控的格式串（编译期没有浮点实参）时 al=0，glibc printf 序言 `test al, al; jz` 会**跳过把 xmm0~xmm7 保存到栈上保存区**的 movaps 序列，但格式串里出现 `%a` 时 printf 仍从该 xmm 保存区按 double 取值——读的是栈上未初始化的残留数据，从而把栈上残留的 libc 等地址按十六进制浮点 `0x0.<hex>p-1022` 泄露出来。

## 原理

- glibc printf 序言（原文反汇编）：`sub rsp, 0D8h; test al, al; mov [rsp+..], rsi/rdx/rcx/r8/r9; jz short loc_64EDB`，al 非 0 时才执行 `movaps [rsp+..], xmm0` … `xmm7` 八个保存；`loc_64EDB` 处继续走正体。
- 调用约定：可用浮点参数进 xmm0~7，个数放 al。程序里若只有 `printf(buf)`（buf 可控），编译器编译时浮点实参个数为 0，传入 eax(al)=0，printf 不写 xmm 保存区。
- 格式串写 `%a` 时，printf 仍按浮点参数规则从 xmm 保存区取 double（va_list 的向量寄存器区），拿到的是此前调用残留在栈上的 8 字节（可能包含 libc 地址等）；`%a` 以 16 进制浮点形式输出，能精确保留全部 64 位位模式（原文指出 `%llf` 十进制输出会因精度丢失而不精确，`%a` 更好）。
- 原文示例：`printf("%a\n%a\n")` 输出 `0x0p+0` 与 `0x0.07f92244610ep-1022`，后者位模式对应 `(libc_addr + 0x5f4000) >> 8`（libc addr 0x7f9223e6d000 时该值为 7f92244610），可从十六进制浮点还原地址；重跑多次结果不同（不同运行栈残留不同）。

## 触发条件

- printf 的首个参数（格式串）可控，且该调用点没有浮点实参（eax/al=0，xmm 保存区未初始化）。
- 栈上存在可利用的残留数据（如 libc 地址）。
- x86-64（SysV 寄存器传参）。

## 利用步骤

1. 格式串中放 `%a`（可多个，依次读 xmm 保存区的不同槽）。
2. 观察输出形如 `0x0.<hex>p-1022` 的十六进制浮点值。
3. 把该值还原为 64 位位模式（`struct.unpack`），按需与已知偏移组合算出 libc/基址；不同环境结果不同，需调试确认。

## PoC

```c
#include <stdio.h>
#include <dlfcn.h>

int main()
{
    char *libc_addr = *(char **)dlopen("libc.so.6", RTLD_LAZY);

    printf("libc addr: %p\n", libc_addr);
    printf("     %lx\n", (long long)(libc_addr + 0x5f4000) >> 8 );
    printf("%a\n%a\n");   // 无浮点实参：al=0 → xmm 保存区未初始化 → 泄露栈残留
    return 0;
}
```

```text
libc addr: 0x7f9223e6d000
     7f92244610
0x0p+0
0x0.07f92244610ep-1022
```

## 变体与关联

- `%llf` 也能读出该 double 但十进制精度不足，`%a` 十六进制浮点是首选。
- 与常规 `%p`/`%s` 栈泄漏互补：本技巧利用的是「al=0 时 xmm 保存区跳过写入」这一 ABI/库实现细节。
- 多个 `%a` 依次消耗 xmm 保存区中 8 个 16 字节槽的低 8 字节 double。

## 检测与防御

- 禁止用户输入直接作为格式串（`printf("%s", buf)`）；编译开启 `-Wformat-security`。
- 检测：输入／输出出现 `%a` / `%llf` 等浮点格式说明符配合异常十六进制浮点输出。
