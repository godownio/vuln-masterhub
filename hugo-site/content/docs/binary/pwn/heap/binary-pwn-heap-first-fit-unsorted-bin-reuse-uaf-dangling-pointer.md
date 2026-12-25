---
id: binary-pwn-heap-first-fit-unsorted-bin-reuse-uaf-dangling-pointer
title: glibc first-fit 复用与 UAF：free 非 fastbin 块进 unsorted bin 后，大小足够的 malloc 取回同一 chunk，未置空的悬垂指针与新指针指向同一地址
type: scenario
domain: binary
path: binary/pwn/heap
technique: first-fit-unsorted-bin-reuse-uaf-dangling-pointer
tags:
- pwn
- heap
- glibc
- first-fit
- unsorted-bin
- uaf
- dangling-pointer
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1443
  verified_at: '2026-12-20T22:39:17+08:00'
  notes: 已对照原文 0x01 first_fit 节与图01-04核对：malloc(512)/malloc(256)、free(a) 进 unsorted bin、malloc(500) 按 first-fit 取回同一 chunk（c 与 a 同为 0x602010）、旧指针读到 this is C!、UAF 成因『指针 free 掉后并没有置0』、unsorted bin 来源与 FIFO 规则均与原文一致。原文未给 CVE/受影响版本，卡片未写 affected_versions；无来源/作者名。
url: /docs/binary/pwn/heap/binary-pwn-heap-first-fit-unsorted-bin-reuse-uaf-dangling-pointer/
draft: false
kb_aliases:
- first_fit
- glibc first-fit
- first fit 复用
- unsorted bin 复用同址
- free 后指针未置 0
- UAF 成因
- 悬垂指针同址别名
---

## 一句话结论

glibc 的 malloc 对 free 进 unsorted bin 的非 fastbin 块按 first-fit 选取：之后只要有一个请求大小不超过该空闲块，就会从 unsorted bin 取出这块（或其切割后的块）直接返回；如果程序 free 后没有把指针置空并继续使用旧指针，新分配返回的地址与旧悬垂指针相同，写入新对象后旧指针也能读到——这就是「指针 free 后未置 0」型 UAF 的最基本成因与利用前提。

## 原理

- **first-fit 选取**：free 一个不属于 fastbin 的块（示例 `malloc(512)` 的 a，即 0x211 块；再加 `malloc(256)` 的 b 防止 a 与 top 相邻被合并）时，a 被放入 unsorted bin。之后 `malloc(500)`（请求块约 0x200）在 fastbin/small bin 找不到合适块，便遍历 unsorted bin，按 first-fit 取第一个大小足够的块——a 的 0x211 块比需要的 0x200 大，但余量 0x11 不足以切出 ≥MINSIZE（0x20）的块，于是整块返回，`c == a`。
- **地址别名**：返回地址与原来 a 相同（示例均为 0x602010）；`strcpy(c, "this is C!")` 覆盖后，通过旧指针 a 打印也得到 "this is C!"。
- **UAF 成因**：`free(a)` 后指针 a 未置 0，程序仍能用 a 读写已释放（现被重新分配给 c）的内存——即 use-after-free。原文明确总结：uaf 造成原因是指针 free 掉后并没有置 0。
- **为什么可被利用**：攻击者持有悬垂指针，并且能再触发一次同尺寸（或更小）的 malloc 落到同一位置时，就能读写新对象的内部字段（长度、数组指针、函数指针等）；若程序通过悬垂指针写，也会直接破坏新 holder 的数据。
- **unsorted bin 的来源与取出规则（原文复述）**：较大的块被分割且剩余部分 ≥MINSIZE 时放入 unsorted bin；释放非 fastbin 且不与 top 相邻的块时先进 unsorted bin；`malloc_consolidate` 合并出的块不与 top 相邻时也进 unsorted bin。遍历上插入在头部、取出从链表尾（FIFO）；取出时大小刚好满足则直接返回，否则按大小归入 small bin / large bin。
- **版本差异**：glibc ≥2.26 引入 tcache 后，小块的 free 先进 tcache，后续同尺寸 malloc 会把同一地址从 tcache 取出（复用更直接）；unsorted bin 的 first-fit 适用于更大的块或 tcache 未命中的场景。

## 触发条件

- 程序 free 堆指针后未置 NULL，之后仍能通过旧指针读写（悬垂指针）。
- 之后发生一次大小不超过被释放块的 malloc，且 unsorted bin 中该块是第一个满足大小要求的块（示例中只有 a）。
- 被释放块不在 fastbin 范围（或处在 tcache 场景：同尺寸 malloc 会从 tcache 复用）。

## 利用步骤

1. `malloc(512)` 得 a，`malloc(256)` 得 b（b 防止 a 与 top 相邻被合并，保证 a 进 unsorted bin）。
2. `free(a)`：a 进 unsorted bin；指针 a 变成悬垂指针（未置 0）。
3. `malloc(500)` 得 c：glibc first-fit 从 unsorted bin 取出 a 的块返回，`c == a`。
4. 向 c 写入数据（示例 "this is C!"），通过旧指针 a 读到同一内容（UAF 成立）；反之通过 a 写也会改到 c 的数据。
5. 在真实题目中：让同尺寸 malloc 落到带函数指针/长度/数组指针的对象上，用悬垂指针改写该对象，进一步做任意读写或控制流劫持。

## PoC

```c
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main() {
    char* a = malloc(512);
    char* b = malloc(256);              // 防止 a 与 top 相邻被合并
    strcpy(a, "this is A!");
    free(a);                            // a -> unsorted bin；a 未置 0
    char* c = malloc(500);              // first-fit 取回 a 的 chunk
    printf("c == a: %d\n", c == a);     // 1
    strcpy(c, "this is C!");
    printf("a now: %s\n", a);           // "this is C!" —— 悬垂指针可见新数据
    return 0;
}
```

原文 gdb 观察：free(a) 后 `unsortedbin` 中出现 0x602000；`malloc(500)` 后 c 与 a 同为 0x602010，通过 a 打印出 "this is C!"。

## 变体与关联

- 相关卡：[[binary-pwn-heap-uaf-unsorted-bin-libc-leak]]（UAF 读 unsorted bin 的 fd/bk 泄 libc）；[[binary-pwn-heap-uaf-struct-reuse-data-pointer]]、[[binary-pwn-heap-uaf-strdup-reuse-auth-flag]]（同址复用/悬垂指针类场景）；[[binary-pwn-heap-fastbin-dup-bss-chunk-arbitrary-alloc]]（fastbin 同址双分配）。
- 变体：tcache（≥2.26）下同尺寸 malloc 直接从 tcache 头取回刚 free 的块，地址复用更确定；请求更小时可能切割空闲块，旧指针与新对象位置可能错开。
- 边界：free 后置 NULL、分配时清零或程序不再访问悬垂指针时本原语不成立。

## 检测与防御

- 检测：free 后指针仍被使用（UAF）；调试时看到同一地址先后由旧指针与新分配指针指向。
- 防御：free 后立即置 NULL 并在使用前判空；用 calloc/清零或隔离型分配器（ASan 等）；审计所有 free 路径与指针生命周期；避免长期保存可能被释放的指针。
