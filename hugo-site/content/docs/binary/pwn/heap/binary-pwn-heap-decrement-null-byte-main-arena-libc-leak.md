---
id: binary-pwn-heap-decrement-null-byte-main-arena-libc-leak
title: 自减原语把零字节 0x00 翻成 0xff：绕过 %s 零字节截断泄露 unsorted bin 的 main_arena 地址
type: scenario
domain: binary
path: binary/pwn/heap
technique: decrement-zero-to-ff-null-truncation-bypass-libc-leak
tags:
- pwn
- heap
- glibc
- libc-leak
- unsorted-bin
- null-byte
- i386
- decrement-primitive
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1222
  verified_at: '2026-12-14T06:07:32+08:00'
  notes: 已对照原文与 exp 核对；示例偏移修正为 exp 中的 heap_start+8+3（终止符 0x00 翻 0xff 并向相邻 bk 借位、泄露值 +1 还原）；未在本机复跑
url: /docs/binary/pwn/heap/binary-pwn-heap-decrement-null-byte-main-arena-libc-leak/
draft: false
kb_aliases:
- 自减绕过零截断
- 0x00 变 0xff 泄露 libc
- 零字节截断绕过
- main_arena 指针泄露变体
- unsorted bin 泄露变体
---

## 一句话结论

当 show 用 strlen/%s 输出 chunk 内容、指针中的 0x00 字节或字符串零终止符会让输出提前截断时，如果程序还有一个「对攻击者指定地址的 dword 减一」的原语，可以把该 dword 低字节的 0x00 减成 0xff（0x…00-1=0x…ff），让字符串越过原来的终止字节，把 unsorted bin 的 fd/bk（main_arena 指针）打出来；若借位使相邻指针减 1，泄露值 +1 还原后再减 main_arena 偏移即得 libc 基址。

## 原理

- 大块释放进 unsorted bin 后，chunk 头部的 fd/bk 指向 main_arena 的链表头，是 libc 地址；但地址按结构/页对齐，其中某些字节为 0x00，用 %s 输出时会在 0x00 处提前终止，只泄露前几个字节或什么都读不到。
- 自减原语 `--*(DWORD*)v2` 对 dword 做减一：若目标 dword 的低字节是 0x00，减一后变成 0xff（无借位时高位不变；有借位则整个指针值减 1，泄露后需 +1 还原）。
- 把 v2 指向字符串零终止符所在的 dword（示例先用 0x1000 大块全部填 p32(heap_start+8+3)，释放后由 0xa0 块复用其空间，使 0xa0 块尾部残留该值，再经 callfuc 触发）；该 dword 低字节是 read_str 写入的 0x00 终止符，其上是残留的 unsorted bin bk 指针字节，减一后终止符变 0xff 且向 bk 借位，%s 不再在该处终止，后续字节（含 main_arena 指针）被输出。
- 泄露值与 +1 修正后，减 main_arena 相关偏移（示例 libc-2.23 i386 用 0x1b07b0）得到 libc 基址；基址低 12 位应为 0，可用于校验。
- 本质：把“读不出来的指针”转成“先写一下再读”，利用程序给的写原语与格式化输出的零终止语义之间的冲突。

## 触发条件

- 存在 unsorted bin chunk，其 fd/bk 已被写入 main_arena 指针；
- show 按 %s/strlen 输出，遇到 0x00 截断；
- 存在对可控地址 dword 减一（或等价的“改变最低字节”）的写原语，且能回读该内存；
- 已知目标 libc 的 main_arena 偏移（或可通过版本/符号确定）。

## 利用步骤

1. 先拿到 heap 基址（见关联的堆喷探针卡），以便把自减目标指向已分配/可控的 chunk 位置。
2. 构造 unsorted bin：释放大于 tcache 上限的块（示例 0x1000），使其 fd/bk 写入 main_arena 指针。
3. 让某个可打印 chunk 的尾部/邻近残留指向零终止符所在的 dword（示例用 0x1000 块填充 p32(heap_start+8+3)，再以 0xa0 块复用其空间，使 0xa0 块尾部残留该值）。
4. 触发自减，把指针低位 0x00 减成 0xff。
5. show 输出，读取越过原截断点的字节；按 +1 修正被减的指针，减 main_arena 偏移得 libc 基址并校验页对齐。
6. 用 libc 基址继续 tcache 毒化或 ROP（见关联卡）。

## PoC

```python
# 关键步骤（32 位，libc-2.23 示例环境）
# 0x1000 块全部填 p32(heap_start + 8 + 3)，释放后由 0xa0 块复用其空间
malloc(0x1000, [[p32(heap_start + 8 + 3) * (0x1000 // 4 - 1), 1] for _ in range(0x10)])
delete()
malloc(0xa0, [['aaa', 0] for _ in range(0x10)])
callfuc(0)                       # --*(DWORD*)(heap_start+8+3)：终止符 0x00 -> 0xff，借位使相邻 bk 减 1
show(0, 0x10)
line = recv_note_not_equal('aaa')
leak = u32(line[4:8]) + 1        # +1 还原被减一的指针
libc_base = leak - 0x1b07b0      # main_arena 相关偏移，按目标 libc 调整
assert libc_base & 0xfff == 0
```

说明：偏移与堆布局来自 32 位示例环境的参考 exp，未在本机复跑；实际目标需按 libc 版本重新确认偏移。

## 变体与关联

- 自减原语可换成任意能改低字节的写原语（加一、异或、置 0xff），只要能把 0x00 变成非零。
- 泄露目标也可以换成其它 arena 指针、栈指针等含 0x00 的地址。
- 关联：[[binary-pwn-heap-spray-fixed-address-probe-heap-base]]（同一链先拿 heap 基址）；[[binary-pwn-heap-uaf-unsorted-bin-libc-leak]]（标准 unsorted bin 泄露）；[[binary-pwn-heap-strcmp-bytewise-libc-pointer-leak]]（另一类零字节截断下的逐字节泄露思路）。
- 边界：没有写原语、输出按固定长度 write 而非 %s、指针本身没有 0x00 字节（可直接泄露）、或 libc 偏移未知时，需要换用其它泄露路线。

## 检测与防御

- 防御：show 按记录的长度输出，不要用 strlen/%s 处理二进制内容；释放后清空 chunk 数据；不向用户暴露“可控地址递减/任意写”原语；对堆元数据做完整性校验（高版本 glibc 的 safe-linking 等）。
- 检测：请求序列中出现大量同尺寸分配/释放后紧跟针对固定地址的递减写；输出中出现本不该出现的 libc 指针字节；同一连接先大量喷堆再触发单字节变化的行为模式。
- 审计：搜索 `--*(DWORD*)ptr`、`(*ptr)--`、`ptr[i] -= 1` 一类目标可由输入控制的自减/自增写，以及用 `%s`/`strlen` 输出堆内容的接口。
