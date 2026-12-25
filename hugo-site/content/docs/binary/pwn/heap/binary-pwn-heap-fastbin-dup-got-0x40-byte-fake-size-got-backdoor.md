---
id: binary-pwn-heap-fastbin-dup-got-0x40-byte-fake-size-got-backdoor
title: 无 leak fastbin dup：0x38 块 double free 造 A→B→A，fd 改到 0x60203a 靠 GOT 表里的 0x40 字节当假块 size 分配到 GOT，覆写 5 个 GOT 项为后门地址
type: scenario
domain: binary
path: binary/pwn/heap
technique: fastbin-dup-got-0x40-byte-fake-chunk-size-got-overwrite-backdoor
tags:
- binary
- pwn
- heap
- fastbin
- double-free
- fastbin-dup
- got-overwrite
- no-leak
- glibc
- backdoor
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T21:02:36+08:00'
  notes: 已对照原文对应 PWN 段落与 PoC 核对：Double Free、远程非 tcache、无 leak、有后门、用 GOT 表 0x40 做 size、PoC 的 add(0,0x38)/add(1,0x38)/dele(0)(1)(0)/add(2..4,p64(0x60203a))/add(5,6字节 0x40+5 个 p64(0x400946)) 均与原文一致；卡内对 fastbin A→B→A、size 字段位于 [v-8]=[0x602032] 读出 0x40 通过 fastbin_index 校验、5 个 GOT 项被写成后门 0x400946 的推导自洽，且注明被覆写的 5 个 GOT 符号原文未点名；未抄原文靶机 IP/端口。卡内无比赛名/题目名/作者名/来源 URL/文章 ID；domain=binary 与 path 首段一致；原文未声明受影响版本（老 glibc/无 tcache 为环境推断，未设为 affected_versions），未填 affected_versions 正确；dedup duplicate 仅自身，related 的 fastbin dup bss 假块与 House of Spirit 卡非同链。
url: /docs/binary/pwn/heap/binary-pwn-heap-fastbin-dup-got-0x40-byte-fake-size-got-backdoor/
draft: false
kb_aliases:
- fastbin dup 无 leak
- GOT 0x40 当 size
- 假块 size 来自 GOT
- fastbin 分配到 GOT
- double free 写后门
---

## 一句话结论

在没有 leak 的堆菜单题里，用 0x38 请求（0x40 档）做 double free 得到 fastbin A→B→A 循环，把返回块的 fd 覆写成 `0x60203a`：这个假块的 size 字段落在 0x602032，读到 GOT 区里一个 `0x40` 字节（其后字节为 0），于是 `chunksize=0x40` 通过 fastbin 索引校验，下一次 malloc 返回 GOT 附近的 0x60203a；往这里写内容就把连续 5 个 GOT 项覆写成后门函数 0x400946，程序再调用这些函数即跳到后门拿 shell。

## 原理

- **先确认不是 tcache**：glibc 2.26+ 默认启用 tcache 时，0x40 的 free 会先进 tcache，double free 也可能被 key 字段（2.29+）/重复项检查拦下；原文“测了一下远程，不是 tcache”，说明远程是老 glibc（或未启用 tcache），0x40 块走 fastbin。
- **fastbin dup A→B→A**：free(0)→free(1)→free(0) 后 fastbin 链表为 A→B→A（同一块在链上出现两次）。随后连续 malloc：第 1 次返回 A、第 2 次返回 B、第 3 次再返回 A；每次都把新内容写进块头 8 字节，即改写该块的 fd（fastbin next 指针）。原文三次都写 `p64(0x60203a)`，第 4 次 malloc 取链表头时就变成 0x60203a。
- **假块 size 从 GOT 里取 0x40**：`_int_malloc` 从 fastbin 取块时要校验 `fastbin_index(chunksize(v)) == idx`，其中 `chunksize(v)` 读 `[v-8]` 的 8 字节并清低 3 位。假块用户指针设为 0x60203a 时 size 字段在 0x602032；该处 8 字节正好是 `0x40`（GOT 表项里一个 0x40 字节、后面各字节为 0）→ 校验通过，malloc 返回 0x60203a。这就是原文那句“用 GOT 表里面的 0x40 做 size”。
- **写 GOT 到后门**：0x38 分配返回 0x60203a 后，程序把内容写到 GOT 之上：前 6 字节 `\x40\x00\x00\x00\x00\x00` 落在 0x60203a～0x60203f，随后 5 个 qword（0x602040 起）被写成后门函数地址 0x400946。此后程序再调用这些 GOT 项对应的函数（继续菜单操作就会触发其中之一），控制流直接跳到 0x400946 的后门。
- **为什么无 leak 也能做**：旧 glibc（无 safe-linking）的 fastbin fd 就是裸指针，写入目标地址与堆地址无关；而目标地址对 size 的要求，可以靠搜索把 `[v-8]` 落到 GOT/数据区里天然出现的 0x40 字节来满足——假块不需要是合法堆块。

## 触发条件

- 堆菜单程序存在 double free（free 后不清空指针、不检查重复 free），请求大小落在 fastbin（原文 0x38 → 0x40 块）。
- 目标不是 tcache 版本（glibc ≤2.26，或 tcache 未启用/已填满），double free 进 fastbin 不被拦；且无 safe-linking。
- GOT 可写（Partial RELRO / 无 BIND_NOW）且地址固定（No PIE 或已知基址）；程序里有后门函数或已知可跳目标。
- 能在 GOT/数据区找到使 `[v-8]` 读出 0x40（或其它匹配 fastbin 索引的值）的地址 v。

## 利用步骤

1. 看菜单与保护：`add(idx 0-11, size, content)`、`delete(idx)`；无 leak；二进制里有后门函数（原文 0x400946）；确认是 64 位、No PIE 或固定 GOT 地址。
2. 确认远程不是 tcache：本地/远程试 double free 是否被 tcache 拦；原文测远程后按 fastbin 走。
3. 申请两个 0x38 块，按 0→1→0 的顺序 free，造 A→B→A 循环链。
4. 连续三次 add(0x38) 且内容都写 `p64(0x60203a)`：依次取 A、B、A，逐次把 fd 改成 0x60203a。
5. 在 GOT 区（0x602000 起）选 v：使 `[v-8]` 读出 0x40 —— 原文 v=0x60203a，size 地址 0x602032 落在 GOT 表项内的 0x40 字节上。
6. 第 5 次 add(0x38) 返回假块 0x60203a，内容写 `b'\x40\x00\x00\x00\x00\x00' + p64(0x400946) * 5`，把 5 个 GOT 项覆写为后门地址。
7. 继续交互触发菜单操作，命中被改写的 GOT 项 → 跳后门 0x400946，拿 shell/flag。

## PoC

```python
from pwn import *
def add(idx, size, c): ...   # 菜单 1: index(0-11), size, content
def dele(idx): ...           # 菜单 2: delete(index)

add(0, 0x38, b'aaa'); add(1, 0x38, b'bbb')
dele(0); dele(1); dele(0)                     # fastbin dup: A -> B -> A
add(2, 0x38, p64(0x60203a))                   # 取 A，fd=0x60203a
add(3, 0x38, p64(0x60203a))                   # 取 B，fd=0x60203a
add(4, 0x38, p64(0x60203a))                   # 再取 A，fd=0x60203a
add(5, 0x38, b'\x40\x00\x00\x00\x00\x00' + p64(0x400946) * 5)  # 假块 0x60203a，覆写 GOT
```

说明：`0x60203a` 使 `[v-8]=[0x602032]` 读出 0x40 通过 fastbin size 校验；`0x400946` 为原题后门地址，`0x60203a` 与 GOT 地址均依赖固定基址。被覆写的 5 个 GOT 项具体符号原文未点名，需按附件符号确认。

## 变体与关联

- 同类 fastbin dup 利用：[[binary-pwn-heap-fastbin-dup-bss-chunk-arbitrary-alloc]]（fd 指向 BSS 假块）、[[binary-pwn-heap-fastbin-fd-fake-chunk-bss-arbitrary-alloc]]、[[binary-pwn-heap-delete-compaction-stale-slot-fastbin-dup]]（glibc 2.23 fastbin dup 打 GOT）。
- 同属“非堆地址造假 fastbin chunk”：House of Spirit 用 BSS 计数与指针拼 0x40 假块，见 [[binary-pwn-heap-house-of-spirit-bss-counter-fake-chunk-strlen-got]]。
- 变体：没找到 0x40 时，可按其它 fastbin 档（0x20/0x30/0x50/0x60/0x70）找对应的 size 字节并改申请大小；glibc 2.32+ 有 safe-linking，fd 需先泄堆地址再编码。
- 边界：Full RELRO 时 GOT 只读，改打 `__free_hook`/`__malloc_hook`（旧 glibc）或 FSOP；有 tcache 时先进性 tcache，需先填满 tcache 或走 tcache dup。
- 关联：[[binary-pwn-heap-fastbin-fd-fake-chunk-bss-arbitrary-alloc]] 的“size=0x7f 假块”同理是借别处字节满足 size 校验。

## 检测与防御

- 检测：出现重复 free 同一地址；堆块 fd 被写成非堆区地址（如 0x60203a 指向 GOT 段）；GOT 区被写后程序跳到非库地址。
- 防御：free 后置空指针并校验重复释放；启用 tcache（新 glibc）+ safe-linking；Full RELRO 与 PIE；去掉后门函数；对 GOT 做完整性检查。
- 分析视角：无 leak 时先搜可写区里能充当 chunk size 的字节（GOT/数据段），fastbin 假块不必合法，只要 `[v-8]` 的 size 通过索引校验。
