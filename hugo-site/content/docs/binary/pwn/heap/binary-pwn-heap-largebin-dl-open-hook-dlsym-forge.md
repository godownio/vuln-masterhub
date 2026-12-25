---
id: binary-pwn-heap-largebin-dl-open-hook-dlsym-forge
title: largebin 插入任意写劫持 _dl_open_hook：伪造 unsorted 链（bk 串 0x400/0x30/0x420/0x30）后插 A->bk=_dl_open_hook-0x10、bk_nextsize=_dl_open_hook-0x20，C 入 largebin 时把 C 写进 _dl_open_hook，C 内放 __libc_dlsym+4 跳 [hook+8] one_gadget
type: scenario
domain: binary
path: binary/pwn/heap
technique: largebin-arbitrary-write-dl-open-hook-dlsym-forge
tags:
- pwn
- heap
- glibc
- largebin
- largebin-attack
- unsorted-bin
- dl-open-hook
- dlsym
- one-gadget
- glibc-2.23
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1464
  verified_at: '2026-12-21T09:05:03+08:00'
  notes: 已对照原文「结合 largebin 和 _dl_open_hook」节与图 05 核对：伪造 unsorted 链 A(0x400)/B(0x30)/C(0x420)/D(0x30) 由 bk 串接(图 05)、malloc(0x30) 后 A 进 largebin 且 B 被分配、改 A->bk=_dl_open_hook-0x10 与 bk_nextsize=_dl_open_hook-0x20、再分配 0x30 使 C 入 largebin 触发 bck->fd=C 与 bk_nextsize->fd_nextsize=C 把 C 写入 _dl_open_hook、C 中放 p64(__libc_dlsym+4)+p64(one_gadget)+p64(one_gadget) 经 [hook+8] 跳 one_gadget，均与原文一致。dedup 复核：既有 binary-pwn-heap-dl-open-hook-double-deref-setcontext-pivot 卡第二段为 gadget(mov rdi,rax; call [rax+0x20])+setcontext 迁栈 ROP 且 largebin 写点做法不同，本卡为 __libc_dlsym+4→[hook+8] one_gadget 并给出伪造 unsorted 链与两写点具体过程，非同链，--force 保留理由成立。未在本机复现。
url: /docs/binary/pwn/heap/binary-pwn-heap-largebin-dl-open-hook-dlsym-forge/
draft: false
kb_aliases:
- largebin attack _dl_open_hook
- _dl_open_hook 伪造结构体
- __libc_dlsym+4
- bk_nextsize 任意写
- dl_open_hook 偏移 8 跳转
- largebin 写入堆地址
---

## 一句话结论

`_int_malloc` 把 unsorted 里的块整理进 largebin 时，插入路径会用块里可控的 `bk` 与 `bk_nextsize` 做两个写（`bck->fd = victim`、`victim->bk_nextsize->fd_nextsize = victim`）且没有链校验；把 `A->bk = _dl_open_hook - 0x10`、`A->bk_nextsize = _dl_open_hook - 0x20`，下一次分配让 C 被插入 largebin 时即把 C 的地址写进 `_dl_open_hook` 全局变量。随后在 C 里伪造 dl_open_hook 结构体：首槽放 `__libc_dlsym + 4`，偏移 8 放 one_gadget——后续错误路径调用 `_dl_open_hook` 时会经 `__libc_dlsym+4` 跳到结构体 +8 的 one_gadget。

## 原理

- **largebin 插入的写点**：遍历 unsorted bin 时把不符合请求大小的块送进对应 bin；对 largebin 的排序插入路径有：
  ```c
  victim->fd_nextsize = fwd;
  victim->bk_nextsize = fwd->bk_nextsize;
  fwd->bk_nextsize = victim;
  victim->bk_nextsize->fd_nextsize = victim;   // *(bk_nextsize + 0x20) = victim
  ...
  bck->fd = victim;                             // *(bk + 0x10) = victim
  ```
  其中 `victim->bk_nextsize`（以及 `bk`）来自已被攻击者改写的块头——没有对写入目标做校验，于是可以往任意地址写入堆地址（victim 的地址）。
- **伪造 unsorted 链表**：原文先用堆溢出把 unsorted 的 bk 链改成多个假 unsorted 块（A、B、C、D，大小依次 0x400、0x30、0x420、0x30），让后续 malloc 依次把它们当作 unsorted 项处理；前提是攻击者能拿到堆基址（PS：因为要伪造 unsorted bin 需要拿到 heap 基地址）。
- **具体写点**：分配 0x30 时 A 进入 largebin、B 被分配；随后改 `A->bk = _dl_open_hook - 0x10`、`A->bk_nextsize = _dl_open_hook - 0x20`；再分配 0x30 时 C 进入 largebin，触发 `A->bk->fd = C`（即 `_dl_open_hook-0x10+0x10 = _dl_open_hook = C`）与 `A->bk_nextsize->fd_nextsize = C`（同址再写一次）——`_dl_open_hook` 被改写成 C 的地址。
- **伪造 dl_open_hook 结构体**：glibc 2.23 中 `_dl_open_hook` 指向 `struct dl_open_hook`（内含 dlopen_mode/dlsym 等函数指针）。原文在 C 中布置 `p64(libc.symbols['__libc_dlsym'] + 4) + p64(one_gadget) + p64(one_gadget)`：后续执行路径调用 `_dl_open_hook` 的第一个函数指针，即进入 `__libc_dlsym + 4`，该处代码会跳转到结构体偏移 8 的值——也就是 one_gadget。
- 该链在 malloc/free 出错路径（`_dl_open_hook` 被调用）时触发，属于'不走 __free_hook/__malloc_hook 的第三条 hook 链'，在 hooks 被限制/不可写时特别有用。

## 触发条件

- glibc 2.23 一类仍有 `_dl_open_hook` 全局变量且错误路径会调用它的版本（2.34 后该机制的可用性需按版本核对）。
- 能伪造 unsorted bin 链表（需要堆基址、或已知堆地址），并能把某块的内容改写成 `bk`/`bk_nextsize`。
- 已知 libc 基址（`__libc_dlsym`、one_gadget 偏移）与 `_dl_open_hook` 符号偏移。
- 之后能触发 `_dl_open_hook` 被调用的路径（如 malloc_printerr/错误处理）。

## 利用步骤

1. 拿堆基址；用溢出把 unsorted 链伪造成多个假块 A(0x400)、B(0x30)、C(0x420)、D(0x30) 用 bk 串起来。
2. 分配 0x30：A 被整理进 largebin、B 被分配（按原文顺序）。
3. 改写 `A->bk = _dl_open_hook - 0x10`、`A->bk_nextsize = _dl_open_hook - 0x20`。
4. 再分配 0x30：C 插入 largebin 时触发 `bck->fd = C` 与 `bk_nextsize->fd_nextsize = C`，把 C 的地址写进 `_dl_open_hook`。
5. 在 C 的起始处布置：`[0] = __libc_dlsym + 4`、`[8] = one_gadget`、`[0x10] = one_gadget`（伪造 dl_open_hook 结构体）。
6. 触发后续调用 `_dl_open_hook` 的路径：`__libc_dlsym+4` 处跳到 `[hook+8]` → one_gadget → shell。

## PoC

```text
# 原文思路（原文未给完整 exp 脚本，仅给出布局与关键数据）
# 1) 伪造 unsorted 链：A B C D 大小 0x400 / 0x30 / 0x420 / 0x30，bk 互相串接
# 2) malloc(0x30) -> A 进 largebin，B 被分配
# 3) 改 A 块头：
A->bk         = libc_base + libc.symbols['_dl_open_hook'] - 0x10
A->bk_nextsize = libc_base + libc.symbols['_dl_open_hook'] - 0x20
# 4) malloc(0x30) -> C 进 largebin：
#    *(A->bk + 0x10) = C            => *_dl_open_hook = C
#    *(A->bk_nextsize + 0x20) = C   => *_dl_open_hook = C
# 5) 在 C 中布置伪造结构体：
C[0]  = libc_base + libc.symbols['__libc_dlsym'] + 4
C[8]  = one_gadget
C[16] = one_gadget
# 6) 触发 _dl_open_hook 调用路径 -> __libc_dlsym+4 -> [hook+8] -> one_gadget
```

## 变体与关联

- 同 hook 家族：[[binary-pwn-heap-dl-open-hook-double-deref-setcontext-pivot]]（`_dl_open_hook` 二级解引用 + `mov rdi,rax; call [rax+0x20]` gadget 转 setcontext 迁栈，属另一种调用路径）。
- 基础写原语：[[binary-pwn-heap-largebin-attack-fd-nextsize-null-skip-unlink-check-arbitrary-write]]（glibc 2.23 largebin attack 置 fd_nextsize=NULL 跳过 unlink 检查写堆地址）。
- 相关 house：[[binary-pwn-heap-house-of-storm-unsorted-largebin-fake-chunk]]（unsorted bin + largebin 双写伪造 chunk）。
- 边界：写点依赖 largebin 插入分支里 `bk_nextsize->fd_nextsize` 的偏移（+0x20）与 `bck->fd`（+0x10）；不同 libc 版本与 bin 状态（首块/中间插入）会有不同分支，需按目标 libc 核对；伪造 unsorted 链需要 heap 地址泄露。

## 检测与防御

- 检测：`_dl_open_hook` 非空且指向堆地址；largebin 链表的 `fd_nextsize/bk_nextsize` 指向 libc 数据段（会立即在后续插入里触发写）；`malloc_printerr` 的 `corrupted double-linked list (not small)` / `malloc(): corrupted unsorted chunks`。
- 防御：升级 glibc（2.30/2.31 largebin 插入加了校验 `fwd->bk_nextsize` 一致性检查等，2.34 hooks 移除）；修复堆溢出/UAF 源头；泄漏控制（PIE + 无地址泄露）；对 `_dl_open_hook` 这类非 hook 全局做只读保护。
