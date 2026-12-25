---
id: binary-pwn-heap-mmap-threshold-tls-tcache-pointer-hijack
title: 申请大于 mp_.mmap_threshold 的块使映射紧邻 libc，堆溢出跨入 TLS 改写 tcache 指针指向堆上伪造的 tcache_perthread_struct，在无 free 程序里获得任意地址分配
type: scenario
domain: binary
path: binary/pwn/heap
technique: mmap-threshold-tls-tcache-pointer-hijack-arbitrary-alloc
tags:
- pwn
- heap
- glibc
- glibc235
- tcache
- tcache-perthread
- mmap
- tls
- arbitrary-alloc
- libc-leak
- heap-overflow
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1146
  verified_at: '2026-12-13T10:47:18+08:00'
  notes: 已对照原文全文核对，原文无图片；mmap 大块紧邻 libc 且与静态 TLS 同区、溢出 0x16e0 改写 tcache 指针、伪造 tcache_perthread_struct 的 counts/entries 原始指针复用机制均与原文 exp 一致，偏移依赖环境未复跑；已修正笔误
url: /docs/binary/pwn/heap/binary-pwn-heap-mmap-threshold-tls-tcache-pointer-hijack/
draft: false
kb_aliases:
- mp_.mmap_threshold 利用
- mmap 大块溢出改 tcache 指针
- TLS tcache 指针劫持
- 伪造 tcache_perthread_struct 任意分配
- 无 free 任意分配
- tcache entries 原始指针任意分配
---

## 一句话结论

请求大小超过 `mp_.mmap_threshold`（默认 128KB）时 glibc 直接 mmap 一块与 libc 映射相邻的内存；若程序对该块存在堆溢出（如 `gets` 不限长），可以越过有效长度一段固定偏移改写 TLS/TCB 中的 `tcache` 指针，让它指向堆上预先布置的伪造 `tcache_perthread_struct`；该结构的 `counts`/`entries` 都是普通值（entries 里存未加密的 chunk 指针），令 `counts[idx]=1`、`entries[idx]=目标地址`，下一次同 size 的 `malloc` 就返回目标地址——在无 free 的程序里凭空获得任意地址分配，可用来泄露 libc 或改写全局指针。

## 原理

- **mmap 分支**：`_int_malloc` 遇到大于 mmap_threshold 的请求（且未被 `mallopt` 调整）走 `sysmalloc → mmap`，得到一块独立映射，不在 brk 堆上；本环境 vmmap 显示该 anon 读写映射紧贴在 libc.so.6 映射的低地址侧，长度可按请求推算。
- **TLS 与 tcache 指针位置**：主线程的静态 TLS（TCB）块位于该邻接区域；glibc 的 `tcache` 是 `__thread` 变量，指向本线程的 `tcache_perthread_struct`。溢出 mmap 块、越过其有效长度固定偏移（本环境 0x16e0 字节）即可写到这个指针。
- **伪造结构**：`tcache_perthread_struct` 布局为 `counts[64]`（uint16，偏移 0x0）与 `entries[64]`（chunk 指针，偏移 0x80）。把 TLS 的 tcache 指针改成堆上可控块的地址后，分配器的 tcache 逻辑只认这个结构：`counts[0]=1` 表示 0x20 大小类有 1 个可用块，`entries[0]=任意地址`，则下一次 `malloc(0x10)` 直接返回该地址。
- **为什么绕过 safe-linking**：safe-linking 只加密空闲块 user data 首字段里存的 next；`tcache_perthread_struct.entries[]` 本身保存原始指针，不需要解密。把 counts 设为 1，只取一次，避免第二次取块时把目标地址处的值当加密 next 解码而崩溃。
- **自己改自己**：把某个大小类的 entries 设为 `fake_struct - 0x10`，下一次该 size 的分配会返回 `fake_struct-0x10`；程序写 `pkt->sz`（8 字节）到 user、payload 从 user+8 开始，因此新 payload 正好落在 `fake_struct` 上，可用一次分配重写整个伪造 tcache 结构，换新的 counts/entries，继续分配任意地址。
- **利用方向**：把 entries 指向“largebin 大块 - 0x10”等位置，让返回块的 sz/data 覆盖该大块头部的 fd/bk，打印即可读出 libc 指针（本环境偏移 `libc+0x21a260`）；也可把 entries 指向 libc 中的全局指针（如 `stderr` 变量），分配后写入即改写该全局指针。
- **前提与代价**：需要先知道堆地址（用来放伪造结构和算 entries 目标）；mmap 块到 TLS 指针的偏移与 libc/堆布局/分配序列相关，需按环境实测（本环境 0x16e0）；伪造结构的 counts/entries 必须与后续分配顺序严格对应。

## 触发条件

- glibc 2.35（有 tcache，counts 为 uint16；示例环境）；目标程序能申请超过 mmap_threshold 的大小，且对该 mmap 块写数据时可溢出（如 `gets` 无长度限制）。
- 已知堆地址（先通过堆泄露得到）与到 TLS tcache 指针的溢出偏移。
- 目标分配需“一次性”：counts 只给 1，entries 直接写目标原始地址（safe-linking 不作用于 entries 数组本身）。
- mmap 地址与 libc/TLS 的相对位置需稳定（默认 mmap 行为，未开启随机化相关削弱）。

## 利用步骤

1. 先用其他手段泄露堆地址；选出堆上可控块作为伪造 `tcache_perthread_struct` 的位置（本环境 `heapbase+0x2f0`）。
2. 在堆上布置伪造结构：counts 只把要用的 size class 置 1，entries 填目标地址（如 `heapbase+0x580` 用于泄 libc、`fake_struct-0x10` 用于回头重写结构本身）。
3. 申请一个略大于 mmap_threshold 的块（本环境 0x22000），用溢出在“块尾 + 0x16e0”处写入伪造结构地址，覆盖 TLS 的 tcache 指针。
4. 之后按 size class 分配：`malloc(0x10)` 拿到 entries[0] 指向的地址，读出其中的 libc 指针（largebin/arena 指针）；再 `malloc(0x28)`（命中 entries[1]=fake_struct-0x10）重写伪造结构，换成新的 counts/entries 继续任意分配/改写全局指针。
5. 把新 entries 指向要改写的目标（如 `stderr` 全局变量、IO 结构或返回导向数据），分配并写入，进入后续控制流劫持。

## PoC

```python
# 原文核心片段（do(sz, data) 为菜单：发 size，然后 gets 读 data）
fake_tcache_struct = heapbase + 0x2f0
tcache_struct = flat({
    0x00: p16(1) * 2 + p16(0) * 62,          # counts: 大小类 0x20/0x30 各 1 个
    0x80: pack(heapbase + 0x580)             # entries[0] → largebin 大块 -0x10（泄 libc）
          + p64(fake_tcache_struct - 0x10)    # entries[1] → 指向结构自身，供回头重写
          + pack(0) * 62,
})
do(0x2a8, pack(2) + tcache_struct)           # 在堆上放置伪造 tcache 结构
do(0x22000,                                  # > mp_.mmap_threshold，走 mmap
   b"a" * (0x22000 + 0x16e0) + pack(fake_tcache_struct))  # 溢出改 TLS tcache 指针

# 之后：
# do(0x10, b"\x01...")  → malloc 返回 largebin 大块-0x10，打印读出 libc 指针
# do(0x28, cyclic(8) + tcache_struct2) → 返回 fake_struct-0x10，payload 重写 fake_struct
```

原文在 gdb 中确认了 mmap 区紧邻 libc、tcache 指针被改到 `heapbase+0x2f0` 后 `tcache 0x…02f0` 的 counts/entries 生效、0x30 链指向结构自身可二次改写。PoC 为原文 exp 整理，未复跑，偏移（0x16e0、0x2a8、0x580）依赖具体环境。

## 变体与关联

- **与传统 tcache_perthread_struct 劫持的区别**：常见做法是先有 UAF/poisoning（需 free 或已释放块 fd 改写，受 safe-linking 约束）才能让 malloc 返回该结构；本卡在无 free 场景用 mmap 大块溢出直接改 TLS 指针，绕开了对空闲块的依赖。
- **与 latest-chunk-only 卡的区别**：`binary-pwn-heap-latest-chunk-only-tcache-perthread-setcontext-orw` 使用 tcache poisoning 返回管理结构；本卡不需要任何 free/poisoning。
- **与 2.43 结构劫持卡的区别**：`binary-pwn-heap-glibc243-tcache-perthread-struct-hijack` 描述 2.42+ 的 76 槽布局与 entries 偏移 0x98；本卡为 2.35 的 64 槽布局（entries 偏移 0x80）。
- **变体**：伪造结构可放在堆上任意可控块；entries 目标可以是 libc 全局（`stderr`、`_IO_list_all`）、largebin/unsorted 块附近（泄 libc）或栈地址；若 mmap 位置随 ASLR 变化，可多次尝试或改用先泄露 libc 后的绝对偏移。
- **边界**：mmap_threshold 可被 `mallopt`/环境调整；程序若限制 size 上限或用 read 定长则没有跨界溢出；2.35 之外版本 TLS 偏移与 counts 宽度需重新核对。

## 检测与防御

- **加固**：对超过 mmap_threshold 的分配同样做边界检测；限制单次输入长度（用 `read` 定长代替 `gets`）；开启 `MALLOC_CHECK_`/glibc 硬化与指针验证（如 `--enable-hardened` 相关选项）；
- **检测**：出现超大 mmap 映射、紧随其后的越界写、`tcache_perthread_struct` 指针指向堆上非初始位置（初始应指向堆起始处的管理块）、entries 中出现 libc/全局地址、counts 与实际空闲链不符。
- **缓解**：audit tcache 指针完整性（如 glibc 后续版本的 safe-linking 扩展与 tcache key）、限制 mmap 阈值或强制 brk 分配、进程级 CFI 与堆元数据校验。
