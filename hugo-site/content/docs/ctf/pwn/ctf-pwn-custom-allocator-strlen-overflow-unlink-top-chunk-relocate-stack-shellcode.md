---
id: ctf-pwn-custom-allocator-strlen-overflow-unlink-top-chunk-relocate-stack-shellcode
title: 自定义 malloc（类 ptmalloc 无 tcache/fastbin）的 memo 堆题：0x28 无 NUL 数据 strlen 溢出 → 伪造 prev_size/size 触发 unlink 得受限任意写 → 改 top_chunk 指针到 0x604038（借 0x604040 处值过 size 检查）→ 三连 Alloc 拿到 top_chunk 内存再指向栈 → 写返回地址跳堆 shellcode
type: scenario
domain: ctf
path: ctf/pwn
technique: custom-allocator-strlen-overflow-unlink-top-chunk-relocate-stack-shellcode
tags:
- ctf
- pwn
- heap
- strlen-overflow
- unlink
- top-chunk
- custom-allocator
- stack-shellcode
- no-nx
- amd64
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:03:03+08:00'
  notes: 已对照原文用户空间阶段核对：strlen 越界 read、unlink 布局（size 0x31→0x30、prev_size 0x50）、top_chunk 0x604098→0x604038、三连 Alloc 与 0x10c8 syscall 均与原文一致；完整 exp 原文仅给出处链接，未复现
url: /docs/ctf/pwn/ctf-pwn-custom-allocator-strlen-overflow-unlink-top-chunk-relocate-stack-shellcode/
draft: false
kb_aliases:
- strlen 越界 read 堆溢出
- 无 tcache 无 fastbin 的 unlink
- top_chunk 指针改到自身
- malloc 到 top_chunk 所在内存
- top_chunk 指向栈
- 0x604038 绕过大小检查
- memo 堆题
---

## 一句话结论

一个由自写“内核”运行、无 ASLR/无 NX 的 64 位 memo 堆题：Edit 用 `read(0, memo[id].data, strlen(memo[id].data))`，往 0x28 字节块里填满非 NUL 数据后 strlen 会越过块边界，从而溢出到下一块；分配器是类 ptmalloc 但**没有 tcache 和 fastbin**，于是伪造 chunk 的 prev_size（0x50）并把下一块 size 从 0x31 改成 0x30（清 prev_in_use），Delete 后一块触发 unlink，使 `*ptr` 变成 `ptr-0x18` 得到“长度受限”的任意写；写不到栈（0x7fffffffxx 比堆地址 0x606000 长）时，改 top_chunk 指针（0x604098）指向 0x604038（0x604040 处的值能在 malloc 时过大小检查）→ 连续 Alloc 3 次让 malloc 返回 top_chunk 自身所在内存 → 再次伪造 top_chunk 指向栈 → 再 Alloc 拿到栈内存 → 改写返回地址，跳到堆上 shellcode。

## 原理

- **程序形态**：64 位静态链接 ELF（amd64），菜单 1 Alloc / 2 Edit / 3 Delete / 0 Exit；Alloc 在堆上添加内存块（最多 0x28 字节数据），Edit 改写内容，Delete 释放。checksec 显示 No RELRO、No canary、No PIE（0x400000）、NX enabled，但执行它的“内核”（kernel.bin）禁用了针对可执行文件的所有现代保护：**既没有 ASLR，也没有 NX（所有节可执行）**——原文指出 checksec 在这里没什么用处。
- **漏洞（老洞）**：Edit 的实现是

  ```c
  read(0, memo[id].data, strlen(memo[id].data));
  ```

  如果该内存块恰好有 0x28 字节的非空数据（没有 NUL 结尾），`strlen` 会越界读到下一块的内容，`read` 也就越界写下一块。
- **分配器**：malloc/free 机制与 ptmalloc 非常相似，但**少了 tcache 和 fastbin**。
- **unlink 布局**（原文示意）：

  ```text
  |              |     0x31     |          <- 块 B
  (*ptr) -> |              |     0x51     | <- fake chunk size
            |  ptr - 0x18  |  ptr - 0x10  |
            |-----------------------------|
            |              |     0x31     |
            |   BBBBBBBB   |   BBBBBBBB   |
  forge prev size -> |     0x50     |     0x30     | <- overflow, clear prev_in_use bit
            |   CCCCCCCC   |   CCCCCCCC   |
  ```

  编辑块 B 时堆溢出，把下一块 C 的大小从 0x31 改为 0x30，并提供正确的 prev_size（0x50）；Delete（释放）块 C 时，释放的内存与前面的伪造块合并，从而调用 unlink——**原先指向堆的 `*ptr` 现在指向 `ptr-0x18`**。
- **长度受限的任意写**：unlink 后几乎可执行任意写，但 Edit 写入的长度仍是 `strlen(*ptr)`（即“只能写入同一个长度的数据”），所以无法直接改栈上的数据（栈地址 0x7fffffffxx 比堆地址 0x606000 “更长”）。原文的解法：
  1. 修改位于 0x604098 处的 top_chunk 指针，让它指向 0x604038；
  2. 选 0x604038 的原因：0x604040 处还存储了某些值，可以在 malloc 运行期间绕过大小检查；
  3. 使用 Alloc 向栈方向申请 3 次内存，第 3 个内存块会通过 malloc 分配到堆中 top_chunk 本身所处的内存；然后再次伪造 top_chunk 并让它指向堆栈地址；
  4. 再次 Alloc 让 malloc 在（堆上这些）内存中返回、从而伪造返回地址；
  5. 用准备好的 shellcode 控制 rip，让它指向堆读取更多 shellcode 并执行。
- **阶段目标（getflag syscall）**：kernel.bin 里有一个特殊系统调用 0x10c8：`mmap_user(0, 0x1000, PROT_WRITE)` → `copy_to_user(addr, flag, sizeof(flag))` → `mprotect_user(addr, 0x1000, PROT_NONE)` → 返回 addr。拿到代码执行后调用 0x10c8，再用 mprotect 把该页改成可读（6）并 write 出来即可。

## 触发条件

- 存在 Alloc/Edit/Delete 的 memo 菜单；Edit 用 `strlen` 作为 `read` 长度（数据无 NUL 时越界）。
- 分配器为自写（类 ptmalloc，无 tcache/fastbin），分配/释放序列与数据可控。
- 二进制无 PIE（固定 0x604xxx 堆全局数据、0x400000 基址），无 NX/ASLR（内核侧禁用）。

## 利用步骤

1. 填满 0x28 字节非 NUL 数据触发 Edit 的 strlen 越界，改下一块 C 的 size（0x31→0x30）与 prev_size（0x50），并在块内布置 fake chunk（fd/bk 为 ptr-0x18 / ptr-0x10）。
2. Delete 块 C 触发 unlink，`*ptr` 变为 ptr-0x18，获得受限长度的任意写。
3. 把 top_chunk 指针（0x604098）指向 0x604038（0x604040 处的值用于过 malloc 的大小检查）。
4. Alloc 3 次：第 3 次 malloc 返回 top_chunk 自身所在内存。
5. 在该内存里伪造 top_chunk 指向栈地址，再 Alloc 一次拿到栈内存。
6. 写返回地址指向堆 payload；shellcode 调 `syscall 0x10c8` 拿 flag 页地址，`mprotect(addr, 0x1000, 6)` 后 `write(1, addr, …)`。
7. （原文提到：比赛期间的 exp1 更复杂——当时没注意 NX 也被禁用，用 ROP mmap 了新页放 shellcode。）

## PoC

```python
# 原文给出的取 flag 的 shellcode 片段（pwntools）
shellcode = asm('''
        mov rax, 0x10c8
        syscall
        mov rbp, rax
''' + shellcraft.mprotect('rbp', 0x1000, 6) + shellcraft.write(1, 'rbp', 60))
```

说明：原文只描述了堆利用步骤（0x604098→0x604038 的 top_chunk 改指针链），没有在文中给出这段堆链的 exp 代码（完整脚本见原文链接，已记在 staging notes）；以上步骤为按原文叙述整理，未在本机复现。

## 变体与关联

- [[ctf-pwn-kvm-abi-pfree-len-ignored-dangling-mmu-table-forge-kernel-overwrite]]：同一题的内核阶段（pfree 长度语义不一致 → 伪造 MMU 表 → 覆写内核）。
- [[ctf-pwn-kvm-mmu-phys-offset-libc-adjacent-leak-argv-rop-mprotect-stack-shellcode]]：同一题的模拟器逃逸阶段（MMU 表物理记录为相邻 libc 的 mmap 页偏移）。
- [[ctf-pwn-seccomp-arg0-low-byte-lt7-allow-all-open-getdents-ls-shellcode]]：同一题的 seccomp 逻辑漏洞与 ls shellcode。
- [[ctf-pwn-mimic-note-offbynull-unlink-bss-rop-ret2dlresolve-blind-brute]]：同为 unlink 任意写的 CTF 堆题（off-by-null，glibc 双向链表检查下用 fake chunk 写 BSS 后栈迁移）。
- [[ctf-pwn-heap-overflow-top-chunk-relocate-tcachebin-malloc-hook-onegadget]]：另一条 top chunk 路线（耗 top 前移后打 tcache_bin/__malloc_hook），与本卡“改 top_chunk 指针指向自身再挪到栈”不同。
- 变体：没有 tcache/fastbin 的自写分配器意味着经典 unlink 不需要绕过 glibc 的 safe-unlink 检查；受限写长度→用 top_chunk 指针构造 malloc 到任意（含栈）地址。

## 检测与防御

- 出题/加固：Edit 应使用固定长度 `read(0, data, 0x28)`（不要用 `strlen` 当长度）；给块数据强制 NUL 结尾；分配器 unlink 前校验 fd/bk 双向链表一致性；开启 ASLR/NX/PIE。
- 分析：关注 top_chunk 指针被改的迹象（指针值不在堆区）、`strlen` 参与 `read` 长度的代码模式。
