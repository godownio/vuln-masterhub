---
id: binary-pwn-heap-uaf-largebin-header-barrier-description-leak-top-freehook
title: 0x18 元数据头隔离的 UAF largebin 菜单题全链：largebin 链写泄堆 → 伪造 largebin 块 unlink 泄 libc → fastbin 改 top 打 free_hook
type: scenario
domain: binary
path: binary/pwn/heap
technique: uaf-largebin-header-barrier-description-leak-top-freehook
tags:
- pwn
- heap
- largebin
- uaf
- fastbin
- top-chunk
- free-hook
- glibc223
- leak
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1254
  verified_at: '2026-12-14T14:38:50+08:00'
  notes: 已对照原文核对：0x18 头隔离布局、free 后指针不清空的 UAF edit、largebin 链写泄堆（HEAP=desc-0x7e0）、伪造 largebin 块 unlink 泄 libc（-0x3c4be8）、fastbin 改 top 到 free_hook 上方后写 one_gadget 的步骤与原文 exp 一致；未本机重放。
url: /docs/binary/pwn/heap/binary-pwn-heap-uaf-largebin-header-barrier-description-leak-top-freehook/
draft: false
kb_aliases:
- 0x18 头隔离堆题
- largebin 写 description 泄堆
- 伪造 largebin 块 unlink 泄 libc
- fastbin 改 top 到 free_hook
- largebin 菜单题全链
- UAF edit 索引未清空
---

## 一句话结论

当菜单堆题每次 malloc 在用户数据前加 0x18 元数据头（color/value/num 等），导致无法直接改 chunk 的 fd/bk，但存在「free 后下标/指针不清空」的 UAF edit 时，可按三段链打通：① 释放两个 large chunk 后再做大块 malloc 触发 bin 排序，largebin 的 `fd_nextsize`/`bk_nextsize` 链接把堆地址写进已释放块的 description，show 泄堆；② 用 UAF 在堆上伪造两个 largebin 块（size/fd/bk/fd_nextsize/bk_nextsize）并改相邻 size 触发取出/unlink，得到跨越下一块的大范围写，覆盖其 size 后 malloc 把 main_arena 指针写进 fd 泄 libc；③ 用 UAF 做 fastbin attack，把 `main_arena` 的 top 改成 `__free_hook` 上方地址，连续 malloc 切到 `__free_hook` 写 one_gadget，free 含 `/bin/sh` 的块 getshell。

## 原理

- **0x18 头隔离**：结构为 `{color, value, num, index, content}`，输入从 +0x18 开始写；小 chunk 的 fd/bk 恰好落在不可写的头部区域，所以不能像常规 UAF 题那样直接改已释放块的 fd/bk，需要借 bin 操作间接写。
- **泄堆**：free 两个 large chunk 与一个小块后，再申请一个大块会触发 unsorted bin 排序/切分，largebin 在把块链入 `fd_nextsize`/`bk_nextsize` 时会把堆指针写进已释放块的用户数据区（description）；此时 show 仍能按旧下标读到该块，description 里就是堆地址（原文 `HEAP = u64(desc) - 0x7e0`）。
- **伪造 largebin 块泄 libc**：用 UAF edit 在可控区域伪造两个 largebin fake chunk，填好 size、fd/bk、fd_nextsize/bk_nextsize，并改写相邻真实块的 size，让下一次申请从 largebin 取出 fake chunk；取出过程完成 unlink 并返回该 fake chunk，攻击者获得一个覆盖后续 chunk 的大块写。把下一块的 size 覆盖成 `0xdeadbeefdeadbeef`（去掉 NUL 截断）后申请 0x60 块，glibc 会把 main_arena 相关指针写进该块的 fd，show 读出后减去固定偏移得 libc 基址。
- **fastbin 改 top**：把某个块做成 0x60 大小并释放，UAF 改写其 fd 指向 `main_arena` 内伪造的 0x60 块（`libc+0x3c4b50` 附近），两次 malloc 取出该 fake chunk，向其中写入新的 top 指针（`__free_hook` 上方地址）；后续 malloc 从新 top 切割，逐步覆盖 `__free_hook` 为 one_gadget，free 一个内容为 `/bin/sh` 的块即触发 `system("/bin/sh")`。
- **为什么成立**：0x18 头只阻止直接写 fd/bk，不阻止「大块 malloc 触发 bin 链写」「伪造块 unlink 获得越界写」「fastbin 取出 arena 内 fake chunk」这三类间接写；每一步只依赖 UAF 与堆布局。

## 触发条件

- 菜单堆题：add/free/edit/show，add 在用户数据前固定加 0x18 元数据头。
- free 后全局数组/下标不清空（可 edit 已释放块），即 UAF 写。
- 能申请 large chunk（> 0x400）且 glibc 2.23（无 tcache，fastbin/top 改址可用；原文 one_gadget 偏移对应 2.23）。
- 有 show 能读取已释放块 description，或等价的泄露通道。

## 利用步骤

1. 布局：申请若干小块 + 两个 large chunk（0x3f0/0x3e0 级）与 guard 块，保证 free 后不合并。
2. 泄堆：free 两个 large chunk 和一个小块，申请 0x400 级大块触发 bin 排序；show 已释放的 large chunk，从 description 读出堆指针并减去固定偏移得 HEAP。
3. 伪造 largebin：按 HEAP 计算目标/块地址，用 UAF edit 布置 fake chunk1（size 0x411，fd/bk/fd_nextsize/bk_nextsize）与 fake chunk2（size 0x421），改写相邻 size 使其能被取出。
4. 触发 unlink：申请 0x3f0 级块，取出 fake chunk 并得到跨块写；覆盖下一块 size 为无 0 截断值，申请 0x60 块把 main_arena 指针写入 fd，show 泄 libc。
5. 改 top：做 0x60 块并 free，UAF 改 fd 指向 main_arena 内 fake chunk；两次 malloc 取出后写入新 top（free_hook 上方）。
6. 连续 malloc 切割到 `__free_hook`，写入 one_gadget；free 内容为 `/bin/sh` 的块触发。

## PoC

原文 exp 的关键骨架（完整脚本见原文，未在本机重放）：

```text
add(0x60)*7; add(0x3f0)#7; add(0x30); add(0x3e0)#9; add(0x30); add(0x3f0)#b; add(0x30)
free(9); free(0xb); free(0); add(0x400)          # 触发 bin 排序
show(0xb) -> HEAP = u64(description) - 0x7e0      # 泄堆

# 伪造 fake chunk1(0x130)/fake chunk2(0x1b0)，改写 #7 的 size
edit(0xb, p64(chunk1_addr)); edit(1, p64(0)+p64(chunk1_addr))
edit(3, fake_chunk2); edit(2, fake_chunk1)
edit(7, b'7'*0x198 + p64(0x410) + p64(0x411))
free(6); free(3)
add(0x3f0, b'3'*0x30 + p64(0xdeadbeefdeadbeef))   # 取出 fake chunk + 越界写
add(0x60); show(3) -> LIBC = leak - 0x3c4be8       # 泄 libc

# fastbin 改 main_arena->top 到 free_hook 上方，malloc 切到 free_hook
# 写入 one_gadget 后 free 含 /bin/sh 的块
```

偏移（0x7e0/0x3c4be8/0x3c4b50/0x4526a）对应原文目标 libc 2.23，换环境需重新校准。

## 变体与关联

- 变体：若没有 show，可把堆地址写进可控的结构体字段再用其它输出点读取；若目标 glibc ≥ 2.31，需按 [[binary-pwn-heap-largebin-attack-version-diff-smaller-insert-bypass]] 的分支/检查调整伪造方式。
- 关联：largebin attack 的机制与版本差异 [[binary-pwn-heap-largebin-attack-version-diff-smaller-insert-bypass]]、[[binary-pwn-heap-largebin-attack-glibc231-middle-insert-checks]]；House of Storm（unsorted+largebin 伪造任意地址块）[[binary-pwn-heap-house-of-storm-unsorted-largebin-fake-chunk]]；fastbin dup 改 main_arena top 到 free_hook 的同类手法 [[binary-pwn-heap-glibc223-top-relocate-freehook-system]]。
- 边界：无法申请 large chunk；free 时发生合并；edit 长度不足以跨块；glibc 版本/偏移不匹配。

## 检测与防御

- 检测：堆块 size 被改成 `0xdeadbeef...` 等异常值；largebin 的 fd_nextsize/bk_nextsize 指向堆内非 bin 区域；main_arena 的 top 指针被改到 free_hook 附近；free_hook 被写入 libc 代码地址。
- 防御：从根上消除 UAF（free 后清空指针与下标）；启用 glibc 的 tcache/safe-linking 与 largebin 一致性检查；监控堆元数据完整性。
