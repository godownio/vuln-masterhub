---
id: binary-pwn-heap-mainarena-fake-fastbin-topchunk-malloc-hook
title: fastbin fd 指入 main_arena 伪造 0x61 块，改写 arena->top 让下一次 malloc 落到 __malloc_hook
type: scenario
domain: binary
path: binary/pwn/heap
technique: fastbin-mainarena-fake-chunk-top-hijack-malloc-hook
tags:
- pwn
- heap
- fastbin
- main_arena
- top-chunk
- malloc-hook
- glibc
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-22'
verification:
  verified_by: verifier-V999
  verified_at: '2026-11-22T00:15:35+08:00'
  notes: 已对照原文核对：leak main_arena+88(leak-0x3C4B78)、edit(1,p64(0)*3+p64(0x51)+p64(0x61)) 造 0x61、free(3) 后 edit(2,...+p64(leak-0x40)) 把 fastbin fd 指向 main_arena+24、new(0x50)*2 后 edit(4,...+p64(leak-0x78)) 把 arena->top 改为 __memalign_hook(main_arena-0x20)、new(1)/edit(5,'a'*8) 在 __malloc_hook 写入 0x6161616161616161 均与原文 exp 及 pwndbg 输出一致。注意：原文明确未完成 one_gadget 收尾（"填入 one_gadget 过程实在有点玄学"），仅验证到任意写 __malloc_hook，卡内已如实标注，最终代码执行属标准后续步骤、未在原文复现；原文未显式写 glibc 版本，卡内 2.23 推断基于偏移 0x3C4B78 且未设 affected_versions；无图片。dedup：unlink 段与 fastbin malloc_hook-0x23 段分别由既有 verified 卡覆盖（同链），本卡与其余堆卡 verdict=related 非同链。未执行 exp。
url: /docs/binary/pwn/heap/binary-pwn-heap-mainarena-fake-fastbin-topchunk-malloc-hook/
draft: false
kb_aliases:
- 怪套路 fastbin
- main_arena 修改 top_chunk
- fastbin 伪造 main_arena 块
- arena top 劫持 malloc_hook
- fastbin arbitrary alloc main_arena
---

## 一句话结论

当堆溢出可控但 malloc 的 size 被限制在 ≤0x60、无法直接构造 `malloc_hook-0x23` 的 fastbin 链时，可以把已释放 fastbin 块的 fd 改成 `main_arena+24` 之类的位置——那里的 `fd+8` 恰好是 `main_arena` 的 fastbins 数组槽位、可预先造出合法的 0x61 大小值——让 malloc 从 `main_arena` 内部"分配"出块；随后借这块的可写范围覆盖 `main_arena` 里的 `top` 指针到 `__malloc_hook` 附近，下一次 malloc 返回与 `__malloc_hook` 重叠的块，写入 one_gadget/目标地址即可在后续 malloc 时劫持控制流。

## 原理

- fastbin 分配只校验：从对应 bin 取头块 `victim`，检查 `victim->size & ~7` 是否等于该 bin 的 chunk 大小（如 0x60 bin 要求 0x61 掩码后为 0x60），然后 `malloc` 返回 `victim` 的 user data。fd 完全由攻击者控制（UAF/溢出改 fd），因此 fd 指向任意"看起来像该大小块"的地址都能被分配。
- 常规 Arbitrary Alloc 指向 `__malloc_hook-0x23`：该地址 +8 处有字节 `0x7f`，与 0x60 块 size 掩码后匹配，malloc 返回 `__malloc_hook-0x13`，写 0x13 字节填充后即可覆盖 `__malloc_hook`。
- 当程序限制 `malloc` 参数 ≤0x60 且无法方便地把 fd 指到 `__malloc_hook` 附近时：`main_arena` 结构内有大量可控/可预测的小整数。`main_arena+24` 被当作 fastbin 块时，其 `+8`（`main_arena+32`，即 fastbinsY 数组中的槽位）可以被前面的溢出/分配写成 `0x61`，从而通过 fastbin 大小校验。
- 分配返回的块 user data 落在 `main_arena+32` 附近，可覆盖 arena 的 `top` 指针（`main_arena+80`/`+88` 附近，随 libc 版本）。把 `top` 改成 `__malloc_hook-0x10` 之类地址（原文改成 `__memalign_hook` 所在地址），下一次 malloc 从该"top"切块，返回的 user data 与 `__malloc_hook` 重叠；程序向该块写入数据即覆盖 `__malloc_hook`。
- 关键约束：改完后 `top` 不能为 0/非法，且新 top 之后的 size 字段要能通过 malloc 的 top 切分检查（原文提醒"topchunk 千万别是 0，注意偏移"）。
- 版本：该手法依赖 `main_arena`/`__malloc_hook` 布局，原文环境为带 `__malloc_hook` 的 glibc（PoC 中 `main_arena+88` 偏移 0x3C4B78，即 glibc 2.23 时代）；glibc 2.34+ 已移除 malloc hooks，此路不通。

## 触发条件

- CTF/授权环境中的堆题：存在堆溢出或 UAF，能改写已释放 fastbin 块的 fd；可分配但 `malloc` 大小上限 ≤0x60（否则直接用 `malloc_hook-0x23`）。
- 需要 libc 泄漏（原文用释放 0x80 chunk 进 unsorted bin，读 fd 得到 `main_arena+88`）。
- 目标 glibc 仍有 `__malloc_hook`（<=2.33）且攻击者可触发后续 malloc。
- 仅用于授权测试/CTF。

## 利用步骤

1. 泄漏 libc：`new(0x80)` 后 `free`，再 `new(0x80)` 读回 fd，得到 `main_arena+88`，算出 libc base。
2. 用溢出把相邻 fastbin 块/大小域摆好：如 `edit(1, p64(0)*3 + p64(0x51) + p64(0x61))`，在后续块头造出 0x51、0x61 等可被 fastbin 校验的大小。
3. 释放一个 0x60 块后改写其 fd 指向 `main_arena` 内的位置（原文 `leak-0x40`，即 `main_arena+24`），并保证该位置 `+8` 的 qword 为 `0x61`（可通过前一步或 main_arena 内已有槽位实现）。
4. 连续 `new(0x50)` 消费 fastbin：第一次取正常块，第二次 malloc 从 `main_arena+24` 处"分配"，返回块覆盖 `main_arena` 字段；`edit` 该块写入 `p64(0)*6 + p64(<目标 top 地址>)`，把 `main_arena` 的 `top` 改成 `__malloc_hook` 附近地址。
5. `new(1)` 让 malloc 从伪造 top 切块，返回 user data 覆盖 `__malloc_hook`；`edit` 写入 one_gadget/目标函数地址。
6. 触发任意后续 malloc（如再 `new` 一次）跳到 one_gadget 拿 shell；原文由于 one_gadget 环境约束止步于写入 `__malloc_hook`，需按本地 libc 选择合适 gadgets。

## PoC

原文关键片段（glibc 2.23，偏移随版本变化）：

```python
new(0x80); new(1); free(0); new(0x80); show(0)
leak = u64(p.recvuntil('\n')[:-1].ljust(8, '\x00'))
base = leak - 0x3C4B78
new(0x40); free(2)
edit(1, p64(0)*3 + p64(0x51) + p64(0x61))
new(0x40); new(0x50); free(3)
edit(2, p64(0)*9 + p64(0x61) + p64(leak-0x40))   # fastbin fd -> main_arena+24
new(0x50); new(0x50)
edit(4, p64(0)*6 + p64(leak-0x78))               # 覆盖 arena->top 指向 __memalign_hook
new(1)
edit(5, 'a'*8)                                   # 覆盖 __malloc_hook
```

调试可见 `fastbins 0x60: ... -> main_arena+24`、`arena top = __memalign_hook`、`__malloc_hook: 'aaaaaaaa'`。

## 变体与关联

- 常规 fastbin Arbitrary Alloc：fd 指向 `__malloc_hook-0x23`（`0x7f` 作合法 size），对应本路径既有卡。
- 若 top chunk 原本可控且可改 size，可用 house of force 直接切到 `__malloc_hook`；本卡是用 fastbin 分配先拿到 arena 写权限再改 top，属于绕开 malloc 大小限制的变体。
- 获得 arena 写权限后的其它目标：改 `main_arena` 的 bin 指针操纵后续分配、改 `_IO_list_all` 等（视 glibc 版本）。

## 检测与防御

- CTF 场景下该卡是攻击手法记录；现实防御依赖堆实现强化：升级 glibc 至移除 malloc hooks 的版本、启用 tcache/fastbin 加固、使用 hardened allocator（Scudo/Hardened Malloc），以及对堆溢出的常规防护（ASLR/PIE、边界检查）。
