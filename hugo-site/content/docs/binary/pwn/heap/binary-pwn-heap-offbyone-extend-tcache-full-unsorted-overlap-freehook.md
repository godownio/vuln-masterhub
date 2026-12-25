---
id: binary-pwn-heap-offbyone-extend-tcache-full-unsorted-overlap-freehook
title: off-by-one 改相邻 chunk size + 填满 tcache 迫使 free 入 unsorted：切割重叠泄露 main_arena 后打 __free_hook
type: scenario
domain: binary
path: binary/pwn/heap
technique: offbyone-size-extend-tcache-full-unsorted-overlap-freehook
tags:
- pwn
- heap
- glibc231
- off-by-one
- tcache
- unsorted-bin
- chunk-overlap
- free-hook
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1107
  verified_at: '2026-12-13T02:52:15+08:00'
  notes: 已对照原文与图01-12核对：glibc2.31菜单堆、add 0x28-0xb0/32块、delete清指针无UAF、update for(i=0;i<=size;++i)多写1字节、show 可打印；exp 先 add 0x98 7块 free 填满 tcache[0xa0]，再 add 0x48 7块、edit(0,0x48个a+0xa1) 将 chunk1 size 0x51->0xa1、free(1) 因 tcache 满入 unsorted、add 切出重叠、show 泄露 main_arena、offset 0x1ecbe0=2018272 与原文一致、entries[2]==entries[7] 重叠、free_hook->system 与图11/12一致；已修正步骤2中“从 tcache 取回”的描述（tcache[0x50] 为空从 top 分配）；未本机复跑
url: /docs/binary/pwn/heap/binary-pwn-heap-offbyone-extend-tcache-full-unsorted-overlap-freehook/
draft: false
kb_aliases:
- tcache 填满后 free 进 unsorted
- off-by-one size 扩大 chunk
- 切割 unsorted 造重叠指针
- 未释放 chunk 残留 unsorted fd 泄露
- free_hook 菜单堆
---

## 一句话结论

菜单堆题中 `update` 的循环写成 `for (i = 0; i <= size; ++i) read(..., buf+i, 1)`，可多写 1 字节覆盖下一 chunk 的 size 低字节（如 0x51→0xa1，把相邻块“扩大”）；先 free 满同尺寸的 7 个 tcache 块（保证后续同尺寸 free 落入 unsorted bin），再 free 被扩大块并 `malloc(0x48)` 切割，使原相邻块在仍被引用（PREV_INUSE=1）时残留 unsorted bin 的 fd/bk 指针——`show` 即可泄露 main_arena；再次申请同一地址得到与原指针重叠的新块，配合 free 形成类 UAF，最终改 `__free_hook` 为 `system` 并 free 含 `/bin/sh` 的块拿 shell。

## 原理

- **off-by-one 来源**：`for (i = 0; i <= sizes[idx]; ++i)` 比申请长度多迭代一次，最后 1 字节写到用户区末尾——恰好是下一 chunk 的 `size` 字段最低字节。若下一块原 size 为 0x51，写入 0xa1（低字节替换且保持 PREV_INUSE=1），堆管理器就把它视为 0xa0 的块。
- **为什么要先填满 tcache**：glibc ≥2.26 的 free 优先进入同尺寸 tcache，tcache 未满时被扩大的块不会进入 unsorted bin，后续无法得到 unsorted 指针。先申请并 free 7 个同尺寸（如 0x98）块填满 tcache[0xa0]，再 free 被扩大的块，就会走 unsorted bin。
- **切割制造重叠**：被扩大块 head 的 size=0xa1，free 后作为 0xa0 的 unsorted 块；`malloc(0x48)` 从它切割出 0x50 的块返回，剩余部分仍在 unsorted。原相邻块（chunk2）处于“被扩大块”的覆盖范围内：它自己没被 free，`PREV_INUSE` 仍为 1，但其用户区/头部被 unsorted 的 fd/bk 或切割布局覆写——这正是可利用点。
- **泄露**：`show` 打印 chunk2 时，其内容里残留 unsorted bin 的 `fd/bk`（指向 `main_arena+96` 附近），得到 libc 基址。
- **重叠指针**：再次 `malloc(0x48)` 从 unsorted 剩余部分分配，返回地址恰好与仍被 entries[2] 引用的 chunk2 相同（或与其重叠），形成两个条目指向同一块；free 其中一个后通过另一个 edit，就相当于 UAF。
- **结束链**：`edit` 重叠块把 tcache fd 改为 `__free_hook`，两次 add 分别写入 `/bin/sh` 与 `system`，free 前者触发 `system("/bin/sh")`。
- **版本边界**：tcache 机制要求 glibc ≥ 2.26；`__free_hook` 在 glibc 2.34 起被移除，需换 `__malloc_hook`/FSOP 等目标。示例环境为 glibc 2.31。

## 触发条件

- 菜单堆程序：`add` 申请大小受控，`delete` 清空指针（无直接 UAF），`edit` 存在“size+1”类多写 1 字节，`show` 可打印块内容。
- glibc 2.26–2.33（tcache 与 `__free_hook` 均存在）；tcache 尺寸上限内。
- 能连续分配/释放同尺寸块以填满 tcache（通常 7 个）。
- 目标块相邻布局可控（申请顺序决定相邻关系）。

## 利用步骤

1. 申请 7 个同尺寸（如 0x98）块并全部 free，填满 tcache 对应 bin。
2. 申请 7 个 0x48 块（chunk 大小 0x50，此时 tcache[0x50] 为空，从 top 分配），使 0 号块与 1 号块相邻；对 0 号 edit，用 `0x48` 字节填充后第 0x49 字节写 `0xa1`，把 1 号块 size 改为 0xa0。
3. free(1)：因 tcache[0xa0] 已满，进入 unsorted bin。
4. `add(0x48)` 从 unsorted 切出 0x50 块（返回原 1 号头）；`show` 读取原 2 号块位置，从残留的 unsorted `fd/bk` 计算 libc 基址。
5. 再 `add(0x48)` 从 unsorted 剩余部分取块，得到与 entries[2] 指向同一地址的重叠条目（如 entries[7]）。
6. free(1)/free(2) 后 edit(7) 写 `__free_hook` 地址；add 两次分别写入 `"/bin/sh"` 与 `system`。
7. free 含 `/bin/sh` 的块，触发 `system("/bin/sh")`。

## PoC

```python
for i in range(7): add(0x98, b'a')
for i in range(7): free(i)                 # 填满 tcache[0xa0]
for i in range(7): add(0x48, b'a')
edit(0, b'a'*0x48 + b'\xa1')               # off-by-one：chunk1 size 0x51 -> 0xa1
free(1)                                    # tcache 满 -> unsorted bin
add(0x48, b'a')                            # 切割 unsorted
show()                                     # leak: chunk2 位置残留 fd/bk
libc_base = leak - 0x1ecbe0                # 偏移按 libc 版本校准
add(0x48, b'c'*8)                          # 与 chunk2 重叠的新条目
free(1); free(2)
edit(7, p64(libc_base + libc.sym['__free_hook']))
add(0x48, b'/bin/sh\x00')
add(0x48, p64(libc_base + libc.sym['system']))
free(1)
```

（偏移 `0x1ecbe0` 仅为示例，需按目标 libc 的 `main_arena` 偏移校准。）

## 变体与关联

- 与 `binary-pwn-heap-chunk-extend-size-overlap-unsorted-leak-fastbin-malloc-hook` 同属“改相邻 size 扩大 free 范围”：该卡面向 glibc 2.23 + fastbin/`__malloc_hook`，本卡面向 tcache 时代（2.26–2.33）并强调“先填满 tcache 才会进 unsorted”这一必要条件。
- 与 `binary-pwn-heap-glibc231-offby-null-no-uaf-overlap-tcache-freehook` 的区别：那张卡用 off-by-null + 伪造 prev_size 向后合并；本卡是 off-by-one 改 size 低位扩大块，且利用“未 free 块残留 unsorted 指针”泄露。
- 若 `show` 不可用，可换用 `printf("%s")` 无 NUL 溢出等方式泄露；`__free_hook` 不存在时（2.34+）改用 FSOP/`_IO_list_all` 或 exit handler。
- 与 `binary-pwn-heap-tcache-extend-self-size-overlap` 的区别：那张卡改“自身”size 后取回；本卡改“相邻”块 size 并借 unsorted 切割获得重叠与泄露。

## 检测与防御

- 修复：`edit` 循环上界改为 `< sizes[idx]`，并对 `read` 长度与缓冲区容量做显式检查；`malloc_usable_size` 不得作为用户可写长度。
- 编译加固：glibc 2.32+ 的 safe-linking、2.34+ 移除 hook 缓解链尾；开启 tcache key（glibc ≥2.29）、ASLR、Full RELRO、PIE、Canary 提高整体门槛。
- 审计特征：`for (i=0; i<=len; ++i)` 这类多一次循环、`read(fd, buf+i, 1)` 逐字节读、下界等于分配长度的代码；`delete` 只清指针而 `show` 可打印未清空内存。
- 运行时：对堆内存的 `printf("%s")` 输出做长度限制；监控异常 tcache/unsorted 状态难以直接检测，重点靠代码审计与加固。
