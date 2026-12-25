---
id: binary-pwn-heap-key-realloc-offbyone-overlap-fastbin-realloc-hook-system
title: 键输入 realloc 倍增 + off-by-null 伪造 prev_size 后向合并造 chunk overlap，fastbin 错位伪造 0x7f 覆写 __realloc_hook 为 system
type: scenario
domain: binary
path: binary/pwn/heap
technique: key-realloc-offbyone-backward-consolidation-fastbin-realloc-hook
tags:
- pwn
- heap
- glibc
- off-by-one
- off-by-null
- prev-size
- chunk-overlap
- fastbin
- realloc-hook
- libc-leak
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1277
  verified_at: '2026-12-14T23:29:30+08:00'
  notes: 已对照原文与唯一图片核对：realloc 倍增键缓冲区末字节越界写 null 字节伪造 prev_size 后向合并 chunk overlap，DUMP 泄 main_arena（偏移 0x3be7b8），fastbin 0x70 错位 size=0x7f 打 __realloc_hook-0x13 写 system，GET /bin/sh 触发 realloc getshell；原文为堆入门教程示例题，未标注 glibc 受影响版本，已 clear；exp 完整但无最终 shell 截图，confidence medium 合适
url: /docs/binary/pwn/heap/binary-pwn-heap-key-realloc-offbyone-overlap-fastbin-realloc-hook-system/
draft: false
kb_aliases:
- 键输入 realloc off-by-null
- realloc 倍增缓冲区越界
- 伪造 prev_size 后向合并重叠
- chunk overlap 泄 main_arena
- fastbin attack realloc_hook
- 错位伪造 chunk size 0x7f
- realloc 触发 system
---

## 一句话结论

菜单堆题中按键输入的缓冲区用 `malloc(8)` + `malloc_usable_size` + `realloc` 倍增维护、读完后执行 `buf[len]=0` 越界写一字节；该 off-by-null 清掉相邻 chunk 的 `PREV_INUSE`，配合键数据落在下一 chunk 的 `prev_size` 区域伪造回退距离，`free` 时向后合并出覆盖后续 chunk 的大空闲块（chunk overlap）；借重叠结构体 DUMP 泄露 `main_arena` 得 libc，再把仍在 fastbin 的 0x70 chunk 的 fd 改到 `__realloc_hook-0x13`（错位借出 0x7f 假 size 通过 fastbin 校验），分配落点写 `__realloc_hook=system`，最后用一次键输入触发 realloc，以 `/bin/sh` 为参数 getshell。

## 原理

- **漏洞输入函数**：键读取先 `malloc(8)`、取 `malloc_usable_size`，逐字节读直到换行；缓冲区满时 `realloc(buf, 2*usable)` 翻倍扩容，读到换行后在 `buf[len]` 写终止符 `\0`。可写长度等于 usable，终止符恰好落在 usable 之外一字节。
- **off-by-null 改到下一 chunk 的 size**：glibc 已分配 chunk 的用户区会“借用”下一 chunk 的 `prev_size` 字段。以 0x20 的 chunk 为例，用户区 0x18 字节中，偏移 0x10–0x17 是下一块的 `prev_size`，偏移 0x18 是下一块 `size` 的最低字节；键长度正好 0x18 时，键的最后 8 字节写进下一块 `prev_size`，终止符 `\0` 清掉 `size` 的 `PREV_INUSE`（如 0x21→0x20）。
- **向后合并造重叠**：`free` 看到下一块 `PREV_INUSE=0` 时，按该块的 `prev_size` 回退并合并。`prev_size` 已被键数据伪造成更早一个已释放 chunk 的距离/大小，回退后与其合并成大空闲块，把仍在使用的结构体/数据 chunk 包进空闲块内，形成重叠。文中 realloc 按 usable 倍增，键 chunk 尺寸落在 0x18/0x38/0x78 等递增档位，等效决定了伪造 `prev_size` 的落点与可合并跨度。
- **泄露 libc**：重叠后按 key 记录 DUMP，程序按记录的指针打印已释放 chunk 中的内容，`fd/bk` 指向 `main_arena` 附近；减固定偏移得 libc 基址（文中偏移 0x3be7b8），同时可得到堆地址。
- **fastbin attack 打 `__realloc_hook`**：释放的 0x70 chunk 在 fastbin 中 fd 可控，把它改成 `__realloc_hook - 0x13`。该地址错位后“size”字段读到相邻指针里的字节 `0x7f`，`fastbin_index(0x7f)` 与 0x70 档一致，能通过 malloc 的 fastbin size 校验；分配两次后用户指针落在 `__realloc_hook-0x3`，写 3 字节填充 + `p64(system)` 即覆盖 `__realloc_hook`（填充其前的 `__memalign_hook` 区域避免破坏）。
- **触发**：程序每读一个新 key 都会 `realloc` 键缓冲区，`__realloc_hook` 被调用时第一个参数是新缓冲区指针；键内容为 `/bin/sh` 时即 `system("/bin/sh")`。

## 触发条件

- 键/输入缓冲区用 `malloc` + `malloc_usable_size` + `realloc` 倍增维护，读完在 `buf[len]` 写 `\0`（off-by-null）。
- 键内容可写入下一 chunk 的 `prev_size` 区域（小 chunk 用户区借用下一块 prev_size 的布局），且存在按 key 删除/释放记录的操作。
- 能先释放一个更早的 chunk 作为向后合并的回退目标；`free` 路径未做 `chunksize(p)==prev_size` 一致性校验（旧版 glibc 常见）。
- 有 DUMP/show 可读重叠区域，用于泄露 `main_arena` 与堆地址。
- glibc 保留 `__realloc_hook`（≤2.33）且 fastbin 路径可用（无 tcache 或已填满/绕开）；有可控 fd 的 fastbin chunk，且已知/可算 `__realloc_hook` 偏移。

## 利用步骤

1. 删除初始占位记录，按 0x80、0x18、0x60 等尺寸创建记录；再用同一 key 重建 0xf0 数据，使旧记录进入 fastbin，布置出可合并的相邻布局。
2. 构造 0x18 字节键：开头为 key，最后 8 字节写伪造 `prev_size`；结束的 `\0` 清掉后一块 `size` 的 `PREV_INUSE`。
3. 先 `DEL` 更早的块作为回退目标，再 `DEL` 被清位的块，触发向后合并得到大空闲块（文中合并出 0x300 大小），与后续结构体/数据区重叠。
4. 重新申请并 `DUMP`，从重叠区读出 `main_arena` 指针与堆指针，减偏移得 `libc_base`、`system` 与 `__realloc_hook` 地址。
5. 通过大块写入多段伪造 chunk 头保护现场，把 fastbin 中 0x70 chunk 的 fd 改为 `__realloc_hook-0x13`；连续分配两次，第二次用户指针落到 `__realloc_hook-0x3`。
6. 写入 `b'a'*3 + p64(system)` 及填充，覆盖 `__realloc_hook=system`。
7. 发送新键 `/bin/sh` 触发 realloc，`__realloc_hook` 以键缓冲区为参数调用 `system("/bin/sh")`。

## PoC

```python
# 键长 0x18：末尾 8 字节落在下一 chunk 的 prev_size，结尾 '\0' 清其 PREV_INUSE
PUT(b"4"*8 + p64(0) + p64(0x200), 0x20, b"D"*0x20)

DEL(b"1"*8)    # 更早释放的块作为向后合并的回退目标
DEL(b"3"*8)    # 按伪造 prev_size 合并出覆盖后续 chunk 的大空闲块

PUT(b"a", 0x88, b"\x00"*0x88)
DUMP()         # 从重叠区读出 main_arena 指针，算 libc_base / __realloc_hook

# 保护现场后：fastbin 0x70 chunk 的 fd -> __realloc_hook - 0x13（错位处 size=0x7f 过校验）
payload = b"a"*3 + p64(system_addr) + b"\x00"*(0x4d + 0x8)
PUT(b"e"*8, 0x60, payload)      # 分配落在 __realloc_hook-0x3，写入 system

GET(b"/bin/sh" + b"\x00"*0x12)  # 触发 realloc -> system("/bin/sh")
p.interactive()
```

说明：`prev_size` 取值、合并跨度、`__realloc_hook` 偏移与填充长度都依赖目标 libc 版本与堆布局，必须按附件校准；`__realloc_hook-0x13` 中的 0x13 = 8（fd 前字段）+3（对齐填充）+8（size 前字段）的错位量，文中通过 gdb 确认错位后 size 字段为 0x7f。

## 变体与关联

- **同类 off-by-null 合并重叠**：换行符差值多写 1 字节清 `PREV_INUSE` 的版本见 [[binary-pwn-heap-newline-size-diff-0xa-offbyone-prev-inuse-overlap]]；借低版本 consolidate backward 缺 `chunksize!=prevsize` 检查并走 unlink 的版本见 [[binary-pwn-heap-glibc228-offby-null-prev-size-unlink-overlap]]；夹心饼合并后二次切割做 double free 的版本见 [[binary-pwn-heap-offby-null-sandwich-overlap-recut-double-free-tcache-freehook]]。
- **改 size 型重叠**：通过堆溢出直接改大相邻 chunk size 的 chunk extend 见 [[binary-pwn-heap-chunk-extend-size-overlap-unsorted-leak-fastbin-malloc-hook]]。
- **fastbin 打 hook 变体**：目标可换成 `__malloc_hook`/`__free_hook`，错位量随 hook 前字节变化；有 tcache 时可用 tcache poisoning 直接改写 hook 区，见 [[binary-pwn-heap-calloc-tcache-overlap-realloc-hook-onegadget]]。
- **版本边界**：glibc ≥2.26 引入 tcache 后同尺寸 free 先进 tcache，fastbin 路径与合并行为需调整；≥2.32 safe-linking 要求先泄露堆地址（本文正好具备 DUMP 泄露）；≥2.34 移除 `__malloc_hook/__realloc_hook` 后需改打 `_IO_list_all`/exit 链等；键长度严格校验、无 DUMP、或 `free` 前做 size/prev_size 一致性检查（新版本 consolidate backward 的 `chunksize(p)!=prevsize`）时链不成立。

## 检测与防御

- **程序侧**：读取长度严格等于分配大小（终止符单独预留或校验 `len+1 <= usable`），禁止 `buf[len]=0` 越界；按 key 删除/重建时维护好 chunk 元数据，free 后置空指针。
- **分配器侧**：升级 glibc 获得 safe-linking 与 consolidate backward 的 `chunksize(p)!=prevsize` 检查，提升伪造 prev_size 与 fastbin fd 的难度；glibc 2.34+ 移除 hooks 后此类打 hook 链失效。
- **调试/检测线索**：`heap` 视图中某空闲块包住了仍被引用的结构体指针；下一块 `PREV_INUSE` 被清零且 `prev_size` 与物理前驱大小不一致；fastbin 链上出现 libc 地址（`__realloc_hook-0x13` 一类）；`malloc(): memory corruption (fast)` 说明错位 size 校验未通过。
