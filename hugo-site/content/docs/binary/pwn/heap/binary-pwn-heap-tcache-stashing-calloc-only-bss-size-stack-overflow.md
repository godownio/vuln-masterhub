---
id: binary-pwn-heap-tcache-stashing-calloc-only-bss-size-stack-overflow
title: calloc-only 堆题的 Tcache Stashing Unlink：free 保持 tcache 非满 + unsorted 分割造 smallbin，把 main_arena 写进 BSS 读长度变量后栈溢出 ORW
type: scenario
domain: binary
path: binary/pwn/heap
technique: tcache-stashing-unlink-calloc-only-bss-size-overflow
tags:
- pwn
- heap
- tcache
- smallbin
- calloc
- stashing
- uaf
- bss
- stack-overflow
- orw
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1103
  verified_at: '2026-12-13T02:18:26+08:00'
  notes: 已对照原文与11张图片核对：calloc-only下free 6个0xf0块保持tcache[0x100]非满、unsorted分割造smallbin、经UAF改smallbin块bk后calloc触发stashing把main_arena写入BSS nbytes(图05-11链与流程图吻合)、隐藏功能read(0,buf48,nbytes)大长度栈溢出ORW(图02/03)；原文正文与脚本堆风水尺寸略有出入且作者自注edit疑问，卡片如实注明并记medium；已把nbytes初始值与glibc版本表述改为与原文/截图一致，staging同步；无比赛名；未复跑PoC
url: /docs/binary/pwn/heap/binary-pwn-heap-tcache-stashing-calloc-only-bss-size-stack-overflow/
draft: false
kb_aliases:
- calloc-only Tcache Stashing Unlink
- calloc 程序 tcache 非满
- unsorted 分割造 smallbin
- 写大 BSS nbytes
- main_arena 写长度变量
- 栈溢出 ORW
---

## 一句话结论

当程序的 add 全部用 `calloc`（分配永远绕过 tcache）、只有 free/edit/show 且存在 UAF 时，可以不用 malloc 调整 tcache 计数：只 free 到目标 size 的 tcache 恰有 6 个（非满），再用 unsorted bin 分割把余块送进 smallbin，随后篡改非首个 smallbin 块的 `bk` 指向 BSS 上的 `nbytes`，触发 tcache stashing unlink——`bck->fd = bin` 会把 `main_arena+96` 写进 `nbytes`，使其变成一个巨大的读长度；再由隐藏的 `read(0, stack_buf, nbytes)` 造成栈溢出，用 ORW ROP 读取被沙箱限制下的 flag。

## 原理

- **核心原语**：tcache stashing unlink 发生在 `_int_malloc` 从 smallbin 取块后、把剩余 smallbin 块批量搬进 tcache 的循环中：
  ```c
  while (tcache->counts[tc_idx] < mp_.tcache_count && (tc_victim = last(bin)) != bin) {
      bck = tc_victim->bk;
      bin->bk = bck;
      bck->fd = bin;       // 未校验 bck->fd，可写任意地址
      tcache_put(tc_victim, tc_idx);
  }
  ```
  把某个“还没被取出”的 smallbin 块的 `bk` 改成 `target - 0x10`，循环就会执行 `*(target) = bin`（即把 smallbin 链头、`main_arena+96` 附近的 libc 指针写到 target）。首个被取出的 victim 仍要过 `bck->fd == victim` 检查，所以篡改必须落在**第二个及以后**的块上。
- **calloc-only 为什么反而更容易保持条件**：`calloc` 不消费 tcache，因此无法像常见 PoC 那样“先填满 tcache、再用 malloc 腾出若干槽位”。做法反过来：对目标 size 只 free 6 个块，tcache 自然停在 6/7（非满、有空位）；之后所有 calloc 都不会把它取空，条件稳定保持。
- **smallbin 块从哪来**：程序只有 calloc，也不会主动把块 free 到 smallbin（free 优先进 tcache，超过 7 个才可能进 unsorted）。利用 unsorted bin 分割：free 一个较大的（如 0x300/0x400）块进入 unsorted，随后 calloc 一个较小尺寸从其尾部切割，剩余部分在后续分配时按大小归入 smallbin；只要请求尺寸使 0x100 的余块进入 smallbin，就得到 stashing 所需的 smallbin 链。
- **为什么打 BSS 的 nbytes**：程序留了一个隐藏功能 `read(0, buf[48], nbytes)`，其中 `nbytes` 是 BSS 全局变量（`if (nbytes > 0)` 才进入 read，初始值不足以完成溢出，原文先把它改大）。把 `main_arena+96` 写进 `nbytes` 后，它变成一个接近 libc 地址的大整数（原文说“稍微改一下偏移就是较大的数”），于是这个隐藏的 read 变成一次超大长度栈溢出——无需再改返回地址寄存器，直接写 ORW ROP。
- **libc 泄漏**：UAF + show 读已释放进 unsorted bin 的块的 `fd`（`main_arena` 指针）即可得到 libc 基址；同时把要 open 的文件名（如 `./flag`）写进一个仍可控的堆块，作为后续 ROP 的数据。
- **为什么需要 UAF/edit-after-free**：要在 smallbin 块仍挂在链上时改写它的 `bk`；free 后不置空、edit 不做使用状态校验时即可（本程序 delete 无置零、edit 按索引可用）。

## 触发条件

- glibc 含未对 stashing 循环加 `bck->fd` 一致性校验的 tcache stashing unlink 逻辑（原文环境 glibc 2.31；高版本若新增校验则失效，见边界）。
- 程序的分配只走 `calloc`（或至少触发一次 calloc），且能通过 free/UAF 控制 smallbin 块的 `bk`。
- 目标 size 的 tcache 非满（有空槽）且 smallbin 上至少有 2 个同尺寸块（第一个过检查、后面的用于 stashing）。
- BSS 上存在被用作读/写长度或循环上界的变量，且该变量可写（用于把 libc 指针写成“大数”）；或可直接把 libc 指针写到其他可复用目标。
- 程序有可触发的栈溢出/ROP 点（本例为隐藏 read）且沙箱仅允许 ORW 时，需要相应的 open/read/write gadget。

## 利用步骤

1. 泄漏 libc：free 一个大块进 unsorted，UAF show 读 `fd` 得到 `main_arena` 偏移，算出 libc 基址与 open/read/write、`pop rdi/rsi/rdx` gadget。
2. 布置目标数据：把一个可控块的用户区写入 `./flag\x00`，并记住其地址（用于 ROP）。
3. 造 tcache 非满：对 0x100 类尺寸 free 6 个块，使对应 tcache 为 6/7。
4. 造 smallbin：free 一个大块（如 0x300）进 unsorted，calloc 较小尺寸切割，让剩余 0x100 块进入 smallbin；重复一次得到两个 0x100 smallbin 块。
5. 篡改 bk：通过 UAF 编辑第二个 smallbin 块（不是首个），把 `bk` 设为 `nbytes - 0x10`（必要时按 chunk 头布局微调），保证 `nbytes - 0x10` 处能被当作 chunk 解析。
6. 触发 stashing：calloc 一个同尺寸请求，使 `_int_malloc` 先取第一个 smallbin 块、循环处理第二个块时执行 `*(nbytes) = main_arena+96`。
7. 利用隐藏 read：选择隐藏功能 5，向 48 字节栈缓冲区写入 ORW ROP（open→read→write），长度由被写大的 `nbytes` 决定；ROP 里用 `./flag` 块地址作路径，读出的内容写到 stdout。
8. 成功后拿 flag；失败时 GDB 检查 smallbin/tcache 链与 `bk` 偏移。

## PoC

```python
# 关键步骤（基于原文 exp 结构性精简，省略菜单/收发封装）
for i in range(7):           # 造 unsorted 块并 free
    add(0x300); delete(i)
for i in range(7, 13):       # 0x100 类 tcache 只留 6 个（非满）
    add(0xf0); delete(i)

add(0x300); add(0x300)       # 13,14
edit(14, b'./flag\x00')      # 放文件名
delete(13); show(13)         # UAF 泄漏 libc
libc_base = u64(p.recvuntil(b'\x7f')[-6:].ljust(8, b'\x00')) - 0x10 - 96 - libc.sym['__malloc_hook']

add(0x400)                   # 16：切割 unsorted，制造 0x100 smallbin 余块
# ... 再 free 16 / add(0x200)/add(0x300) 让 0x100 余块进入 smallbin ...
edit(16, b'\x00'*0x208 + p64(0x101) + p64(addr+0x31f0) + p64(NBYTES - 0x10))  # 改 bk
add(0xf0)                    # 触发 stashing：*(NBYTES) = main_arena+96

# 选隐藏功能 5，用被写大的 NBYTES 作为 read 长度，写 ORW ROP
send(b'a'*0x38 + p64(pop_rdi) + p64(flag_buf) + p64(pop_rsi) + p64(0) + p64(pop_rdx) + p64(1) + p64(open)
     + p64(pop_rdi) + p64(3) + p64(pop_rsi) + p64(flag_buf+0x100) + p64(pop_rdx) + p64(0x50) + p64(0) + p64(read)
     + p64(pop_rdi) + p64(1) + p64(pop_rsi) + p64(flag_buf+0x100) + p64(pop_rdx) + p64(0x50) + p64(0) + p64(write))
```

说明：原文 exp 的堆风水尺寸在正文与最终脚本间略有出入（0x200/0x400），`edit(16, ...)` 的注释也自问“切割了还能写？”，但 GDB 截图显示 smallbin 0x100 链被改成指向 fake chunk、随后 stashing 把 main_arena 写入目标；PoC 未在本机执行，`addr`/`NBYTES` 为按题目布局计算的地址占位。

## 变体与关联

- **同一原语的其它形态**：无 show 时用 largebin attack 预置 `bk` 并构造 fake chunk 进 tcache，见 [[binary-pwn-heap-tcache-stashing-unlink-largebin-fake-chunk-arbitrary-write]]；how2heap 风格、用 malloc 腾 tcache 槽位并分配栈上 fake chunk 的版本见 [[binary-pwn-heap-tcache-stashing-unlink-calloc-stack-fake-chunk]]。本卡增量是“calloc-only、无 malloc 可调 tcache”的堆风水与“写 BSS 读长度→栈溢出”的收尾。
- **其它 bin 的 stashing**：fastbin stash 到 tcache 见 [[binary-pwn-heap-glibc231-fastbin-stash-tcache-freehook-system]]。
- **把 libc 指针写成“大数”的收尾**：除长度变量外，也可打全局计数/循环上界/`size` 字段，再触发越界读写。
- **边界**：高版本 glibc 若对 tcache stashing 增加 `bck->fd` 一致性检查，该原语失效；tcache 已满、smallbin 不足两个块、`target-0x10` 不可解析为 chunk 时失败。

## 检测与防御

- 检测/审计：free 后未置空、edit/show 不校验使用状态（UAF）；`calloc` 与 `free` 混用且 tcache 计数可控；隐藏的 `read(..., nbytes)` 使用全局长度变量；小尺寸块被反复切割/合并。
- 防御：free 后指针置空、edit/show 校验 chunk 是否已释放；长度变量与缓冲区大小绑定校验（不要用全局可写变量做 read 长度）；启用 glibc 新版本的 tcache/bin 完整性检查；沙箱 + 最小权限只能降低危害，不能修复内存破坏本身。
