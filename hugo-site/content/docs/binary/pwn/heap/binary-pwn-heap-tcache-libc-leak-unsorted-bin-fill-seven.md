---
id: binary-pwn-heap-tcache-libc-leak-unsorted-bin-fill-seven
title: glibc 2.26+ tcache 下泄 libc：>0x408 的块 free 直接进 unsorted bin；只能申请 ≤0x408 时先填满 tcache bin 的 7 个块，第 8 次 free 才落入 unsorted bin 读 fd
type: scenario
domain: binary
path: binary/pwn/heap
technique: tcache-fill-seven-unsorted-bin-libc-leak
tags:
- pwn
- heap
- tcache
- glibc-2.27
- unsorted-bin
- libc-leak
- uaf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1361
  verified_at: '2026-12-17T13:20:49+08:00'
  notes: 已对照原文与图 01/02/03/04/05/06/07/08 核对：tcache 64 bins/最大 0x408/每 bin 7 个、>0x408 直接进 unsorted、填满 7 个后第 8 次进 unsorted、glibc 2.27 偏移 leak-0x3ebc40-96、withdraw 归零 free→double free 令 balance 变堆地址→循环 6 次共 8 次 free、9 块 free 后取 7 块再 visit 泄 main_arena，均与原文 exp 一致；图 03/04 布局 0x250/0x420/0x30/0x500/0x30、图 06 合并 0x950、图 07 prev_size 0x450/size 0x500、图 08 读得 0x7ff5c194aca0 均与原文叙述一致。dedup 唯一 duplicate 为自身；likely_duplicate 两张（counts 伪满卡、通用 UAF unsorted 大块卡）机制/路径不同非同链，理由成立。未验证点：未本地跑 PoC。无受影响版本声明，未设 versions；标题/别名/技术名/正文无竞赛或题目名，无来源信息。
url: /docs/binary/pwn/heap/binary-pwn-heap-tcache-libc-leak-unsorted-bin-fill-seven/
draft: false
kb_aliases:
- tcache 填满 7 个进 unsorted
- tcache 下泄 libc
- 0x408 tcache 上限
- unsorted bin fd 泄 libc
- tcache 重复 free 填满 tcache
- glibc 2.27 tcache leak
---

## 一句话结论

glibc 2.26（Ubuntu 17.10）起默认开启 tcache，≤0x408 的块 free 时先被收进 tcache（每个 bin 最多 7 个）而不是 unsorted bin，UAF 读到的只是 tcache 单链表的 next 指针；想泄 libc 只有两条路——申请 >0x408 的块 free 让其直接进 unsorted bin 读 main_arena 指针，或把该大小的 tcache bin 先填满 7 个块（可对同一块反复 free），第 8 次 free 才会落入 unsorted bin，再读 fd（glibc 2.27 下 libc = leak - 0x3ebc40 - 96）。

## 原理

- **tcache 基础**：tcache 是 glibc 2.26 引入的每线程堆缓存，按 chunk 大小分 64 个 bin，每个 bin 默认最多 7 个块，能缓存的最大块为 0x408（原文“默认情况下单链表个数是 64 个，可容纳的最大内存块大小是 1032（0x408），单个 tcache bins 默认最多包含 7 个块”）。
- **tcache 优先于 unsorted bin**：`_int_free` 中先判断大小是否落在 tcache 范围且对应 bin 计数未满，满足则 `tcache_put` 后直接返回，不会进入 fastbin/unsorted bin。因此 tcache 时代 free 后块的第一 qword 是该 bin 的单链表 next 指针（无加密；safe-linking 是 2.32 才加的），不是 main_arena 指针，不能像 glibc 2.23 那样直接 UAF 打印 fd 泄 libc。
- **路线一（能申请大块）**：malloc 一个大于 0x408 的 chunk（如 0x410 的请求），它不在 tcache 可缓存范围，free 后进入 unsorted bin，fd/bk 指向 main_arena+96，之后与 2.23 泄露方式相同（UAF/溢出读出来即可）。
- **路线二（申请大小受限）**：若程序只能申请 ≤0x408 的块（例如固定 0x100），就不能用路线一。此时先把该 size 的 tcache bin 填满 7 个块（free 7 个不同块，或借助 UAF/double free 对同一个块反复 free 把计数刷到 7），第 8 次 free 时 tcache 已满 → 走正常 `_int_free` 进入 unsorted bin → 其 fd 覆盖在原块数据上，用 show/UAF 读出 main_arena 指针。
- **重复 free 同一块刷满计数的细节**：原文示例中 `withdraw` 会把 wallet 的 balance 减到 0 就 `free` balance chunk，而 `show` 会打印 balance（即已释放块的第一 qword）。第一次 double free 后该 qword 变成 tcache next（本例中为 chunk 自身地址 → 得到堆地址）；之后每次 `withdraw(0, heap_addr)` 又把 balance 减回 0 并再 free 一次，循环 6 次共 8 次 free 装满并溢出 tcache，第 8 次 free 使块落入 unsorted bin，balance 被 main_arena 指针覆盖，`show` 再读即得 libc。
- **偏移**：原文 exp 用 `libc.address = 泄漏值 - 0x3ebc40 - 96`（glibc 2.27 的 main_arena 偏移 0x3ebc40，unsorted bin 头到 main_arena 的距离 96）；换 libc 版本需重新校准。

## 触发条件

- glibc 2.26 及以上且 tcache 开启（默认）。
- 存在 UAF 读/泄露原语（能打印已释放块内容），或有可把块内容带出的展示功能。
- 能控制申请大小（路线一），或能把同一大小的块 free 满 7 次（路线二：程序允许足够多次 free，或有 double free/UAF）。
- 目标块被放入 unsorted bin 后，其 fd/bk 在被读取前未被覆盖。

## 利用步骤

1. 确认 libc 版本（如 2.27）与 tcache 是否启用，记住上下限：≤0x408、每 bin 7 个。
2. 路线一：申请 >0x408 的块并 free → 用 UAF/show 读 fd → `libc_base = leak - 0x3ebc40 - 96`（按 libc 校准）。
3. 路线二（不同块）：连续申请 9 个同大小块（如 0x100）并全部 free，前 7 个进 tcache、余下进 unsorted bin；再用合法分配把 tcache 里的 7 个取走，从 unsorted 拿块后用 show/visit 读出残留的 main_arena 指针。
4. 路线二（同一块反复 free）：利用 double free（如 withdraw 到 balance=0 触发 free 的逻辑）让同一块被 free 两次，tcache next 指向自身暴露堆地址；再反复把其首 qword 归零后 free，直到第 8 次落入 unsorted bin，读 fd 得 libc。
5. 拿到 libc 后接 tcache poisoning / tcache dup 改 `__free_hook` 为 `system` 或 one_gadget（见关联卡）。

## PoC

```python
from pwn import *
p = process('./chall')          # 二进制名用占位
libc = ELF('/lib/x86_64-linux-gnu/libc-2.27.so')

# 路线二：重复 free 同一块，把 0x100 的 tcache bin 填满后挤进 unsorted bin
create(0x100)              # 0
create(0x90)               # 1
withdraw(0, 0x100)         # balance 归零 → free(chunk0)
withdraw(0, 0)             # 再 free 同一块（double free）→ next 自指，写到 balance 上
show()
p.recvuntil('ballance ')
heap_addr = int(p.recvuntil('\n').strip())     # 读到堆地址
for i in range(6):
    withdraw(0, heap_addr)                     # 每次把 balance 减回 0 再 free
show()
p.recvuntil('ballance ')
libc.address = int(p.recvuntil('\n').strip()) - 0x3ebc40 - 96   # 第 8 次 free 落入 unsorted
```

```python
# 路线二（9 个不同块）：填满 7 个 tcache 后余块进 unsorted，再用 visit 读回指针
for i in range(9): bulid('aaaa')
for i in range(9): destory(i)
blow_up()
for i in range(7): bulid('bbbb')
bulid('cccccccc')
visit()
libc.address = u64(p.recvuntil('\x7f')[-6:].ljust(8, '\x00')) - 0x3ebc40 - 96
```

## 变体与关联

- **路线一的等价写法**：直接 malloc(0x410) 以上 → free → UAF 读 fd，无需填 tcache；与 glibc 2.23 的 unsorted bin 泄露一致。
- **计数变体**：2.29+ 的 tcache 有 `key` 字段做 double free 检测，2.32+ 的 next 有 safe-linking 加密，重复 free 刷计数需要先清 key / 处理指针编码（看 [[binary-pwn-heap-glibc231-tcache-key-clear-repeated-free-freehook]]、[[binary-pwn-heap-glibc232-safe-linking-page-leak-freehook-onegadget]] 等版本适配卡）。
- **同源技巧**：把 tcache counts 直接覆写成 7 强制后续 free 走 unsorted，见 [[binary-pwn-heap-glibc227-tcache-counts-force-unsorted-leak-freehook-onegadget]]；重复 free 同一块 8 次泄 main_arena，见 [[ctf-pwn-glibc227-tcache-fill-same-chunk-unsorted-show-leak-freehook]]。
- **后续利用**：泄完 libc 接 [[binary-pwn-heap-tcache-poisoning-fd-edit-freehook]]（改已释放块 fd）或 [[binary-pwn-heap-tcache-dup-double-free-freehook-system]]（double free）。
- **边界**：glibc 2.34 起 `__free_hook`/`__malloc_hook` 被移除，拿到 libc 后需换 FSOP/exit_funcs 等目标；tcache 满 7 前块不会进 unsorted，路线二依赖能 free 满/溢满该 bin。

## 检测与防御

- 本题型属离线堆题场景，无服务端“检测”面；可用的“防御/加固”手段：用 `GLIBC_TUNABLES=glibc.malloc.tcache_count=0` 关闭 tcache，或新版本 glibc（2.32+ safe-linking、2.34 移除 hook）抬高利用门槛；程序侧避免 UAF（free 后清指针）、避免不限次数 free 同一对象。
- 分析侧：出现“show 打印已释放块的 balance/内容”“free 后不清指针”的菜单程序，优先按 tcache 规则判断 free 去向（≤0x408 进 tcache），鉴别 leak 来源是 tcache next 还是 unsorted fd。
