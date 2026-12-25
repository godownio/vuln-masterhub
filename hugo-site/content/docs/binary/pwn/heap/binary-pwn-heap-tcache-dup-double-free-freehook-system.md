---
id: binary-pwn-heap-tcache-dup-double-free-freehook-system
title: tcache dup：tcache_put 几乎无检查，同一块 free 两次形成自环链表，两次 malloc 拿到同一块并改写 fd 指向 __free_hook，再 malloc 到 free_hook 写 system 并 free /bin/sh
type: scenario
domain: binary
path: binary/pwn/heap
technique: tcache-dup-double-free-freehook-system
tags:
- pwn
- heap
- tcache
- double-free
- tcache-dup
- glibc-2.27
- free-hook
- system
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1361
  verified_at: '2026-12-17T13:20:55+08:00'
  notes: 已对照原文核对：destory 不置空指针可 double free、destory(1)/destory(0)/destory(0)+blow_up 形成 0→0 自环、bulid 三次 malloc 依次写 __free_hook→/bin/sh→system、destory(1) free /bin/sh 触发 system，均与原文第二道题 exp 一致；另一题收尾片段与原文第三题 exp 一致。dedup 唯一 duplicate 为自身；likely_duplicate 两卡为其他题目的完整链（stdout 伪 FILE 泄 libc；同块 free8 次+0x50 dup），块大小/流程/接口不同非同链，理由成立。未验证点：未本地跑 PoC。无受影响版本声明，未设 versions；无竞赛或题目名与来源信息。
url: /docs/binary/pwn/heap/binary-pwn-heap-tcache-dup-double-free-freehook-system/
draft: false
kb_aliases:
- tcache dup
- tcache double free
- tcache 重复释放任意地址分配
- tcache 自环链表
- tcache_dup 打 free_hook
- 连续释放同一 chunk
---

## 一句话结论

tcache 的 `tcache_put()` 检查几乎等于没有：不像 fastbin 不能连续释放同一块、还要挑合适位置，tcache 允许把同一个 chunk 连续 free 两次（glibc 2.27），形成 `A→A` 的自环链表；随后 malloc 两次都会返回同一块，攻击者把 `__free_hook` 地址写进该块的 fd 后，第三次 malloc 就分配到 `__free_hook`，写入 `system` 并 free 一块含 `/bin/sh` 的堆块即可拿 shell。

## 原理

- **tcache double free 为什么可行**：glibc 2.26-2.28 的 `tcache_put` 只做 `e->next = tcache->entries[tc_idx]; tcache->entries[tc_idx] = e;`，`_int_free` 在 tcache 计数未满时直接走 tcache 路径 return，既没有 fastbin 那种“不能连续释放同一块（fasttop）”检查，也不要求伪造大小；同一 chunk 连续 free 两次就得到自环：第一次 free 后表头=A；第二次 free 时 `A->next = head = A`，表头仍=A。
- **自环被利用的过程**：对自环链表 malloc 一次，`tcache_get` 返回 A 并把表头设为 `A->next`（=A 自己）——表头仍指向 A；此时对 A 写入 `__free_hook` 地址（A 已“被取出”，但表头仍=A，等价于把 A->next 改成了 `__free_hook`）；再 malloc 一次又返回 A（这次表头被设为 A->next = `__free_hook`）；第三次 malloc 就返回 `__free_hook`，向它写入 `system`。
- **和 tcache poisoning 的关系**：poisoning 靠 UAF 写改已释放块 fd；tcache dup 不需要 edit 功能，靠 double free 本身制造重复分配后再用（首次 malloc 后的）正常写入把 fd 改成目标地址（原文：“使用 destory 功能进行 double free 后，接着新建两个对象后即可分配到指定位置，修改 free_hook 为 system 或 onegadget 即可 getshell”）。
- **原文示例流程**：块 0x100（name）。`destory(1)`、`destory(0)`、`destory(0)` 把块 0 连续释放两次（中间夹一次释放块 1 只是占位，第二次释放块 0 时表头就是块 0，于是 0→0 自环）；`blow_up()` 清理状态。接着 `bulid(p64(__free_hook))`（第 1 次 malloc 0x100）返回块 0 并把 `__free_hook` 写入其 fd；`bulid('/bin/sh\x00')`（第 2 次 malloc）再返回块 0 并把表头指向 `__free_hook`；`bulid(p64(system))`（第 3 次 malloc）返回 `__free_hook` 写入 system；最后 `destory(1)` 释放内容为 `/bin/sh\x00` 的块 → `__free_hook` = system → `system("/bin/sh")`。
- **前置**：libc 基址已知（先用 unsorted bin 泄露，如先创建 9 个块 free 填满 7 个 tcache、余块进 unsorted 泄 main_arena）；glibc < 2.29 无 key 检测（2.29 起 `tcache_put` 检查 `e->key == tcache`，需先清 key），< 2.34 有 `__free_hook`。

## 触发条件

- glibc 2.26-2.28（tcache 无 key 检测；2.29+ 需先清零 key 字段才能重复 free 同一块）。
- 程序存在 double free：free 后不清指针，或有能对同一对象再次 free 的逻辑（destory 不置空、余额归零 free 等）。
- 能控制被重复 free 块的大小在 tcache 范围内（≤0x408），且该 bin 计数未满 7。
- 已泄露 libc；glibc < 2.34（`__free_hook` 存在）。

## 利用步骤

1. 先泄 libc（unsorted bin 读 main_arena 指针，如填满 tcache 7 个后第 8 个 free 落入 unsorted；或申请 >0x408 块）。
2. 对一个 0x100 大小块执行 double free（如 free 另一块占位后，对目标块连续 free 两次），使 tcache 该 bin 出现 `A→A` 自环。
3. 第 1 次 malloc 同大小块 → 返回 A；向 A 写 `p64(__free_hook)` 作为新的 next。
4. 第 2 次 malloc → 再次返回 A（表头更新为 `__free_hook`）；可同时写入 `/bin/sh\0`。
5. 第 3 次 malloc → 返回 `__free_hook`，写入 `p64(system)`。
6. free 内容为 `/bin/sh` 的块 → `system('/bin/sh')` → shell。（也可把 `__free_hook` 写成 one_gadget，free 任意块触发。）

## PoC

```python
from pwn import *
p = process('./chall')          # 二进制名用占位
libc = ELF('/lib/x86_64-linux-gnu/libc-2.27.so')
# ...（前置：先做 unsorted bin 泄露得到 libc.address）...

# tcache dup：块 1 占位，块 0 连续 free 两次 → 0→0 自环
destory(1)
destory(0)
destory(0)
blow_up()

bulid(p64(libc.sym['__free_hook']))   # 第 1 次 malloc 0x100：返回块 0，写入 next=__free_hook
bulid('/bin/sh\x00')                  # 第 2 次 malloc：再返回块 0，表头→__free_hook，并写入
bulid(p64(libc.sym['system']))        # 第 3 次 malloc：返回 __free_hook，写入 system

# free 含 /bin/sh 的块 → system('/bin/sh')
destory(1)
p.interactive()
```

```python
# 原文另一题的 tcache dup 收尾（经 off-by-null 重叠后 0 与 2 同块可 double free）
new(0x28, p64(libc.sym['__free_hook']))
new(0x28, '3333')
new(0x28, p64(libc.address + 0x4f322))
delete(3)        # 触发 __free_hook → one_gadget
```

## 变体与关联

- **前置泄露**：[[binary-pwn-heap-tcache-libc-leak-unsorted-bin-fill-seven]]；**不靠 double free 的任意分配**：[[binary-pwn-heap-tcache-poisoning-fd-edit-freehook]]。
- **2.29+ 变体**：tcache 引入 `key` 字段，重复 free 需把已释放块的 key 清零（UAF 写），见 [[binary-pwn-heap-glibc231-tcache-key-clear-repeated-free-freehook]]、[[binary-pwn-heap-glibc235-tcache-key-clear-stack-poison-rop]]；2.32+ 还需处理 safe-linking 的 fd 编码（[[binary-pwn-heap-glibc232-safe-linking-page-leak-freehook-onegadget]]）。
- **重叠造 double free**：用 off-by-null 造 overlapping chunk 后两个槽指向同一块再走 tcache dup，见 [[binary-pwn-heap-strcpy-offbyone-sandwich-prevsize-unlink-unsorted-leak-tcache-dup-mallochook-onegadget]]。
- **同族赛题卡**：[[ctf-pwn-glibc227-tcache-dup-stdout-leak-freehook-system]]（tcache dup + stdout 伪造 FILE 泄 libc）等。
- **边界**：glibc 2.34 起无 `__free_hook`；若 tcache 该 bin 已达 7 个，再次 free 会走 fastbin/unsorted，自环不成立。

## 检测与防御

- 属离线堆题利用，无服务端检测面；防守/加固：升级 glibc 到 2.29+（key 检测）与 2.32+（safe-linking）、2.34+（无 hook）；程序侧 free 后清空指针防止重复释放，注意“余额归零即 free”这类隐式二次 free。
- 分析侧：看到 free 后不清指针的菜单程序即可尝试 tcache dup；先确认 glibc 版本（<2.29 无需清 key）。
