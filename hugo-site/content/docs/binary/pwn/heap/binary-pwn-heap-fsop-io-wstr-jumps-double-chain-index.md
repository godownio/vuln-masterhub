---
id: binary-pwn-heap-fsop-io-wstr-jumps-double-chain-index
title: vtable check 下 FSOP 补充变体：_IO_wstr_jumps 与 _IO_list_all->_chain->_chain 两次索引（堆仅 0x60 块时把 fake FILE 挂到 smallbin 0xb0）
type: scenario
domain: binary
path: binary/pwn/heap
technique: fsop-wstr-jumps-double-chain-smallbin-index
tags:
- pwn
- heap
- glibc
- fsop
- vtable
- vtable-check
- io-wstr-jumps
- io-str-jumps
- chain
- smallbin
- house-of-orange
- uaf
- fastbin-attack
cve: []
severity: high
confidence: medium
affected_versions: glibc 2.24 及以后（原文：glibc 2.24 后引入 vtable check）
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1302
  verified_at: '2026-12-15T11:50:14+08:00'
  notes: 已对照原文与10张图逐张核对：invalid stdio handle 报错、__start__/__stop___libc_IO_vtables 地址、_IO_vtable_check foreign 豁免条件与 PTR_DEMANGLE 汇编、_IO_str_jumps 表及 _IO_str_finish→_s._free_buffer、fake FILE 字段（_flags=0/_mode=0/_IO_write_ptr>_IO_write_base/_IO_buf_base=/bin/sh/vtable=_IO_str_jumps-8）、_s._free_buffer=__libc_system、_IO_list_all=main_arena+88、_chain=main_arena+168、_chain->_chain=0x55afc203a060、_IO_wstr_jumps=_IO_wfile_jumps-0x240、_IO_str_jumps=末地址-0x168、菜单堆题的 UAF/fastbin 造 0xb1 unsorted 块 demo 均与图文一致。已修正失效 wikilink：删去指向已 reject 主链草稿 binary-pwn-heap-io-vtable-check-str-jumps-bypass 的链接，保留指向既有卡 binary-pwn-heap-io-str-jumps-finish-free-buffer-system 的链接。affected_versions 保留（原文明确 glibc 2.24 后引入 vtable check）。dedup 仅自身 exact 重复，top related io-str-jumps-finish-free-buffer-system(0.9199) 为同族主线卡，本卡新增 _IO_wstr_jumps 与两次 _chain 变体，dedup_review 成立；无 sources 字段；标题/别名/正文无比赛名；domain=binary=path 首段；未验证点：未复跑 exp。
url: /docs/binary/pwn/heap/binary-pwn-heap-fsop-io-wstr-jumps-double-chain-index/
draft: false
kb_aliases:
- 两次 _chain 索引
- _IO_list_all->_chain->_chain
- _IO_wstr_jumps
- _IO_wfile_jumps - 0x240
- _IO_str_jumps - 0x168
- smallbin 0xb0 fake FILE
- foreign vtable 豁免条件
---

## 一句话结论

glibc 2.24+ vtable check 的“外部合法 vtable”豁免条件（`IO_accept_foreign_vtables` 指针解混淆 flag、`_dl_open_hook`、非默认 namespace）都难以伪造，只能改用段内旧的 `_IO_str_jumps` / `_IO_wstr_jumps`（后者与前者函数指针一致、处理 wchar，定位为 `_IO_wfile_jumps - 0x240`，`_IO_str_jumps` 为 vtable 段倒数第二个表/最后地址 - 0x168）；当题目只允许申请 0x60 堆块、伪造 FILE 放不进 `_IO_list_all` 的 `_chain`（smallbin 0x60 槽）时，可让 `_IO_list_all->_chain` 指向 smallbin 0x60 位置后再走一次 `_chain` 字段，使 `_IO_list_all->_chain->_chain` 落到 smallbin 0xb0 槽——提前通过 UAF/fastbin attack 释放一个 0xb0 大小的 unsorted bin 块，该槽就会指向攻击者伪造的 FILE，从而完成两次 `_chain` 索引的 FSOP。

## 原理

- **为什么不能伪造外部 vtable**：`_IO_vtable_check` 的放行条件是 (1) `IO_accept_foreign_vtables` 经 `PTR_DEMANGLE`（`ror 0x11` 后 `xor fs:[0x30]`，类 canary）等于 `&_IO_vtable_check`；(2) `_dl_open_hook != NULL`；(3) `_dl_addr` 结果 `link_map->l_ns != LM_ID_BASE`（libc 副本在非默认 namespace）。`fs:[0x30]` 不可控；`_dl_open_hook` 若能写不如直接写别的 hook；namespace 条件只对非常规 libc 成立。因此只能用 `__libc_IO_vtables` 段内的表。
- **`_IO_wstr_jumps` 与 `_IO_str_jumps`**：两者槽位相同（`_IO_str_finish`/`_IO_str_overflow` 等），`_IO_wstr_jumps` 只是针对 wchar 的实现；利用仍是 vtable = `表 - 8` 让 vtable+0x18（`__overflow` 槽）落到 +0x10 的 `__finish`，经 `_s._free_buffer(fp->_IO_buf_base)` 间接调用。无符号时定位：`_IO_str_jumps` 是 vtable 段倒数第二个表，可用 vtable 最后地址减 0x168；`_IO_wstr_jumps` 先定位 `_IO_wfile_jumps` 再减 0x240。
- **`_chain` 链表的遍历**：`_IO_flush_all_lockp` 从 `_IO_list_all` 开始逐节点走 `fp->_chain`（`_IO_FILE` 偏移 0x68），对每个节点检查 `_mode <= 0 && _IO_write_ptr > _IO_write_base`，满足即 `_IO_OVERFLOW(fp, EOF)`。unsorted bin attack 后 `_IO_list_all = main_arena+88`，此时把 `main_arena+88` 当 FILE 读到偏移 0x68 处的值（`_chain`）指向 smallbin 0x60 位置（原文：`unsorted bin+0x68` 的位置）；再读这个位置的 `_chain`（+0x68）就指向 smallbin 0xb0 槽（原文：`unsorted bin+0xb8` 的位置）。
- **两次 `_chain` 的意义**：题目只能申请 0x60 块，按常规 house of orange 需要把待伪造块 size 伪造成 0x61 塞进 smallbin 0x60 让第一层 `_chain` 直接指过去——此时 fake FILE 只能塞在 0x60 块里装不下/不满足布局。换个做法：释放一个 0xb0 大小块进入 unsorted bin，被整理到 smallbin 0xb0 槽后，该槽里存的就是这个堆块地址；于是 `_IO_list_all->_chain`（smallbin 0x60 槽）再取一次 `_chain`（0x68 偏移）得到的 `_chain->_chain` 便指向该 0xb0 堆块，fake FILE 就可以放在 0xb0 块的数据区。
- **UAF + fastbin attack 造 unsorted 0xb0 块**（原文 demo）：UAF 下 delete A、B、A 形成 fastbin 链；申请 A 时把 fd 改成 `C-0x10`，再申请 B、A 后可写 C 的 chunk 头；写 `p64(0)+p64(0xb1)` 把 C 的 size 改为 0xb1（0xb0 chunk），再 delete C 就把它释放进 unsorted bin（原为 0x60 块，改大后绕过 fastbin 进入 unsorted）；`show` 可泄露 unsorted 残留的 main_arena 地址与堆地址。
- **验证截图**：`_IO_list_all = <main_arena+88>`；`_IO_list_all->_chain = <main_arena+168>`（smallbin 0x60）；`_IO_list_all->_chain->_chain = 0x55afc203a060`（堆上 fake FILE）。

## 触发条件

- glibc 2.24+（vtable check 生效），可伪造 FILE 且能触发 `_IO_flush_all_lockp`（exit/abort/malloc 报错）。
- 堆漏洞（UAF/堆溢出/任意写）可完成 fastbin attack 修改 chunk size 并释放到 unsorted bin、及 unsorted bin attack 改 `_IO_list_all`。
- 题目限制可用 chunk 大小（原文为只能 0x60）或常规 single-`_chain` 布局空间不足，迫使走 `_chain->_chain` 两级索引。
- 有 libc/heap 地址泄露。

## 利用步骤

1. 构造 UAF/fastbin attack 造 0xb0 的 unsorted bin 块（原文 demo）：
   ```text
   A=alloc(0); B=alloc(1); C=alloc(2)
   delete(A); delete(B); delete(A)
   A=alloc(0, data=p64(addressof(C)-0x10))   # fastbin fd 指向 C-0x10
   B=alloc(1); A=alloc(0)
   evil=alloc(3, data=p64(0)+p64(0xb1))      # 改 C 的 size 为 0xb0
   delete(C)                                  # C 进入 unsorted bin
   ```
   然后用 `show` 泄露 main_arena/堆地址。
2. 走 house of orange 的 unsorted bin attack 把 `_IO_list_all` 写成 `main_arena+88`（此时 `_IO_list_all->_chain` 读到的即 smallbin 0x60 位置，`_chain->_chain` 读到的即 smallbin 0xb0 位置）。
3. 确保 smallbin 0xb0 槽中是我们释放的那个 0xb0 块（即 `_IO_list_all->_chain->_chain` 指向它），在该块数据区按模板伪造 FILE。
4. fake FILE：`_flags=0`（不含 `_IO_USER_BUF`）、`_mode=0`、`_IO_write_base=0`、`_IO_write_ptr=1`、`_IO_buf_base=/bin/sh`、`vtable=_IO_str_jumps-8`（或 `_IO_wstr_jumps-8` 变体）、`fp+0xe8=system`。
5. 触发 exit/abort/malloc 报错 → `_IO_flush_all_lockp` 沿 `_IO_list_all → _chain → _chain->_chain` 两级索引到 fake FILE → `_IO_OVERFLOW` → `_IO_str_finish` → `system("/bin/sh")`。
6. 调试核对（原文截图）：`p _IO_list_all` 应为 `main_arena+88`；`p _IO_list_all->file._chain` 为 `main_arena+168`；`p _IO_list_all->file._chain->_chain` 应指向堆上伪造结构。

## PoC

UAF/fastbin attack 造 unsorted bin 的 demo（原文）：

```text
A=alloc(0)
B=alloc(1)
C=alloc(2)
delete(A)
delete(B)
delete(A)
# 此时形成 fastbin attack
A=alloc(0, data=p64(addressof(C)-0x10))  # 修改 fastbin 的 fd 指向 C-0x10
B=alloc(1)
A=alloc(0)

evil=alloc(3, data=p64(0)+p64(0xb1))     # 修改 C 的 size 为 0xb0
delete(C)                                 # 此时 C 将被释放至 unsorted bin
```

fake FILE 字段沿用 `_IO_str_jumps-8` 模板（`_flags=0`、`_mode=0`、`_IO_write_base=0`、`_IO_write_ptr=1`、`_IO_buf_base="/bin/sh"`、`_s._free_buffer=system`）。原文未给出完整 exp 文本（在作者仓库），卡内未复跑。

## 变体与关联

- **主链**：[[binary-pwn-heap-io-str-jumps-finish-free-buffer-system]]（vtable check 机制 + `_IO_str_jumps-8` → `_IO_str_finish` → `_s._free_buffer=system` 主线）。
- **House of Orange 基础**：[[binary-pwn-heap-house-of-orange-unsortedbin-io-list-all-fsop-system]]、[[binary-pwn-heap-house-of-orange-topchunk-fsop-io-list-all-system]]。
- **其他 wide/FSOP**：[[binary-pwn-heap-house-of-cat-wfile-seekoff-wide-vtable-bypass-vtable-check]]、[[binary-pwn-heap-house-of-pig-io-str-overflow-tcache-stashing-freehook-system]]。
- **变体**：`_IO_wstr_jumps - 8` 替代 `_IO_str_jumps - 8`；先申请一次 0x60 块再走 `_chain`（单级）与本题两次 `_chain`；无符号时按 `_IO_file_jumps`/`_IO_wfile_jumps` 偏移推算 `_IO_str_jumps`/`_IO_wstr_jumps`。
- **边界**：依赖 glibc 2.24+ 且 `_IO_str_finish` 仍调 `_s._free_buffer`；`_chain` 索引落点取决于 libc 版本中 `main_arena`/smallbin 槽的偏移（2.27+ 可能有变化）；需要 smallbin 0xb0 槽被受控块占用。

## 检测与防御

- **检测**：`_IO_list_all` 指向 `main_arena+88` 后 `_chain`/`_chain->_chain` 落到 main_arena 内部与堆地址；smallbin 0xb0/0x60 槽出现非正常链表指针；fake FILE 的 vtable 为 `_IO_str_jumps-8`/`_IO_wstr_jumps-8` 类段内错位值；`_s._free_buffer=system`。
- **修复/加固**：升级 glibc 2.28+ 移除 `_free_buffer` 间接调用；消除 UAF/堆溢出；full RELRO/PIE、随机化；malloc_printerr 触发时检查 IO 链表。
- **观念**：vtable 校验只看指针是否落在 vtable 段，合法表+错位槽 + `_chain` 多级索引仍可组合出利用。
