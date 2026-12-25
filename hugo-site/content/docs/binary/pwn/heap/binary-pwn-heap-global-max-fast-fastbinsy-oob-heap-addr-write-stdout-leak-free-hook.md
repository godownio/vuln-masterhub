---
id: binary-pwn-heap-global-max-fast-fastbinsy-oob-heap-addr-write-stdout-leak-free-hook
title: 放大 global_max_fast 后用大 chunk 使 fastbinsY 数组越界写堆地址：unsorted bin attack 覆写阈值，按 size=(target-(main_arena+8))/8*0x10+0x20 选块命中 stdout/_IO_list_all/__free_hook
type: scenario
domain: binary
path: binary/pwn/heap
technique: global-max-fast-fastbinsy-oob-heap-address-write
tags:
- pwn
- heap
- glibc223
- global-max-fast
- fastbin
- unsorted-bin
- arbitrary-write
- stdout
- io-list-all
- free-hook
affected_versions: glibc 2.23（64 位，原文分析源码版本）
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1324
  verified_at: '2026-12-16T16:01:13+08:00'
  notes: 已对照原文全文核对（本文无图片，img 目录为空）：set_max_fast/global_max_fast 默认 0x80、malloc/free 的 fastbin 分支、fastbin_index=(sz>>4)-2、fastbinsY[NFASTBINS=10]、unsorted bin attack 写不可控大值放大 global_max_fast、公式 fastbin_ptr=main_arena+8 / idx=(target-fastbin_ptr)/8 / size=idx*0x10+0x20、目标 stdout/_IO_list_all/__free_hook 及三例（heap_master、baby_arena、zerostorage）细节均与原文一致。已按规则 Edit 删除正文中的赛事名称及届次标注，PoC 保留题名作证据。affected_versions 保留 glibc 2.23（64 位，原文明确以 libc-2.23 源码分析）；无 CVE，无 sources 字段，路径 binary/pwn/heap 合法（domain=binary），无比赛名；dedup 判 new（0 duplicate/likely_duplicate），related 的 House of Corrosion 等为 2.27/2.29 或特定题解，差异成立；dup-scan.json 无本篇 pair。未验证点：原文未给完整 exp，未实机复现。
url: /docs/binary/pwn/heap/binary-pwn-heap-global-max-fast-fastbinsy-oob-heap-addr-write-stdout-leak-free-hook/
draft: false
kb_aliases:
- global_max_fast 利用
- global_max_fast attack
- fastbinsY 数组越界写
- unsorted bin attack 改 global_max_fast
- 任意地址写堆块地址
- global_max_fast 任意写
- stdout 字段改 write_base write_ptr read_end 任意读
---

## 一句话结论

当漏洞只能做「往任意地址写一个不可控大值」（典型是 unsorted bin attack 写入 main_arena 指针）时，可把 `global_max_fast` 从默认 0x80 改成一个巨大值，此后释放一个由攻击者选定 size 的 chunk 也会走 fastbin：`fastbin_index(size)=(size>>4)-2` 让 `&fastbinsY[idx]` 冲出 `main_arena.fastbinsY[NFASTBINS]` 数组，于是 free 该 chunk 就把它的堆地址写到 `main_arena+8+idx*8` 这个越界位置——按 `idx=(target-(main_arena+8))/8`、`size=idx*0x10+0x20` 反推尺寸即可命中 `stdout`/`_IO_list_all`/`__free_hook` 等目标（写进去的值是堆块地址），再用 stdout 字段改 `_IO_write_base/_IO_write_ptr/_IO_read_end` 做任意读、`_IO_list_all` 做 FSOP、或 `__free_hook`+UAF 改 fd 写 system。

## 原理

- **global_max_fast 的语义**：glibc `set_max_fast(s)` 定义 `global_max_fast = (s==0) ? SMALLBIN_WIDTH : ((s + SIZE_SZ) & ~MALLOC_ALIGN_MASK)`，在 `malloc_init_state` 中初始化，默认值 `DEFAULT_MXFAST=0x80`（64 位）。`malloc` 里 `if ((unsigned long)(nb) <= (unsigned long)(get_max_fast()))` 才走 fastbin 分支；`free` 里 `if ((unsigned long)(size) <= (unsigned long)(get_max_fast()))` 才把它挂进 fastbin（其后会检查 next chunk 的 size 与 fasttop 是否等于自己以拦 double free）。
- **越界的根因**：`fastbin_index(sz) = ((unsigned int)(sz) >> (SIZE_SZ==8 ? 4 : 3)) - 2`，`fastbin(av, idx) = av->fastbinsY[idx]`；`main_arena`（`malloc_state`）里的 `mfastbinptr fastbinsY[NFASTBINS]`，`NFASTBINS = fastbin_index(request2size(MAX_FAST_SIZE)) + 1`（10 项）。`global_max_fast` 被放大后，`idx` 不再被限制在数组内，`fb = &fastbinsY[idx]` 指向 `main_arena` 之后的任意 libc 地址，`free` 时 `p->fd = old; *fb = p;` 就把 chunk 指针写到那里。
- **写入值不可控但地址可控**：写进去的是被释放 chunk 的地址（堆地址）；若漏洞还能 UAF 改该 chunk 的 `fd`，再 `malloc` 一次即可把 `fd` 指定的任意值写进目标（次生任意写）。
- **换算公式**（`fastbin_ptr = main_arena + 8` 为 `fastbinsY[0]` 地址，`idx` 从该处起每个槽 8 字节、每档 size 0x10）：
  ```python
  fastbin_ptr = libc_base + libc.symbols['main_arena'] + 8
  idx = (target_addr - fastbin_ptr) / 8
  size = idx * 0x10 + 0x20
  ```
  释放一个 `size` 等于该值的 chunk 即把堆块地址写到 `target_addr`。
- **为何要先用 unsorted bin attack**：它把 `bck = victim->bk`（可控）处写入 `unsorted_chunks(av)`（main_arena 内地址，是个很大的值）——`target` 设成 `global_max_fast` 即可一次完成放大；且写入值不可控、来源是 main_arena 地址，恰是「只能写不可控值」场景的典型。
- **常见目标**：
  - `stdout`/`stdin`/`stderr`：改 `_IO_write_base`/`_IO_write_ptr`/`_IO_read_end` 等字段 → 任意地址读（如 heap_master 让 write_base/read_end 指向含 libc 指针的 unsorted chunk、write_ptr 指向其结束，下一次 printf 即把 libc 地址输出）；
  - `_IO_list_all`：伪造 `_IO_FILE` 结构 → `IO_file`/house of orange 式 FSOP；
  - `__free_hook`：写入堆地址后，再用 UAF 把该堆块 `fd` 改成 `system`/one_gadget 并 malloc 出来，令 `__free_hook` 最终等于 system，再 free 带 `/bin/sh` 的块得 shell。
- **前提**：首先要泄露 libc 地址（否则如 heap_master 需爆破 4 bit）；同时能把 chunk 以攻击者指定的 size 释放。

## 触发条件

- glibc 2.23（64 位，原文分析版本；后续版本引入 tcache 但思路同）存在 unsorted bin attack 类「写任意地址一个不可控大值」的漏洞；
- 能控制被释放 chunk 的 size（题目允许任意 size 或可 merge 出足够大块）；
- 已获得 libc 地址（或可对 bk 低 2 字节部分覆写，低 12 字节固定只需爆破 4 bit）；
- 可反复申请/释放（heap_master 借助 mmap 大区间伪造 chunk 且释放后仍可 edit，形成准 UAF）。

## 利用步骤

1. **泄露 libc**：释放大块进 unsorted bin 读出 `main_arena` 指针（或如 heap_master 先用它来改 stdout 再读）。
2. **放大 global_max_fast**：把 unsorted bin 中 victim 的 `bk` 改成 `global_max_fast - 0x10`，再 `malloc` 同尺寸块触发 unsorted bin attack → `global_max_fast = &main_arena.unsorted_chunks`（大值）。若无法完整写 bk（如只能写低 2 字节且不知道 libc 基址），堆喷/爆破 4 bit（低 12 字节确定）。
3. **选目标并算 size**：用上方公式算 `size = ((target - (main_arena+8)) / 8) * 0x10 + 0x20`。示例：`target=_IO_list_all`、`__free_hook`、`stdout` 某字段等；注意目标越远 size 越大（如 heap_master 的 `__free_hook` 需 `0x3920`，zerostorage 限 0x1000 时可 merge 到 0x2000 才能落到 `_IO_list_all`）。
4. **释放该 size 的 chunk**：此时它已 ≤ 放大后的 `global_max_fast`，free 走 fastbin 越界写，把 chunk 地址写进目标字段。
5. **按目标推进**：
   - stdout：用越界写把 `_IO_write_base` 与 `_IO_read_end` 设为含 libc 指针的已释放 unsorted chunk 地址、`_IO_write_ptr` 设为该 chunk 结束处，调用 printf/puts 即泄 libc；之后可再用 formula 对 `__free_hook` 写堆地址；
   - `_IO_list_all`：伪造 chunk 内 `_IO_FILE`（如 `_flags`、vtable 指到受控 fake vtable），再 free+触发 flush 走 house of orange 式 FSOP；
   - `__free_hook`：目标被写入一个堆地址（chunk A），再 UAF 改 chunk A 的 `fd` 为 `system`（或 one_gadget），`malloc` 申请出 A 后 `__free_hook` 写入 system；最后释放内容为 `/bin/sh` 的块得 shell。
6. 触发阶段（如 baby_arena）因 `global_max_fast` 极大，任意 malloc 都可能按 fastbin 处理，随便申请一个块即可触发 IO flush。

## PoC

原文章节为多道堆题的剖析（heap_master、baby_arena、zerostorage），未给完整 exp；关键代码片段：

```python
# 由目标地址反推要 free 的 chunk size（64 位 glibc 2.23）
fastbin_ptr = libc_base + libc.symbols['main_arena'] + 8   # fastbinsY[0]
idx  = (target_addr - fastbin_ptr) / 8
size = idx * 0x10 + 0x20
# 例：heap_master 打 __free_hook 用 size=0x3920；baby_arena 把 global_max_fast 覆盖为 b"admin" 的 ASCII 0x6E696D6461
```

```text
# baby_arena：global_max_fast 被写成 0x6E696D6461（"admin"/"clientele" 不可控写入），
# 按偏移 free 一个 size 使 fastbinsY[idx] 落到 _IO_list_all，malloc 出来伪造 IO_file 后重新 free 回 _IO_list_all，
# 再 malloc 任意大小触发 FSOP/IO flush 拿 shell
```

```text
# heap_master：mmap 0x10000 区域内伪造 chunk 释放进 main_arena（准 UAF）→
# edit 改 bk 低 2 字节为 global_max_fast-0x10，爆破 4 bit 完成 unsorted bin attack →
# fastbinsY 越界写改 stdout._IO_write_base/_IO_write_ptr/_IO_read_end 泄 libc →
# 再以 size=0x3920 把堆地址写进 __free_hook → UAF 改 fd=system → malloc → free 触发 system
```

## 变体与关联

- **同原语系统化版本**：[[binary-pwn-heap-house-of-corrosion-global-max-fast-stderr-iostr-overflow]]（glibc 2.27/2.29：`size=(target-fastbinY)*2+0x20` 精确写任意地址 + transplant）；[[binary-pwn-heap-house-of-corrosion-fastbiny-oob-io-list-all-null-fp]]（`size=(target-top)*2-0x10`，写 `_IO_list_all`/printf 表）；[[binary-pwn-heap-house-of-husk-largebin-global-max-fast-printf-spec-trigger]]、[[binary-pwn-heap-house-of-husk-printf-arginfo-table-global-max-fast-onegadget]]（放大后改写 printf 注册表）。
- **2.23 具体题解**：[[binary-pwn-heap-unsorted-bin-global-max-fast-bss-fake-fastbin-free-hook]]（unsorted bin attack 放大 global_max_fast 后 BSS 假 fastbin 覆盖 ptr 数组改 `__free_hook`）。
- **无需 global_max_fast 的同类「写不可控值」原语**：[[binary-pwn-heap-unsorted-bin-attack-arbitrary-address-write]]（unsorted bin attack 基础）。
- **stdout 任意读字段语义**：[[binary-pwn-heap-botcake-io-leak-environ-stack-orw]]（`_IO_write_base/_IO_write_ptr` 区间写出缓冲内容泄 environ）；[[binary-pwn-heap-largebin-stdout-flags-heap-addr-writebase-nullbyte-leak]]。
- **漏洞前提对照**：本方法适用于「任意写不可控值」；若写值可控（如 heap_master 中若可自由编辑 fd）则直接用 fastbin attack/house of roman 更快。

## 检测与防御

- 本题属漏洞利用手法，防御侧重 glibc 抗利用：升级 glibc（2.27+ 引入 tcache、2.29/2.32 增加 safe-linking 与 vtable check，增大此路利用难度）；
- 题目/业务侧：释放后指针清零（防 UAF）；`global_max_fast` 不可被非初始化路径改写；对 unsorted bin 的 bk 做完整性校验（glibc 2.29 起 `bck->fd == victim` 检查可拦 unsorted bin attack）；
- 检测/调试：glibc 报 `malloc(): memory corruption (fast)` 或 `free(): invalid next size (fast)` 时检查 `global_max_fast` 是否异常巨大（应 <=0x80）；监控 fastbinsY 数组越界写入（fastbin_index 超过 10）。
