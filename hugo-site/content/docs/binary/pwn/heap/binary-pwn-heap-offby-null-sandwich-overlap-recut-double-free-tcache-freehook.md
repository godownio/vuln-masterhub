---
id: binary-pwn-heap-offby-null-sandwich-overlap-recut-double-free-tcache-freehook
title: off-by-null 夹心饼合并再切割：两个索引指向同一物理块实现 double free，tcache 投毒 __free_hook 打 one_gadget
type: scenario
domain: binary
path: binary/pwn/heap
technique: offby-null-sandwich-overlap-recut-double-free-tcache-freehook
tags:
- pwn
- heap
- off-by-null
- chunk-overlap
- double-free
- tcache
- free-hook
- one-gadget
- glibc-2.27
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1266
  verified_at: '2026-12-14T18:50:48+08:00'
  notes: 已对照原文与图01-06核对：read_content 逐字节读后 a1[v3]=0;a1[a2]=0 的 off-by-null（图05）、free 合并 set_foot 自动写 prev_size、夹心饼布局与二次切割双索引 double free、puts 泄露 main_arena、free 前 memset 故用 one_gadget 均与原文一致。修正：原文收尾为三次 malloc(0x10)（前两次消耗自环并投毒 fd，第三次返回 __free_hook 写 one_gadget），原卡两次 malloc 的表述已改正。原文未明确受影响版本，未设 affected_versions。未验证点：未复现。
url: /docs/binary/pwn/heap/binary-pwn-heap-offby-null-sandwich-overlap-recut-double-free-tcache-freehook/
draft: false
kb_aliases:
- 夹心饼攻击
- sandwich overlap
- off-by-null 合并重叠
- 二次切割双引用 double free
- overlap chunk double free
- 系统写入 prev_size
---

## 一句话结论

程序的内容读取函数在定长读取后额外写一个 `\x00`（`a1[a2]=0`），对 `malloc(0xf8)`（chunk size 0x101）即 off-by-null 清掉下一块的 `PREV_INUSE`；利用 free 时 glibc 自动把合并后大小写进下一块 `prev_size`（低字节为 `\x00`，无法用会截断的输入直接写）得到 `0x200` 的 prev_size，再让中间块 off-by-null 使第三块误认为前块空闲，free 第三块向后合并成 0x300 大块；从大块二次切割后同一物理块被两个索引引用，等价 double free，最后 tcache 投毒 `__free_hook` 写 one_gadget 取 shell。

## 原理

- **off-by-null 来源**：`read_content(a1,a2)` 逐字节读到 `\x00`/换行/长度上限后执行 `a1[v3]=0; a1[a2]=0;`——第二次写固定落在第 `a2+1` 字节，对请求 `0xf8`（chunk 0x100，size 字段 0x101）正好清掉下一个 chunk size 的最低字节，`0x101 → 0x100`，`PREV_INUSE` 被清除。
- **为什么需要"系统写入 prev_size"**：要让 free 时的向后合并成立，第三块的 `prev_size` 必须等于前两块之和 `0x200`；但 `0x200` 的小端低字节是 `0x00`，而输入函数遇 `\x00` 即截断，攻击者无法直接写。做法是先 free 第一块、再 free 第二块：第二次 free 与第一块向后合并，glibc 的 `set_foot` 自动把合并后的 `0x200` 写进第三块的 `prev_size`，低字节由系统写入。
- **夹心饼布局**：`free1 — used2 — used3`（第一块已释放、后两块在用）。从合并区重新切出三个块后，used2 的 off-by-null 清掉 used3 的 `PREV_INUSE`，使 glibc 认为 used2 已释放且大小为 0x100、prev_size 为 0x200；free(used3) 时向后合并（unlink 掉"空闲"的 used2 与 free1），得到一个 0x300 的大空闲块。
- **二次切割造双引用**：从 0x300 大块里按 0x100 切割两次，第一次切出 used1、第二次切出与 used2 同址的新块——于是 used2 的物理内存同时被两个不同的程序索引持有，两个索引各自 free 即等价 double free（不触发单块 double free 检测）。
- **收尾**：两个索引 free 后 tcache 链自环，前两次 `malloc(0x10)` 消耗自环并把 fd 改写为 `__free_hook`，第三次 `malloc(0x10)` 返回 `__free_hook`，写入 one_gadget；free 触发。原文特别说明该题 free 时会对块内容 `memset(0)`，`system("/bin/sh")` 的参数字符串会被清掉，因此用 one_gadget 而不是 system。
- **泄露**：重切出的块里残留 unsorted bin 的 `main_arena` 指针，用 puts/show 读出，减 `__malloc_hook` 相关偏移得 libc base（原文 `-0x60-0x10` 后对 `__malloc_hook` 求基址）。

## 触发条件

- glibc 2.27 级环境（tcache 无 key/safe-linking；`__free_hook` 存在），chunk 申请上限约 0xf8、数量约 10 个。
- 读取函数在定长读取后多写 1 字节 `\x00`，可覆盖下一块 size 低字节（off-by-null）。
- 程序 free 后会 `memset` 块内容（影响收尾方式，需改用 one_gadget）。
- 有 puts/show 等输出能力用于泄露；PIE/Full RELRO 不影响本链（泄露的是 libc）。

## 利用步骤

1. 申请 10 个块并释放部分填满 tcache，再按原文顺序 free 前两块，让 glibc 自动把合并大小 `0x200` 写入第三块 `prev_size`。
2. 从 tcache/unsorted 重新切出三块（对应 `free1 — used2 — used3` 布局），确认 used3 的 `prev_size=0x200`。
3. 对 used2 用 `0xf8` 字节输入触发 off-by-null，清掉 used3 的 `PREV_INUSE`。
4. free(used3) 向后合并出 0x300 大块；再从大块按 0x100 切割两次，得到与 used2 同址的第二个索引。
5. 对两个索引 free 形成 tcache dup；前两次 `malloc(0x10)` 消耗自环并把 fd 改为 `__free_hook`，第三次 `malloc(0x10)` 返回 `__free_hook` 写入 one_gadget；free 触发。
6. 泄露：重切块中残留的 `main_arena` 指针用 puts 读出，算 libc base 后再执行第 5 步。

## PoC

```python
# 精简自原文 exp（Python2 + pwntools），关键顺序
# 1) 布局：10 个 0x100 块；free(1)、free(2) 让 glibc 自动向 chunk3 写 prev_size=0x200
clear_tcache(10, 0x2, 'a')
fill_tcache(3, 10)          # free 3..9
free(0); free(1); free(2)   # free(2) 与 free(1) 合并 -> set_foot 写 0x200
# 2) 重新切出 free1/used2/used3（'7'/'8'/'9'）
clear_tcache(7, 0x2, 'b')
malloc(0x2, '7'); malloc(0x2, '8'); malloc(0x2, '9')
# 3) 对 '8' 用 0xf8 字节触发 off-by-null；free('9') 合并出 0x300
# 4) 从大块二次切割，得到与 '8' 同址的新索引 -> 两索引 free 形成 dup
# 5) tcache fd = __free_hook；前两次 malloc(0x10) 消耗自环，第三次写 one_gadget；free 触发
malloc(0x10, p64(free_hook)); malloc(0x10, p64(free_hook))
malloc(0x10, p64(onegadget))
free(9)
```

## 变体与关联

- 与库内 off-by-null 系列卡（glibc 2.28 prev_size unlink overlap、2.31 off-by-null 无 UAF overlap、smallcontainer 两段 off-by-null）同族：都靠清 `PREV_INUSE` + 伪造 `prev_size` 触发向后合并；本卡的特点是**合并后二次切割制造"两个索引同一块"的 double free**，并用系统写入 `prev_size` 绕过输入不能写 `\x00` 的限制。
- 无 tcache 的旧版本可把"双索引"换成 fastbin dup；2.29+ 有 tcache key 时需先清 key，2.32+ 需处理 safe-linking。
- 同类输入函数（遇 `\x00` 截断后补 NUL）是 off-by-null 的高发形态，审计时注意 `buf[len]=0` 的 len 是否等于分配大小。

## 检测与防御

- 读取函数用 `read` 返回值作为终止位置，且最后写入位置不超过分配长度（`if (n < size) buf[n]=0;`）。
- 升级 glibc 2.29+（tcache key）、2.32+（safe-linking）、2.34+（移除 hooks）。
- 编译期开启 PIE/Full RELRO 增加泄露与收尾难度；对 free 后 memset 的行为不要作为唯一防线。
