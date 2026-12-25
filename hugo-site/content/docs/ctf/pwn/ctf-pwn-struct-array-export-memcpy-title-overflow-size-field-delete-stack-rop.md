---
id: ctf-pwn-struct-array-export-memcpy-title-overflow-size-field-delete-stack-rop
title: 结构体数组导出用固定 0xff memcpy 写 title(31)/description(127) 小字段：溢出覆盖相邻结构 size 字段为 0x300，delete 按该 size 从堆 memcpy 到栈无上限校验 → 栈溢出 ROP
type: scenario
domain: ctf
path: ctf/pwn
technique: struct-array-export-memcpy-overflow-size-field-delete-stack-rop
tags:
- ctf
- pwn
- struct-overflow
- memcpy
- stack-overflow
- rop
- size-field
- heap
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1404
  verified_at: '2026-12-20T03:48:03+08:00'
  notes: 已对照原文及图片核对（结构字段尺寸、export 0xff memcpy、delete 未校验 size 栈拷贝、main 退出路径红鲱鱼截图、PoC）；未实测
url: /docs/ctf/pwn/ctf-pwn-struct-array-export-memcpy-title-overflow-size-field-delete-stack-rop/
draft: false
kb_aliases:
- 导出 memcpy 0xff 溢出
- 结构体数组 title description 溢出
- size 字段被改 delete 栈溢出
- delete 未检查 size
- paper book 结构体溢出
- 改相邻结构 size 栈拷贝 ROP
---

## 一句话结论

paper/book 结构体数组的「导出」功能固定用 `memcpy(dst, src, 0xff)` 拷 content/title/description：content 255 字节刚好，但 paper.title 只有 31、description 只有 127 字节，0xff 拷贝越过本结构覆盖相邻结构的字段（尤其第四字节的 content size）；「delete」再把结构体复制到栈时用该 size 作 `memcpy` 长度且不校验上限，把 size 改成 0x300 就从堆上多拷出一段到栈、覆盖返回地址成 ROP（配合同题 strncmp 泄漏拿 PIE/libc 基址）。

## 原理

- **结构体布局**（按原文描述）：content 255 字节；第 4 字节存 `strlen(content)` 得到的 size；title 31 字节；description（paper 127 字节 / book 255 字节）。数组连续存放。
- **导出时的定长 memcpy 溢出**：export book→paper 先 `paper.size = book.size`，再 `memcpy(paper.content, book.content, 0xff); memcpy(paper.title, book.title, 0xff); memcpy(paper.description, book.description, 0xff);`。对 31 字节的 title / 127 字节的 description 用 0xff 长度写，超出部分覆盖下一个结构体的字段（size 与 content 开头）；export paper→book 同理。
- **delete 的栈溢出**：delete 在栈上开辟「结构体大小」的局部空间，`memcpy(stackbuf, &obj, obj.size)` 把目标结构拷上去后 `memset` 原内存——但忘记检查 `size` 是否 ≤ 结构体大小（原文标图注：没有判断 content 的 size 大小就直接 memcpy）。把 size 改成 `0x300` 等大值后，源地址（堆上结构体及其后数据）被整段拷到栈上，越过栈缓冲覆盖保存的返回地址/栈帧。
- **ROP 布置**：先通过同题 `proofread` 的 strncmp 泄漏拿 PIE 基址与 libc 地址（见关联卡）；把 ROP 链写进被导出结构之后的字段/下一个结构，令 delete 时栈上返回地址指向 gadget 链（原文 payload 里写好 stack pivot + libc gadget）。
- **另发现的红鲱鱼**：main 的退出路径 (`if (v8=='q')` → `free(global_fk_vuln)` → 循环退出后 `((void(*)(...))(global_fk_vuln+32))(tmp)`) 看似可任意执行函数指针，但原文审后判为利用不了，最终利用链不经过它。

## 触发条件

- 定长 `memcpy`/`strcpy` 长度大于目标结构体字段实际大小（特别是小字段 title/description），且结构体在数组/堆上相邻，溢出可覆盖相邻结构的长度字段。
- 存在按结构内长度字段做栈拷贝且无上限校验的路径（delete/print/export）。
- 有地址泄漏（PIE/libc）以构造 ROP。
- 能选择导出源/目标下标与写入内容（content/title/description 均可控）。

## 利用步骤

1. 逆清结构体布局（content 255、size 在第 4 字节、title 31、description 127/255）与各菜单功能。
2. 先用 proofread 的 strncmp 空串 + 大 n 泄漏 PIE 基址与 libc 地址。
3. 构造 book：content 255 字节、title 31 字节、description（255）在越过自身 127 字节边界后放 `p32(0) + p32(0x300)` 等（覆盖相邻 paper 的 size 为 0x300，以及其他控制字段）；把这个 book export 到目标 paper（如 export(book1→paper1)），让 0xff 的 title/description 拷贝把相邻 paper 的 size 改写。
4. 在另一个结构（如 book3 的 description，或相邻 paper 的 content）里布置 ROP 链（pivot + libc gadget 等），再 export 到目标 paper，使 delete 时从源结构拷贝到栈的 0x300 字节包含该 ROP。
5. 触发 delete 该 paper（`7 → 选 paper → 选下标`）：栈上返回地址被 ROP 覆盖，函数返回进入 ROP 拿 shell。

## PoC

```python
# 原文 exp 的关键步骤（下标/数值为原文示例）
inn(3, 1, b'a'*0xff, b'b'*0x1f,
    b'c'*0x80 + p32(0) + p32(0x300) + cyclic(0x77))   # book1：description 尾部改相邻 size
inn(2, 2, cyclic(1), b'q'*0x1f, cyclic(1))              # paper2
rop = b'a'*120 + p64(pbase+0x203000+0x100) + cyclic(8) + p64(pbase+0x203000+0x100) + b'a'*8 + p64(base+0x4647c)
inn(3, 3, cyclic(0xff), b'b'*0x1f, rop)                 # book3：放 ROP
export(4, 1, 1)      # book1 -> paper1，0xff memcpy 溢出改 size
export(4, 3, 2)      # book3 -> paper2，布置 ROP 数据
# delete: 菜单 7 -> 选 paper -> 选 2
```

## 变体与关联

- 关联：[[ctf-pwn-strncmp-empty-string-large-n-stack-disclosure]]（同题泄漏：PIE/libc 基址）、[[ctf-pwn-base64-decode-length-mismatch-memcpy-overflow]]（长度错配 memcpy 栈溢出）、[[binary-pwn-heap-alloc-0x1c-edit-limit-0x28-chunk-funcptr-backdoor]]（固定长度 memcpy 溢出错块改函数指针）、[[binary-pwn-stack-sparse-word-write-struct-field-rewrite-ret2libc]]（改结构字段控栈溢出）。
- 变体：size/len 字段可换成 flags、count；栈拷贝点可为 delete/print/export/序列化；溢出目标是相邻结构的长度字段或函数指针；0x300 大小按 ROP 长度与栈布局调整。
- 边界：需要连环可控（能写 title/description 且能触发导出）；若结构体不连续或被堆随机化/mmap 隔离需另评估；有 canary 时需先泄漏 canary（同题通过 proofread/其他读）。

## 检测与防御

- 审计：`memcpy(dst, src, CONST)` 中 CONST 是否大于 dst 实际字段大小；结构内长度字段是否校验上界（`size <= sizeof(struct)`）；`memcpy(stackbuf, ..., obj.size)` 类栈拷贝必查。
- 防御：用 `sizeof(dst)` 而非常量；所有长度字段在读入/拷贝时 clamp；栈拷贝前校验；开启 PIE/ASLR/canary/RELRO；用 `strlcpy`/编译期 `__builtin_object_size`。
- 检测：导出/导入后相邻结构字段（size 等）被非预期修改；单次功能触发超大长度 memcpy（0x300 量级）导致栈破坏；程序崩溃时的栈回溯异常。
