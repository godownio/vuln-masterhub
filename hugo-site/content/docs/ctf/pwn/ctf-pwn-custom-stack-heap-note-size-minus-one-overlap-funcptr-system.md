---
id: ctf-pwn-custom-stack-heap-note-size-minus-one-overlap-funcptr-system
title: 自实现栈上堆 Note 大小 -1 整数溢出：0 字节分配后结构体重叠覆写 Print 函数指针 getshell
type: scenario
domain: ctf
path: ctf/pwn
technique: custom-stack-heap-note-size-wrap-overlap-funcptr-system
tags:
- pwn
- heap
- custom-allocator
- integer-overflow
- uaf
- overlap
- function-pointer
- info-leak
- libc-database
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1068
  verified_at: '2026-12-11T15:08:35+08:00'
  notes: 已对照原文全文核对（本文无图片）：ta_init(CustomHeap,&limit,0xa,0x10,8)、_Author 0x38布局、NoteSize=-1使ta_alloc(0)、NoteSize>0x100时写255字节、delete后Note指针未清、0字节块与第二个作者结构体重叠、%s连带打印Note指针泄露栈、Note=栈-8泄露PrintNote得PIE(0x1219)、Note=GOT puts经libc database匹配libc6_2.27-3ubuntu1.4(puts 0x80aa0)、最终cyclic(0x20)+stackleak+Age+system+/bin/sh触发Print(Note)均与原文完整exp一致；dedup最近候选binary-pwn-heap-custom-allocator-negative-size-alignment-overflow为对齐回绕另一机制，非同一链；未独立复现
url: /docs/ctf/pwn/ctf-pwn-custom-stack-heap-note-size-minus-one-overlap-funcptr-system/
draft: false
kb_aliases:
- 自定义堆管理器整数溢出
- ta_alloc 0 字节分配
- NoteSize -1 堆溢出
- 结构体函数指针覆盖 system
---

## 一句话结论

题目用栈数组模拟自实现堆（`ta_init/ta_alloc/ta_free`），添加作者时 Note 大小可控：传 -1 使 `ta_alloc(NoteSize+1)` 回绕为 `ta_alloc(0)` 返回有效指针，而写入循环因 `NoteSize > 0x100` 仍可写至多 255 字节，从 0 字节块溢出到相邻作者结构体；利用释放后未清理的 Note 指针让 0 字节块与下一个作者结构体重叠，先经不带 `\0` 的 `%s` 打印泄露栈/PIE/libc，最后把结构体中的 `Print` 函数指针覆盖为 `system`、`Note` 指向 `/bin/sh`，`Print(Note)` 触发 getshell。

## 原理

- **模拟堆布局**：`main` 在栈上开 `CustomHeap[14336]`，`ta_init(CustomHeap, &limit, 0xa, 0x10, 8)` 初始化自实现分配器（最多 10 块、0x10 对齐、8 字节头部）；作者结构体 `_Author` 为 0x38 字节：`Name[16]`、`Surname[16]`、`Note` 指针、`Age`、`Print` 函数指针。
- **整数溢出**：`NoteSize` 由无符号的 `get_number()` 读入，`Note = ta_alloc(NoteSize + 1)`；传 `-1` 时 `NoteSize+1` 回绕为 0，分配器返回一个仅含头部的 0 字节块指针。随后 `NoteSize > 0x100` 成立，`n256 = 256`，`get_from_user(Note, 256)` 最多写 255 字节——从 0 字节块开始形成可控堆溢出。
- **重叠成因**：第一次 `add` 的结构体 A 之后紧跟 0 字节 Note，其返回指针恰好是下一个空闲地址；第二次 `add` 的结构体 B 被分配到该地址，覆盖了 0 字节 Note 区域。`delete(A)` 调用 `ta_free(A->Note)` 时释放的正是 B 结构体起始地址，该地址以 0 块身份进入空闲链；再次 `add` 时 `ta_alloc(0)` 又将该地址作为 Note 返回，于是后续写入直接改写 B 的 `Name/Surname/Note/Age/Print` 乃至 B 的 Note 缓冲区。
- **泄露链**：`get_from_user` 写满缓冲区后不补 `\0`，`print_author` 用 `%s` 打印 `Name/Surname` 时会继续打印其后的 `Note` 指针 → 泄露 B 的 Note 缓冲区栈地址；把 B->Note 改为 `栈地址-8`（即 B 结构体 `Print` 字段）→ `%s` 打印出 `PrintNote` 地址，得到 PIE 基址；再把 B->Note 改为 GOT 中 `puts` 地址 → 泄露 libc。题目未提供 libc，用 puts 低 12 位在 libc database 检索匹配（示例 libc6_2.27-3ubuntu1.4，puts 偏移 0x80aa0）。
- **RCE**：最后一次溢出写 `0x20` 填充 + `Note=泄露的缓冲区地址 stackleak` + `Age` + `Print=system`，并把 `/bin/sh\0` 写到偏移 0x38（正好落在 B 的 Note 缓冲区，即 stackleak），随后 `show(B)` 执行 `a->Print(a->Note)` 即 `system("/bin/sh")`。

## 触发条件

- 自行实现的内存分配器（此处为栈上模拟堆），用户可控分配大小，且大小 +1/±1 存在无符号回绕。
- 写入长度与实际分配大小不一致（大小校验用了原始输入而非有效块大小），造成溢出。
- 释放逻辑不清空结构体内指针，或 0 字节分配指针与后续结构体分配地址重叠（分配器首适配 + 8 字节头即可复现）。
- 结构体内含可覆盖的函数指针，且调用约定把可控指针作为第一参数（`Print(Note)`）。
- 输出函数不保证字符串 `\0` 截断，可用于信息泄露。

## 利用步骤

1. 逆向确认结构体布局与 `ta_alloc/ta_free` 语义（有不完整符号/DWARF 时直接恢复 `_Author`）。
2. 风水：`add(..., sz=-1, note 4字节)` 与 `add(..., sz=24, note 24字节)` 各一，观察栈上模拟堆布局，确认 0 字节 Note 指针与第二个结构体重叠。
3. `delete(1)` 释放 A（其 Note 指针即 B 结构体地址），再 `add(1, ..., sz=-1, cyclic(0x20))` 重新拿到该地址作 Note，溢写 B 的 Name/Surname；`show(2)` 在 32 字节后继续打印 B->Note → 栈地址。
4. 溢写 B->Note = 栈地址-8，`show(2)` 打印 `PrintNote` 指针 → PIE 基址（减去符号偏移）。
5. 溢写 B->Note = GOT puts，`show(2)` 泄露 puts → libc database 匹配 libc，算 system。
6. 溢写 B：`cyclic(0x20) + pack(stackleak) + pack(Age) + pack(system) + b"/bin/sh\0"`，`show(2)` 触发 `system("/bin/sh")`。

## PoC

核心载荷（pwncli/pwntools 风格，完整脚本按原文步骤组装）：

```python
add("1"*16, "b"*16, 24, -1, b"1111")          # 作者1：0 字节 Note
add("2"*16, "d"*16, 24, 24, b"s"*24)          # 作者2：结构体落在作者1的 0 字节 Note 处

dele(1)
add("1"*16, "b"*16, 24, -1, cyclic(0x20))     # 溢写作者2 Name/Surname，%s 继续打印其 Note 指针
show(2); stackleak = leak_6bytes()            # 栈地址

dele(1)
add("1"*16, "b"*16, 24, -1, cyclic(0x20) + p64(stackleak-8))
show(2); pie_leak = leak_6bytes()             # PrintNote 指针 → PIE 基址

dele(1)
add("1"*16, "b"*16, 24, -1, cyclic(0x20) + p64(elf.got["puts"]))
show(2); puts_leak = leak_6bytes()            # libc 基址

dele(1)
add("1"*16, "b"*16, 24, -1,
    cyclic(0x20) + p64(stackleak) + p64(18) + p64(system) + b"/bin/sh\x00")
show(2)                                       # Print(Note) → system("/bin/sh")
```

## 变体与关联

- 与库内自研分配器卡（如 `ctf-pwn-custom-freelist-uaf-unchecked-next-arbitrary-alloc-function-table`、`ctf-pwn-double-free-funcptr-table-freehook`）同属「自定义堆 + 函数指针劫持」，本卡入口是「大小 -1 的整数回绕 + 0 字节块与结构体地址重叠」，不是空闲链投毒。
- 变体：`NoteSize+1` 换成其他 ±1/乘法回绕；溢出目标从 `Print` 函数指针换成 GOT/其他回调；无 DWARF 时按调用约定推结构体。
- 关联：不带 `\0` 的读取函数 + `%s` 打印是经典泄露组合；未给 libc 时用泄漏符号查 libc database 或 libc.rip。

## 检测与防御

- 分配大小与写入长度使用一致的有效值；对 `size+1`、`size*n` 做溢出检查，拒绝 0 大小或超限分配。
- 释放后清空指针并校验指针仍属于当前对象/堆区间；分配器校验对齐、范围和块头。
- 敏感函数指针放入只读表或做完整性校验；输出前保证 `\0` 截断。
- CTF 检测思路：菜单题出现自定义 `ta_*` 分配器、可控 size 且存在 ±1 运算、结构体含函数指针时，优先按整数溢出/重叠思路构造。
