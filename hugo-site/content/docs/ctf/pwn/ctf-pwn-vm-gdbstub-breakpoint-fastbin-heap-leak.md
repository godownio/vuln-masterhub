---
id: ctf-pwn-vm-gdbstub-breakpoint-fastbin-heap-leak
title: VM 越界读 + gdbstub 断点表的 calloc/free：set/del 断点让 8 字节块进入 fastbin，从 fd 泄露出堆指针并回推 code_base
type: scenario
domain: ctf
path: ctf/pwn
technique: vm-gdbstub-breakpoint-fastbin-heap-leak
tags:
- ctf
- pwn
- vm
- heap-leak
- fastbin
- gdbstub
- breakpoint
- out-of-bounds-read
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T19:18:57+08:00'
  notes: 已对照原文与图 19-22 核对：gdb_breakpoint_insert 用 calloc(8,1) 分配 8 字节断点结构、remove 释放但指针数组不清，形成重复释放/fastbin 堆泄漏，用于泄露堆与 libc 地址；未复现；dedup 无同链重复
url: /docs/ctf/pwn/ctf-pwn-vm-gdbstub-breakpoint-fastbin-heap-leak/
draft: false
kb_aliases:
- 断点结构 fastbin 泄露
- gdbstub 断点堆泄露
- calloc(8) free fastbin
- 越界读泄露堆地址
- 断点表堆指针泄露
- 断点分配泄露 code_base
---

## 一句话结论

VM 的 gdbstub 断点实现 `gdb_breakpoint_insert` 用 `calloc(8,1)` 分配 8 字节断点结构、`gdb_breakpoint_remove` 用 `free` 释放；连续 `Z0` 两次、`z0` 两次后，已释放的 8 字节块进入 fastbin，其首 qword（fd）是指向另一空闲块的堆指针。用已获得的越界读原语读出该指针，即得堆地址，再减去固定偏移回推 VM 代码段基址 `code_base`。

## 原理

- **断点分配**：`gdb_breakpoint_insert` 在 16 项的 `ptr[]` 表里找空位，`calloc(8,1)` 一块 8 字节结构存「被替换的原字节 + kind」，把该位置代码字节改成 0x15（NOP），并在 `ptr[]` 记录指针；`gdb_breakpoint_remove` 找到对应项后恢复原字节、`free(ptr[i])` 并清空表项。
- **fastbin 链**：glibc 的 `calloc(8)` 走最小 fastbin（chunk 0x20）。`free` 后块首写入指向 fastbin 中下一块的 fd 指针（或链头）。两次 set + 两次 del 后两个空闲块串成链，块首的 fd 就是堆内另一块的地址——一个堆指针。
- **越界读可达**：代码段是 `calloc(0x1000)` 的块，其后分配的就是断点结构等堆块；之前得到的越界读原语以 `code_base` 为 0 点、32 位有符号偏移寻址，读出 `code_base + 0x1050` 处的 DWORD（恰是某空闲块 fd/指针位置）即得到 `leak_heap`。
- **回推基址**：该堆布局下 `leak_heap = code_base + 0x1020`（原文运行输出：leak_heap 0x12100a0、code base 0x120f080），故 `code_base = leak_heap - 0x1020`，之后所有越界偏移都可换算成绝对地址。
- **为什么需要它**：VM 只有 32 位相对偏移（正/负各一支），没有堆基址就不知道代码段绝对地址，无法与 GOT/BSS 等绝对地址做换算。

## 触发条件

- 目标提供一个有堆分配/释放副作用的辅助功能（如 gdbstub 断点表），且分配大小落在 fastbin；
- 已有相对某个 0 点的越界读（本卡接自修改字节码的越界读写）；
- 堆布局稳定（代码段块与断点块距离固定，或可扫范围）；
- 运行环境为 glibc fastbin（原文时间为 2018 年前后的 glibc；2.26+ 有 tcache、2.32+ 有 safe-linking，原理仍适用但需按目标 libc 调整，见边界）。

## 利用步骤

1. 在 IDA 里看 `calloc`/`free` 的调用者：断点插入/删除各调一次（`calloc(8)` / `free(ptr[i])`），确认断点结构 8 字节、表 16 项。
2. 用 `Z0` 在代码区两个偏移（如 0x64、0x68）各下一断点（各分配一个 8 字节块）。
3. 用 `z0` 依次删掉它们（各 free 一次），让这两个块进入 fastbin，块首写入 fd 指针。
4. 把越界读壳写到代码区（`M`），用 `Z0` 在壳尾下断点、`c` 运行到壳尾、`g`/`p` 读 R15：读 `code_base + 0x1050` 得到 `leak_heap`。
5. 计算 `code_base = leak_heap - 0x1020`，后续用该基址把 GOT/BSS/目标地址换算成相对偏移。

## PoC

```python
# leak heap（原文 exp 片段：PC 为壳写入位置；set_break/del_break 对应 Z0/z0，cont 对应 c）
payload = arbitrary_read(0x1050, PC)      # 读 code_base+0x1050 处的 fd/堆指针到 R15
PC = store(0, payload)                     # M 包写入代码区，返回壳尾地址
set_break(PC)                              # 壳尾断点，c 后停在这里
set_break(0x64)                            # calloc(8) 两个断点块
set_break(0x68)
del_break(0x64)                            # 各 free 一次 -> fastbin fd
del_break(0x68)
cont()                                     # 运行自修改读壳直到壳尾断点
del_break(PC)
leak_heap = get_reg(0xf)                   # 取 R15
code_base = leak_heap - 0x1020

# 原文运行输出（截图）：
# leak_heap: 0x12100a0   code base: 0x120f080   （差值 0x1020）
```

## 变体与关联

- 变体：任何「攻击者可触发的 8 字节级分配/释放」都可替代断点表（如临时对象、回调注册）；只要 free 后的 fd/next 落在越界读范围内即可。
- 变体：若能越界读到相邻大块头（size 字段）或 unsorted bin 的 main_arena 指针，也可直接泄露 libc。
- 关联：[[ctf-pwn-vm-self-modifying-bytecode-parse-exec-mismatch-oob-rw]]（越界读原语来源）、[[ctf-pwn-embedded-gdbstub-rsp-protocol-vm-drive]]（Z0/z0/c 与 M 包）、[[ctf-pwn-vm-32bit-oob-rw-code-end-push-freehook]]（用本卡的 code_base 继续劫持 free_hook）。
- 边界：0x1050/0x1020 是该题堆布局偏移；原文环境为 2018 年前后的 glibc（fastbin 语义、无 tcache/safe-linking）。glibc 2.26+ 的 tcache `next` 同样在块首且是指针；2.32+ 带 safe-linking（stored = next ^ (chunk>>12)），读到后需按目标 libc 规则还原。

## 检测与防御

- 根因防御仍是修越界读写（见关联卡）；断点结构等辅助对象避免使用可预测的堆布局。
- 攻击面防御：不要对不可信输入开放任意断点插入/删除（Z0/z0），或把断点表放到 VM 访存到不了的映射。
- 检测：VM 执行期间异常读越界地址（0x1000 块外）或在代码区外连续触发断点分配/释放。
