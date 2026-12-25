---
id: binary-pwn-heap-cpp-abs-intmin-vtable-2byte-swap-type-confusion-arbitrary-rw
title: C++ 数组对象 vtable 低 2 字节覆写类型混淆（abs(INT_MIN) 索引按 -8 越界写）：StringArray vtable 改成 IntArray，元素读写语义错位实现任意读/写 → 泄 libc/environ → ROP execve
type: scenario
domain: binary
path: binary/pwn/heap
technique: cpp-abs-intmin-negative-index-vtable-swap-type-confusion-arbitrary-rw
tags:
- pwn
- cpp
- heap
- vtable
- type-confusion
- abs-intmin
- arbitrary-read-write
- rop
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1315
  verified_at: '2026-12-16T00:11:31+08:00'
  notes: 已对照原文 babycpp 题 PoC 与文字核对：update_hash 取 abs 遇 INT_MIN（输入 0x80000000 后为 -8）负偏移 2 字节覆写 vtable 低 2 字节，StringArray/IntArray vtable 来回切换（\xe0\x5c / \x00\x5d，两个 vtable 仅个别十六进制位不同需猜第 4 位），show/set 语义错位实现任意读写，泄 ELF 基址（func_addr-0x10C6）、malloc@got→libc、environ→栈，写 ROP execve 拿 shell；dedup 仅自匹配，related 候选为 C++ 栈 vector 卡非同链；三个 wikilink 目标存在；无比赛名，无 sources 字段，domain=binary 与 path 第一段一致；无 CVE/版本。
url: /docs/binary/pwn/heap/binary-pwn-heap-cpp-abs-intmin-vtable-2byte-swap-type-confusion-arbitrary-rw/
draft: false
kb_aliases:
- babycpp
- C++ vtable 类型混淆
- abs(INT_MIN) 负偏移写 vtable
- StringArray IntArray vtable 切换
- 数组对象类型混淆任意读写
---

## 一句话结论

C++ 菜单程序在堆上维护 IntArray/StringArray 两种多态数组对象（带 vtable 指针）；`update_hash` 对索引取 `abs()` 时 INT_MIN 仍为负（输入 0x80000000 后按 -8 处理），负偏移的 2 字节写入落在相邻数组对象的 vtable 指针低字节上；把 StringArray 的 vtable 改成 IntArray 的 vtable（可来回切换）使同一对象的方法按另一套字段语义解释，形成类型混淆，再用元素 set/show 实现任意地址 8 字节读/写，最终泄堆、泄 libc（GOT）、泄栈（environ）并写 ROP 调 execve("/bin/sh",0,0)。

## 原理

- **对象模型**：程序通过哈希标识数组对象；`new_array(1/2)` 创建 Int Array / String Array。两类对象各有一套 vtable（show/set/update 等虚函数），对象头部保存 vtable 指针，元素区保存 int 值或 char* 字符串指针。
- **abs(INT_MIN) 负偏移**：`update_hash(hash, idx, new_hash)` 用 `abs(idx)` 或移位算写入偏移；当 idx=0x80000000（INT_MIN）时 abs 溢出仍为负（原文『输入 0x80000000 后为 -8』），偏移落到对象/相邻对象头部，而不是数组元素区。
- **2 字节 vtable 覆写**：`new_hash` 只写 2 字节（原文 `\xe0\x5c` / `\x00\x5d`），恰好只改 vtable 指针低 2 字节。IntArray 与 StringArray 的 vtable 在同一 ELF 内高 4 字节相同，低 2 字节中有一半固定；原文提到两个 vtable 差在十六进制的某一位、需要『猜第 4 个十六进制的值』（爆破/枚举一个半字节即命中，反复用 `\xe0\x5c` 与 `\x00\x5d` 在两个 vtable 之间切换）。
- **类型混淆→任意读写**：vtable 切换后同一对象的 `show/set` 走另一类的实现——StringArray 把元素当 char* 解引用输出内容，IntArray 把元素当 8 字节整数。于是：
  - `set_int_element(hash, idx, addr)` 把任意地址写入对象的指针字段/元素，
  - `show_str(hash, idx)` 读取该地址处的 8 字节（任意读），
  - 反之把目标地址放入指针字段再用 int 语义写回（任意写）。
- **PoC 链**：先 `new_array(1); new_array(2)`，`set_string_element("\x01",0,0x20,"1"*0x20)`，`update("\x01", 2147483648, "\xe0\x5c")` 把 vtable 换成 Int 类 → `show_int("\x01",0)` 得 heap_addr；把 `heap_addr-offset` 写入元素后用 `show_str` 读函数指针得 ELF 基址（`func_addr-0x10C6`），再读 `malloc@got`（elf_base+0x201FB8）得 libc 基址；同理读 libc 的 `environ` 得栈地址，`set_int_element`+`update_str_element` 在栈上写入 `pop rdi; /bin/sh; pop rsi; 0; pop rdx; 0; execve` 的 ROP 链，退出菜单触发。

## 触发条件

- 程序为 C++ 多态数组/对象容器（不同子类不同 vtable），对象分配在堆上且相邻；
- 存在对用户可控索引取 `abs()`（或无符号/负值校验缺失）的写入函数，`abs(INT_MIN)` 后偏移为负可越界；
- 写入长度可小到只覆盖 vtable 低 2 字节；目标 ELF 未 PIE 或 vtable 高字节一致（可枚举/爆破半字节）；
- 切换 vtable 后两类方法的字段语义不同（如 string 指针 vs int 值）可转化为任意读写；
- 有可用于泄基址/栈的 GOT 与 environ，及可写栈/返回地址。

## 利用步骤

1. 逆向确认数组对象布局、vtable 地址（Int/String 两套）与 `update_hash` 的 `abs()` 实现。
2. 创建两类数组并布局相邻（`new_array(1)`、`new_array(2)`），给字符串数组设一个 0x20 长度元素。
3. `update(hash, 0x80000000, "\xe0\x5c")`：负偏移 2 字节写到相邻对象 vtable 低 2 字节，把 StringArray 改成 IntArray vtable（必要时枚举第 4 个 hex 位）。
4. 用 `show_int` 得 heap 地址；`set_int_element` 写字 / 指针字段，`show_str` 读 `malloc@got` 等 → 得 ELF 基址与 libc 基址。
5. 切回/切去 vtable，读 libc `environ` 得栈地址；用 set/update 把 ROP 链写到栈上。
6. 退出菜单/返回触发栈上 ROP：`pop rdi; /bin/sh; pop rsi; 0; pop rdx; 0; execve` → shell。

## PoC

```python
libc = ctypes.CDLL("./libc-2.23.so")   # 原文用 pwn 脚本 + libc 偏移
new_array(1); new_array(2)
set_string_element("\x01", 0, 0x20, "1"*0x20)
update("\x01", 2147483648, "\xe0\x5c")     # abs(INT_MIN) -> -8, 覆写 vtable 低 2 字节
heap_addr = show_int("\x01", 0)
set_int_element("\x01", 1, hex(heap_addr - offset))
update("\x01", 2147483648, "\x00\x5d")     # 切到另一 vtable
func_addr = show_str("\x01", 1)             # 读 GOT/函数指针
elf_base = func_addr - 0x10C6

malloc_got = elf_base + 0x201FB8
# ... 读 malloc@got 得 libc 基址；读 environ 得栈；写 ROP: pop rdi;/bin/sh;pop rsi;0;pop rdx;0;execve
```

## 变体与关联

- 关联：[[binary-pwn-heap-abs-intmin-length-bypass-bss-fake-chunk-tcache-got]]、[[binary-pwn-stack-abs-intmin-negative-remainder-stack-overflow]]（abs(INT_MIN) 负数绕过长度校验的另两例）、[[ctf-pwn-type-confusion-reclassify-adjacent-oob-perform]]（相邻对象类型混淆）。
- 变体：vtable 覆写也可换成函数指针/虚表项；无 PIE/半字节枚举与 PIE 泄露方式不同；任意读写后走 hook（free_hook/malloc_hook）而非栈 ROP。
- 边界：PIE 且高字节不一致需先泄露；`abs()` 修正为无符号边界检查、或 vtable 覆盖长度不足/对象不相邻时不成立。

## 检测与防御

- 检测（CTF 环境外）：菜单程序出现 0x80000000 等 INT_MIN 输入；无符号/负数索引未校验；vtable 指针被改写。
- 防御：索引使用无符号并做上下界检查；对 `abs(INT_MIN)` 特判；编译加固（-fstack-protector、CFI/vtable 校验、Full RELRO、PIE）；别让元素类型可由输入切换。
