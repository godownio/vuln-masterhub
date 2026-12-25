---
id: binary-pwn-heap-pointer-field-overwrite-arbitrary-write-got
title: 堆溢出改结构体指针字段转任意地址写：跨块覆盖 i2->name 指向 printf@GOT 再写入 winner
type: scenario
domain: binary
path: binary/pwn/heap
technique: heap-pointer-overwrite-arbitrary-write-got
tags:
- pwn
- heap
- heap-overflow
- arbitrary-write
- got
- strcpy
- protostar
- 32bit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1078
  verified_at: '2026-12-11T23:08:20+08:00'
  notes: 已对照原文与61图核对：i1数据0x804a008/i1 name缓冲0x804a018/i2数据0x804a028/i2 name指针字段0x804a02c，偏移20、GOT槽0x8049774、winner 0x8048494与原文一致；已补充说明该GOT槽实际由gcc优化后的puts调用使用
url: /docs/binary/pwn/heap/binary-pwn-heap-pointer-field-overwrite-arbitrary-write-got/
draft: false
kb_aliases:
- heap1
- Protostar heap1
- 堆指针覆写任意写
- 覆写 printf@GOT
- strcpy 任意地址写
- 堆结构体指针劫持
---

## 一句话结论

`struct internet { int priority; char *name; }` 连续分配 i1、i2 及各自的 name 缓冲；`strcpy(i1->name, argv[1])` 溢出 8 字节缓冲，用 20 字节填充穿过 i2 的 chunk 头与 `priority` 后把 `i2->name` 指针改成 `printf@GOT`，随后 `strcpy(i2->name, argv[2])` 就把 `winner` 地址写进 GOT，程序末尾调用 `printf` 时跳转 `winner`。

## 原理

- 32 位堆布局（原文 GDB）：i1 数据区 `0x804a008`、i1->name 缓冲 `0x804a018`（8 字节）、i2 数据区 `0x804a028`、i2->name 缓冲 `0x804a038`。`i2` 的 `priority` 在 `i2+0`（0x804a028），`i2->name` 指针字段在 `i2+4`（0x804a02c）。
- 从 i1->name 起 `strcpy`：先写满 8 字节自身数据，再写 i2 的 chunk header `prev_size`/`size`（8 字节），再写 `priority`（4 字节），共 20 字节后到达 `i2->name` 指针字段；第 21~24 字节即新的指针值。
- 于是第二次 `strcpy(i2->name, argv[2])` 的目标地址由攻击者控制：把指针字段设为 `printf@GOT`，argv[2] 写 4 字节目标函数地址，即把 GOT 表项改成 `winner`。
- 程序随后 `printf("and that's a wrap folks!")`，经 PLT 跳到 GOT 中的地址，即跳入 `winner`。这是“堆溢出 → 结构体指针字段劫持 → 任意地址写 → GOT 覆写”的两段式写原语，比直接覆盖函数指针更通用：第二段可写任意可写地址（受 `strcpy` 遇 NUL 截断限制）。注：原文按源码称其为 printf@GOT；gcc 把以换行结尾的 `printf` 优化成 `puts`，0x8049774 实为末尾那次调用所用 PLT 桩（gdb 显示为 puts@plt）的 GOT 槽，机制与利用效果不变。
- 之所以一行 `strcpy` 能跨块：堆分配器按大小连续放置 chunk，溢出写不检查块边界；被覆写的是数据区里的“地址值”而不是 chunk 元数据，因此不触发任何分配器检查。

## 触发条件

- 堆上结构体含“指向后续写目标的指针字段”，且该指针在溢出后被解引用做拷贝/写入；
- 存在无界 `strcpy` 等跨块写，且攻击者可控制第一次写入的内容与长度；
- 二进制非 PIE（GOT 与目标函数地址固定）、GOT 可写（Partial RELRO）；
- 写入过程中不能提前出现 NUL 字节（否则 `strcpy` 截断），必要时用地址中不含 0 的值或分段写。

## 利用步骤

1. GDB 断在 malloc/strcpy，记录各 chunk 地址，算出 name 缓冲到 `i2->name` 指针字段的偏移（本例 20 字节）。
2. 取 `printf@GOT` 地址（原文 0x8049774）与 `winner` 地址（0x8048494）。
3. 第一个参数 = `b'A' * 20 + p32(printf_got)`；第二个参数 = `p32(winner)`。
4. 运行程序；第二次 `strcpy` 把 winner 写入 printf@GOT，末尾 printf 调用触发跳转。

## PoC

```python
import struct
argv1 = b'A' * 20 + struct.pack('<I', 0x08049774)   # 覆写 i2->name 指针为 printf@GOT
argv2 = struct.pack('<I', 0x08048494)                # 写入 winner 地址
# ./heap1 "$(python3 -c '...argv1...')" "$(python3 -c '...argv2...')"
# 原文 shell 版：./heap1 "`/bin/echo -ne "AAAAAAAAAAAAAAAAAAAA\x74\x97\x04\x08"`" "`/bin/echo -ne "\x94\x84\x04\x08"`"
```

## 变体与关联

- 变体：指针字段可指向 `__free_hook`/`__malloc_hook`/`.fini_array`/栈返回地址，第二段写入目标函数或 one-gadget；64 位下指针 8 字节、chunk 头 16 字节，偏移按实际布局重算。
- 关联：直接覆盖相邻块函数指针（一段式）的极简形态，见 [[binary-pwn-heap-adjacent-chunk-funcptr-overwrite]]（heap0）。
- 关联：跨字段覆盖指针后任意写并劫持回调，见 [[binary-pwn-heap-cgi-vpn-strcpy-custom-ptr-callback-hijack]]；UAF 场景下重叠结构篡改指针，见 [[binary-pwn-heap-hacknote-content-overlaps-struct-funcptr]]。
- 边界：Full RELRO 使 GOT 只读时需改打 hook/返回地址；PIE/ASLR 需先泄露；`strcpy` 遇 NUL 会截断，需选无 0 字节的地址或改用 memcpy 类原语。

## 检测与防御

- 防御：所有拷贝使用有界函数并校验长度；结构体中的指针字段在拷贝前做完整性检查；启用 Full RELRO（GOT 只读）、PIE 与 ASLR；把指针与用户可控缓冲隔离到不同对象。
- 检测：ASan/Valgrind 报堆溢出；监控 GOT 区写入；GDB 检查结构体指针字段是否被用户数据改写、程序是否跳到异常地址。
- 审计：关注“堆结构体 + 指针字段 + 后续无界拷贝”的组合，这类指针字段覆写等价于任意地址写原语。
