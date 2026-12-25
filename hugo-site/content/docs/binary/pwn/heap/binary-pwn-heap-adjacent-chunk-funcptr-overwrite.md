---
id: binary-pwn-heap-adjacent-chunk-funcptr-overwrite
title: 堆溢出覆盖相邻块函数指针：无界 strcpy 写穿 data.name 改 fp 指向 winner
type: scenario
domain: binary
path: binary/pwn/heap
technique: heap-adjacent-chunk-funcptr-overwrite
tags:
- pwn
- heap
- heap-overflow
- function-pointer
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
  verified_at: '2026-12-11T23:08:17+08:00'
  notes: 已对照原文与61图核对：name 缓冲0x804a008到fp 0x804a050偏移72、下一chunk头8字节、chunk size 0x49、winner 0x08048464与nowinner 0x08048478、payload A乘72加p32均与原文GDB截图一致
url: /docs/binary/pwn/heap/binary-pwn-heap-adjacent-chunk-funcptr-overwrite/
draft: false
kb_aliases:
- heap0
- Protostar heap0
- 堆函数指针覆写
- 相邻 chunk 函数指针
- strcpy 堆溢出
---

## 一句话结论

程序先 `malloc` 一个 64 字节 name 缓冲，再 `malloc` 存放函数指针的结构体并把 `fp` 初始化为 `nowinner`；随后 `strcpy(d->name, argv[1])` 无长度检查，输入 72 字节填充（64 字节数据 + 8 字节下一 chunk 头）后再写 4 字节目标地址，即可覆盖相邻 chunk 的 `fp`，程序调用 `f->fp()` 时跳转到 `winner`。

## 原理

- 32 位 glibc 的 chunk 布局：`malloc(64)` 得到的 chunk 大小字段为 `0x48|PREV_INUSE=0x49`（8 字节 header + 64 字节 data）；紧接着的下一次 `malloc(sizeof(struct fp))` 落在其后的相邻 chunk。
- `struct data { char name[64]; }` 的 `name` 从自身 chunk 的 data 起始；`strcpy` 写满 64 字节后继续覆盖下一 chunk 的 `prev_size`/`size`（8 字节），再下一个 4 字节就是 `struct fp` 的函数指针字段 `fp`。
- 因此到 `fp` 的偏移 = `sizeof(name) + 8 = 72`；32 位下一个指针 4 字节，`fp` 是调用目标。
- 程序末尾执行 `f->fp()`，函数指针直接决定控制流；把 `fp` 改成同二进制中的 `winner`（非 PIE，地址固定）即可劫持，无需泄露、无需 RELRO 相关操作——受保护对象在堆上，GOT/栈保护都不覆盖。
- 覆盖后 `strcpy` 的 NUL 终止符还会写 `fp` 后 4 字节，一般落到相邻未使用区域，不影响触发。

## 触发条件

- 堆上相邻分配：一个可写字符串缓冲（用户可控）后紧跟含函数指针的结构体；
- 存在无界 `strcpy`/`sprintf` 等写操作，可控长度超过缓冲大小；
- 函数指针在溢出后可被写、且在程序结束前被调用；
- 二进制非 PIE（目标函数地址固定）或可先泄露地址。

## 利用步骤

1. 用 GDB 查看两次 `malloc` 的返回地址与 chunk size，确认 name 缓冲到函数指针的偏移（本例 72）。
2. 用 `nm`/GDB 取目标函数（如 `winner`）地址。
3. 构造 payload：`b'A' * 72 + p32(winner)`（32 位小端）。
4. 作为命令行参数传入触发溢出；程序调用 `f->fp()` 时跳到目标函数（本例输出 `level passed`）。

## PoC

```python
import struct
payload = b'A' * 72 + struct.pack('<I', 0x08048464)  # 72 字节填充 + winner 地址
# ./heap0 "$(python3 -c "import sys;sys.stdout.buffer.write(payload)")"
# 等价: ./heap0 "$(/bin/echo -ne "AAAA...(72 个 A)...\x64\x84\x04\x08")"
```

## 变体与关联

- 变体：把函数指针换成结构体内的长度/索引/回调字段，溢出后同样可改变程序行为；64 位下注意 chunk 头 16 字节与指针 8 字节的偏移换算。
- 关联：同类但改为覆写“存放目标地址的指针字段”再二次写入，见 [[binary-pwn-heap-pointer-field-overwrite-arbitrary-write-got]]（heap1，指针字段 → 任意地址写 → GOT 覆写）。
- 关联：不同触发方式（edit 长度校验不一致）覆盖下一块函数指针，见 [[binary-pwn-heap-alloc-0x1c-edit-limit-0x28-chunk-funcptr-backdoor]]；UAF 重叠覆写函数指针，见 [[binary-pwn-heap-hacknote-content-overlaps-struct-funcptr]]。
- 边界：分配顺序、请求大小、glibc 版本（tcache 等）都会改变实际偏移；PIE/ASLR 开启时需要先泄露堆/代码地址再构造。

## 检测与防御

- 防御：用 `strncpy`/`snprintf` 等有界拷贝并显式置 NUL；不要把函数指针与用户可控缓冲放在相邻可溢出的堆对象中；开启 PIE 与堆隔离；敏感回调放到只读或独立分配的对象。
- 检测：ASan/Valgrind 会报告堆缓冲区溢出；GDB 观察函数指针字段是否被写为用户数据；崩溃表现为跳到 0x41414141 一类可控地址。
- 审计：搜索堆上结构体 + `strcpy`/无长度校验的拷贝组合，重点关注结构体内的函数指针与长度字段。
