---
id: binary-pwn-heap-tcache-stashing-unlink-threshold-gate-backdoor
title: Tcache Stashing Unlink 写 libc 指针覆盖阈值校验字段：绕过 tcache 计数「>6」与堆标志「>0x7f0000000000」门槛解锁后门
type: scenario
domain: binary
path: binary/pwn/heap
technique: tcache-stashing-unlink-threshold-gate-bypass
tags:
- pwn
- heap
- glibc
- tcache
- smallbin
- tcache-stashing-unlink
- arbitrary-write
- backdoor-gate
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1220
  verified_at: '2026-12-14T05:59:19+08:00'
  notes: 已对照原文核对两实例：tcache counts 门槛（0x220 对应 idx32、counts 在 heap_base+0x30、bk=heap_base+0x1f 使写入覆盖 count 字节）与堆标志门槛（0x800/0x7f8/0x808）、6+1 收敛与首块检查、__malloc_hook 后续链均一致；原文无图片；未复现
url: /docs/binary/pwn/heap/binary-pwn-heap-tcache-stashing-unlink-threshold-gate-backdoor/
draft: false
kb_aliases:
- TSU 绕过数值门槛
- tcache counts 后门门槛
- 堆标志阈值绕过
- main_arena 写计数变量
- 后门 count>6 绕过
---

## 一句话结论

当隐藏后门/危险功能由某个内存值的阈值检查把守（如 `tcache_perthread_struct.counts[size] > 6`、堆上标志 `> 0x7f0000000000` 或非零），而攻击者只有 UAF + 可控 smallbin 时，可用 tcache stashing unlink attack 的 `bck->fd = bin` 把 `main_arena` 附近的 libc 指针写进该字段——libc 指针数值足够大且非零，一次写入即满足阈值检查，解锁后门（后续 `malloc`+`read` 任意写、或无 canary 栈溢出 ROP）。

## 原理

- **阈值检查只看数值**：后门门槛通常写成 `*(_BYTE *)(p+0x20) > 6`、`*(_QWORD *)(p+0x800) > 0x7f0000000000 || ...` 这类比较；TSU 写入的是 smallbin 链表头 `bin`（libc 地址），远大于常见阈值且非零，因此能直接让检查通过。
- **TSU 的可控写入**：`_int_malloc` 从 smallbin 取块后，把剩余同尺寸块搬进 tcache 的 stashing 循环不校验 `bck->fd == tc_victim`；把即将被搬运块的 `bk` 改成 `gate-0x10`，循环执行 `bck->fd = bin` 即把 libc 指针写到 `gate`。首个 victim 仍受 `bck->fd != victim` 检查约束，所以只能篡改第二个及之后块的 `bk`。
- **tcache 计数门槛实例（glibc 2.29）**：`tcache_perthread_struct` 位于堆基址+0x10，2.29 的 `counts[]` 为 uint8 数组；0x220 大小的 chunk 对应 idx 32，`counts[32]` 在 `heap_base+0x30`。程序以 `*(_BYTE *)(heap_base+0x30) > 6` 作为后门条件；原文把 `bk` 设为 `heap_base+0x1f`，写入落点为 `heap_base+0x2f` 起的 8 字节，恰好覆盖 `0x30` 处 count 字节（libc 指针第 2 字节，如 0x0c > 6），后门开放。（2.30 起 counts 变 uint16，偏移相应不同。）
- **堆标志门槛实例**：另一题的后门检查为 `*(_QWORD *)(p+0x800) > 0x7f0000000000 || *(p+0x7f8) || *(p+0x808)`，同样用 TSU 把 libc 指针写到这些堆偏移即通过。
- **循环收敛**：目标 size 的 tcache 需先有 6 个（只留 1 个槽位），stashing 循环搬运一次后 counts 达到 7 即退出，避免继续沿伪造的 `bk` 迭代到非法地址崩溃。
- **后门开放后的出路**：后门常见形态是 `malloc(size)` + `read` + `puts`——配合先前 UAF 改 tcache `fd` 可把 `malloc` 目标定向到 `__malloc_hook`，写入栈迁移 gadget；或是无 canary 的 `read` 栈溢出，用 `leave;ret` 迁移到 ROP（沙箱禁 execve 时 ORW 读 flag）。

## 触发条件

- glibc 2.27+（TSU 路径存在；原文环境 2.29，counts 为 uint8 布局）。
- 程序存在 free 后不清空指针的 UAF（或可改写 smallbin 块 `bk` 的堆溢出/任意写），且分配路径能进入 smallbin（如 `calloc`，或 tcache 已满/被绕过的 `malloc`）。
- 目标 size 的 tcache 计数可控制在非满（通常先释放 6 个留 1 槽位），smallbin 中有至少 2 个同尺寸块。
- 后门门槛字段地址已知（可泄堆基址或 libc 基址）。

## 利用步骤

1. 用 UAF 泄露 heap 与 libc 基址。
2. 目标 size 先释放 6 块使 tcache 留 1 个槽位；再用 unsorted bin 分割或连续释放造出 2 个同尺寸 smallbin 块。
3. UAF 改第二个 smallbin 块的 `bk = gate_addr - 0x10`（gate 为后门阈值字段）。
4. 以 `calloc`（或其它绕过 tcache 的分配）请求该尺寸，触发 stashing 循环，`bck->fd = bin` 把 libc 指针写入 gate。
5. 调用后门，检查通过：获得 `malloc`+`read` 任意写，或无 canary 栈溢出。
6. 后续接 `__malloc_hook` 劫持 + 栈迁移 gadget，或直接 `leave;ret` ROP ORW。

## PoC

```python
# 实例 1：tcache counts 门槛（glibc 2.29，0x220 chunk → counts[32] @ heap_base+0x30）
# 已填 tcache[0x100] 6 个、smallbin[0x100] 有 2 块后：
Edit(1, b'a'*0x300 + p64(0) + p64(0x101)
        + p64(heap_base + bin_fd_off)   # 首块合法 fd，供初始检查
        + p64(heap_base + 0x1f))        # bk = (0x2f)-0x10，写入覆盖 heap_base+0x30 的 count 字节
Add(0, 0xf0)                            # calloc 触发 TSU，main_arena 指针写入 gate
BackDoor(...)                           # count>6 通过，后门 malloc(0x217)+read+puts

# 实例 2：堆标志阈值
Edit(9, rops.ljust(0x300, b'\x00') + p64(0) + p64(0x101)
        + p64(heap_base + bin_fd_off)
        + p64(gate_addr - 0x10))        # 写 libc 指针到后门检查的堆字段
Add(0, 0xf0)                            # 触发 TSU
# 调用后门：检查通过 → 无 canary 栈溢出，payload = b'a'*0x80 + p64(rop_heap) + p64(leave_ret)
```

## 变体与关联

- TSU 原语本身（任意地址写 + 栈上 fake chunk 分配，how2heap 版）见 [[binary-pwn-heap-tcache-stashing-unlink-calloc-stack-fake-chunk]]。
- 用 TSU 把 `main_arena` 写进 BSS 读长度变量扩大栈溢出的应用见 [[binary-pwn-heap-tcache-stashing-calloc-only-bss-size-stack-overflow]]（同为「写大数值到校验/长度字段」，目标字段与检查语义不同）。
- 后门开放后的 `__malloc_hook` 劫持可参考 tcache counts 校验相关卡；栈迁移可用 `mov eax, esi; add rsp, 0x48; ret`、`setcontext+53` 或 `leave;ret`。

## 检测与防御

- 后门门槛若只比较数值大小，可被任意写大数绕过；应校验语义正确的结构（如真实 tcache 链表一致性、指针合法性）或移除隐藏后门。
- 检测堆异常：smallbin 链表 `bck->fd`/`bk` 不一致、`tcache counts` 与 `entries` 数量不匹配、counts 字段出现明显非计数范围的值。
