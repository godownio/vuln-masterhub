---
id: binary-pwn-heap-house-of-force-negative-request-heap-start-pointer-table
title: House of Force 负向小步回退：top size 改为 -1 后用负向申请把 top 拉回堆基址，下一次分配覆盖堆起始处的函数指针表
type: scenario
domain: binary
path: binary/pwn/heap
technique: house-of-force-negative-request-heap-base-pointer-table
tags:
- pwn
- heap
- glibc
- house-of-force
- top-chunk
- negative-size
- pointer-table
- magic
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1256
  verified_at: '2026-12-14T15:04:07+08:00'
  notes: 已对照原文核对：原文为堆入门教程，第二场景在 libc 2.23 实验环境演示 House of Force——additem(0x30) 后 modify(0,0x41) 超长写覆盖 top prev_size/size 为 0xffffffffffffffff，offset_to_heap_base=-(0x40+0x20)、malloc_size=-0x68 经 request2size 得 nb=-0x60 回退 top 到堆基址，再 additem(0x10,p64(magic)*2) 覆盖堆起始指针表（0x25ed010 处原为 0x400896/0x4008b1），magic=0x400d49；文中注明 2.29 加入检查后 exp 报错，与卡内 glibc<2.29 触发条件一致。原文仅标运行环境 libc2.23.so，非受影响版本声明，affected_versions 留空正确。dedup 对比：与既有正向打 __malloc_hook 卡、负向回 tcache 头毒化卡在方向/目标/是否需泄露上均不同，差异成立；dup-scan.json 无涉及本卡 pair。同篇 tinypad 场景 dedup merge 至既有 verified 卡，理由成立。未验证点：未实际复现。
url: /docs/binary/pwn/heap/binary-pwn-heap-house-of-force-negative-request-heap-start-pointer-table/
draft: false
kb_aliases:
- House of Force 负向申请
- top size 改为 -1
- request2size 负数回绕
- 负 size malloc 回退 top
- 堆起始函数指针表覆盖
- magic 函数指针劫持
---

## 一句话结论

程序允许溢出改写 top chunk 的 `size`、且 `malloc` 大小完全由用户输入决定（可为负）时，把 top `size` 改成 `-1`，再提交一个小负值申请（如 `-0x68`），`request2size` 回绕后得到负的 `nb`（如 `-0x60`），新 top 即从当前 top 回退到堆基址；下一次申请返回堆基址处的 chunk，数据区正好覆盖堆起始的全局函数指针表，把指针改成后门/magic 函数地址，退出时调用即 getshell。

## 原理

- **top 分支不做范围检查（glibc 2.29 之前）**：`_int_malloc` 的 `use_top` 分支只校验 `nb + MINSIZE <= top->size`，满足即返回 `victim = top` 并把新 top 更新为 `victim + nb`。`nb` 是 `size_t`，若为负（补码表示的极大无符号数），新 top 就会向低地址回退。
- **为什么能把 size 改成 -1**：堆溢出/长度不一致的写操作可以覆盖到紧邻 top chunk 的 `size` 字段，写入 `0xffffffffffffffff` 后，任何 `nb` 都满足 `nb + MINSIZE <= size`，top 分支恒成立。
- **负值请求如何通过校验**：`malloc(-0x68)` 的请求先过 `REQUEST_OUT_OF_RANGE` 检查（`req >= -2*MINSIZE` 才报错，`-0x68` 可通过），再经 `request2size`：`(req + SIZE_SZ + MALLOC_ALIGN_MASK) & ~MALLOC_ALIGN_MASK = (-0x68 + 8 + 0xf) & ~0xf = -0x60`。即请求 -0x68 实际切走 -0x60 字节，新 top = 旧 top - 0x60。
- **为什么回退距离是 0x60**：本例希望新 top 落在堆基址（旧 top 在堆基址 + 0x60 处，0x40 为当前 chunk 的 chunk 大小、0x20 为堆起始 chunk 的 chunk 头），于是 `offset_to_heap_base = -(0x40 + 0x20)`，`malloc_size = offset - 0x8 = -0x68`。
- **覆盖指针表**：负向申请本身返回旧 top 的 chunk（内容无关），但已把 top 挪到堆基址；下一次 `malloc(0x10)` 返回堆基址处的 chunk，数据区在堆基址 + 0x10，正好覆盖程序放在堆起始处的函数指针表（原文环境该处为 0x400896/0x4008b1 两个指针），写入 magic 函数地址（原文 0x400d49）后，程序退出路径调用该指针即 getshell。全程不需要 libc/heap 泄露，回退距离是固定相对偏移。

## 触发条件

- glibc < 2.29（2.29 起 top size 合理性检查使该打法失效；原文 2.29 环境 exp 报错）。
- 能覆盖 top chunk 的 `size` 字段（堆溢出/超长写），且 `malloc` 大小由用户输入直接决定、可为负值。
- 堆起始处存在后续会被调用/使用的函数指针表（或可改打到已知相对偏移的目标）；回退距离按程序分配序列本地量取。
- 无需 libc/heap 泄露（相对偏移打法）。

## 利用步骤

1. 申请一个可控 chunk，用超长写（本例申请 0x30 却写 0x41 字节）覆盖紧邻 top chunk 的 `prev_size`（填充 8 字节）与 `size` 字段为 `0xffffffffffffffff`。
2. 计算回退距离：`offset_to_heap_base = -(当前 chunk 的 chunk 大小 + 堆起始 chunk 头大小)`（本例 `-(0x40 + 0x20)`），`malloc_size = offset_to_heap_base - 0x8`（本例 -0x68，使 `request2size` 得到 `-0x60`）。
3. `additem(malloc_size, ...)`：负向申请通过 `use_top` 把新 top 回退到堆基址，本次返回旧 top 的 chunk（内容无关）。
4. `additem(0x10, p64(magic)*2)`：从堆基址切出 chunk，数据区覆盖堆起始指针表，把函数指针改成 magic/后门函数地址。
5. 触发程序退出或调用该指针的路径，执行 magic 函数 getshell。

## PoC

```python
# 1) 申请 0x30 chunk，超长写覆盖 top size 为 -1
additem(0x30, "ddaa")
payload = 0x30 * b'a'
payload += b'a' * 8 + p64(0xffffffffffffffff)   # top prev_size + size
modify(0, 0x41, payload)

# 2) 负向申请把 top 回退到堆基址
offset_to_heap_base = -(0x40 + 0x20)
malloc_size = offset_to_heap_base - 0x8          # -0x68 -> nb = -0x60
additem(malloc_size, "dada")

# 3) 下一次分配覆盖堆起始函数指针表为 magic
additem(0x10, p64(magic) * 2)
# 退出触发
```

## 变体与关联

- 回退距离可正可负：正向超大申请把 top 抬到 `__malloc_hook` 等目标，负向申请则把 top 拉回堆基址/堆起始的 tcache 头。
- 负向申请的另一落地是把 top 拉回 tcache 头后毒化 counts/entries，再打 `__malloc_hook`（需要 tcache 与 libc 泄露）；本变体不依赖 tcache，直接覆盖堆起始指针表，目标地址为固定相对偏移。
- 目标可换成 `.bss` 全局函数指针、GOT 等已知地址；2.34+ 移除 hook 后需转向 FSOP 等目标。

## 检测与防御

- 升级 glibc 到 2.29+（top size 合理性检查）或 2.34+（移除 hook）。
- 代码侧：`malloc` 大小参数做有符号与上限校验，拒绝负数与超大值；读入长度与已分配大小严格一致，消除溢出写。
- 检测：出现接近 `SIZE_MAX` 的 malloc 请求、top chunk 落到堆基址或 `main_arena` 附近、堆起始指针表被改成代码段地址。
