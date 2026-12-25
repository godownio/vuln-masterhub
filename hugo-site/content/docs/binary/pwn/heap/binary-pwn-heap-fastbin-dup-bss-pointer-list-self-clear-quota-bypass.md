---
id: binary-pwn-heap-fastbin-dup-bss-pointer-list-self-clear-quota-bypass
title: add 次数受限时 fastbin dup 改 BSS 指针数组自清空：预置 0x31 size 让两次小分配清空整表重获配额
type: scenario
domain: binary
path: binary/pwn/heap
technique: fastbin-dup-bss-pointer-list-self-clear-quota-bypass
tags:
- pwn
- heap
- fastbin-dup
- glibc223
- bss
- pointer-array
- malloc-hook
- one-gadget
- stdout
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1269
  verified_at: '2026-12-14T20:04:40+08:00'
  notes: 已对照原文核对：delete 不清指针 free(*(buf[idx]+2))、add 上限 10 次、fastbin dup 打 BSS 0x60203d、预置 0x31 size、两次小分配清表、unsorted/stdout 泄 libc、malloc_hook one_gadget 均与原文 EXP 一致。小差异：原文文字称两次 add('x',0x20) 清表，EXP 实际为 0x20 与 0x28 两次小请求，卡按原文表述保留。原文 PoC 未复跑。
url: /docs/binary/pwn/heap/binary-pwn-heap-fastbin-dup-bss-pointer-list-self-clear-quota-bypass/
draft: false
kb_aliases:
- 清空指针列表绕过 add 限制
- BSS 指针数组 fastbin dup
- 0x31 size 布局清表
- 分配配额绕过堆题
---

## 一句话结论

当菜单堆题的 add 有次数上限（如 10 次）且 delete 后不清指针形成 UAF 时，可用 fastbin dup 把一次分配引到 BSS 全局指针数组上，借数组内预先布置的 `0x31` size 字段，用两次 0x20 小分配把整张指针表清零（表项变 NULL），从而重新获得 add 配额；之后按 unsorted bin/stdout 泄 libc、malloc_hook one_gadget 收尾。

## 原理

- **漏洞**：`delete(idx)` 执行 `free(*(buf[idx]+2))` 但不把该指针置空，同一块可重复 free（UAF/double free）；而 add 最多 10 次，正常玩法无法完成「清表 → 泄 libc → 打 hook」多轮布局。
- **关键观察**：add 找空槽时按 `buf[i]` 是否为 NULL 判断，且会把 member name（0x10 字节）读入 `buf[idx]`。只要把 BSS 中的 `buf` 数组清零，就能继续 add；而一旦某次分配返回到 `buf` 数组附近，写入的 name 数据就会直接覆盖数组项。
- **fastbin dup（glibc 2.23 无 tcache）**：按 A→B→A 释放形成 fastbin 环，改写 A 的 fd 指向 BSS 数组附近（如 `0x60203d`，满足 chunk 对齐/伪 size 要求），连续 malloc 0x60 让某次分配返回该地址。
- **自清空布局**：在指针表中预置 `0x31` size——把某个 0x68 请求的 chunk 内容写成 `p64(0)+p64(0x31)+...`，使 BSS 区域看起来像合法 fastbin chunk；分配返回到表中后，用两次 0x20 请求的小 add（写入 `p64(0x602078)` 等）覆盖数组前后两半，把整表清零并保留可控 size 字段，可循环使用。
- **泄露与收尾**：释放 0x90 块进 unsorted bin 暴露 libc 地址；把分配引到 unsorted 块控制块改 size 为 0x71，再分配到 `_IO_2_1_stdout_` 覆盖伪造 FILE 泄 libc；最后 fastbin dup 把 `__malloc_hook` 改为 one_gadget。
- **成立前提**：glibc 2.23 无 tcache；PIE 关闭便于定位 BSS；delete 不清指针 + add 次数限制；add 写入的 name/description 可覆盖全局数组。

## 触发条件

- delete 后不清空指针（UAF/double free），且 add 有次数上限；
- 指针数组位于 BSS 且 add 写入的 name 可覆盖数组；
- glibc 2.23 fastbin 环境、非 PIE 或有已知 BSS 地址。

## 利用步骤

1. 先做一轮 double free：add 两个 0x60 请求块，`delete(0); delete(1); delete(0)`；fastbin dup 把 fd 指向 BSS 数组附近（如 `0x60203d`），后续分配写 name 覆盖数组项。
2. 布置 0x68 请求 chunk 的内容为 `p64(0)+p64(0x31)+...`，在指针表中预置合法 size，减少清表所需分配次数。
3. 构造 fastbin loop：两次 `add('x', 0x20, ...)` 分别覆盖数组前后两半，把指针表清空，重获 add 配额。
4. 重获配额后：add 0x90 块并 free 进 unsorted bin 暴露 libc；改其 size 为 0x71 后把分配引到 `_IO_2_1_stdout_` 泄 libc 基址。
5. 再构造 fastbin loop 打 `__malloc_hook`，写入 one_gadget，触发 malloc 拿 shell。

## PoC

按文章 EXP 重写的关键步骤骨架（未实际复跑）：

```python
add('AAAA', 0x60, 'BBBB'); add('AAAA', 0x60, 'BBBB')   # 0,1
delete(0); delete(1); delete(0)                        # double free
add('xxxx', 0x60, p64(0x60203d))                       # fd -> BSS 指针表附近
add('xxxx', 0x60, 'xxxx'); add('xxxx', 0x60, 'xxxx')   # 返回真块
add('zzzz', 0x70, 'zzzz')                              # 调整地址
for i in range(3): add('yyyy', 0x20, 'yyyy')
add('xxxx', 0x68, b'\x00'*3 + p64(0) + p64(0x31) + p64(0)*4 + p64(0x31) + p64(0)*5)  # 预置 size
# ... fastbin loop：两次 0x20 分配清空指针表
# ... unsorted bin / _IO_2_1_stdout_ 泄 libc，malloc_hook 写 one_gadget
```

## 变体与关联

- 变体：有 show 时可直接读 GOT 泄 libc，省去 stdout 伪造；指针表在 .data 段同理。
- 关联：[[binary-pwn-heap-fastbin-dup-bss-chunk-arbitrary-alloc]]（fastbin dup 打 BSS 假块的通用原语）、[[binary-pwn-heap-delete-compaction-stale-slot-fastbin-dup]]（另一类 delete 残留指针形成 dup）、[[binary-pwn-heap-no-show-fastbin-unsorted-overlap-stdout-bruteforce-malloc-hook]]、[[binary-pwn-heap-tcache-dup-bss-stdout-copyreloc-leak-malloc-hook-onegadget]]。
- 边界：清表后旧索引可能仍被程序引用，需同步布局；stdout 伪造字段偏移随 libc 版本变化；one_gadget 约束需按调用栈挑选。

## 检测与防御

- 代码审计：delete 后必须置空指针；add 配额不应作为安全边界（指针表可被堆分配覆盖说明全局数组与堆的信任边界混用）。
- 防御：升级 glibc（tcache key/safe-linking、fastbin 完整性检查）；开启 PIE 增加 BSS 定位难度；对全局指针数组加完整性校验。
