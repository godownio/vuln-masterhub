---
id: ctf-pwn-race-copy-to-user-page-fault-slab-leak-physmap-ret2dir-tty
title: 内核竞态 UAF：copy_to_user 缺页中断拉宽窗口泄 slab 地址 → mmap 占满 physmap 用 O_DIRECT 文件映射竞态改写空闲 slab → /dev/ptmx 分配 tty_struct 到可控 physmap（ret2dir）→ set_memory_x 跳内核 shellcode
type: scenario
domain: ctf
path: ctf/pwn
technique: copy-user-page-fault-race-slab-physmap-ret2dir-tty-struct
tags:
- ctf
- pwn
- kernel
- race
- uaf
- ret2dir
- physmap
- tty-struct
- page-fault
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1288
  verified_at: '2026-12-15T05:27:01+08:00'
  notes: 已对照原文 5 步流程核对（缺页中断拉窗、physmap 占位、O_DIRECT 竞态写、tty_struct、set_memory_x）；原文仅给外部 exp 链接，未本机复现。
url: /docs/ctf/pwn/ctf-pwn-race-copy-to-user-page-fault-slab-leak-physmap-ret2dir-tty/
draft: false
kb_aliases:
- Race 竞态 pwn
- copy_to_user 缺页竞态
- physmap 占位 ret2dir
- tty_struct 漏洞利用
- O_DIRECT mmap 竞态写
- set_memory_x shellcode
---

## 一句话结论

内核驱动在 `copy_from_user`/`copy_to_user` 与删除（kfree）之间存在竞态 UAF：用 mmap 一页并使该页缺页，让 `copy_to_user` 在复制时触发缺页中断发生进程切换，从而把删除进程插进窗口内 kfree 掉 buffer 泄出 slab 地址；然后 mmap 大量内存（qemu 128M 内存里申请 64M）占住一半 physmap 提高命中率，把猜的 physmap 地址 O_DIRECT 写进文件再 mmap 读回、用同样竞态改写被释放的 slab 空闲链表，使 `open("/dev/ptmx")` 把 tty_struct 分配到可控的 physmap 地址上（ret2dir）；在用户态改 tty_struct 后调用 `set_memory_x` 把该页设为可执行并跳入其中跑内核态 shellcode。

## 原理

- **竞态点**：驱动的 copy_to_user / copy_from_user 与删除操作并发时，buffer 可能在 copy 中途被 kfree → UAF（读/写已释放 slab）。
- **扩大窗口（缺页中断）**：mmap 一块内存（不预触页），copy_to_user 写到未驻留页会引发缺页中断 → 进程被调度/睡眠，删除进程趁机 kfree buffer；这就是“test_write → copy_to_user → 缺页中断 / test_del → kfree释放buffer → copy_to_user”的时序。
  - 注意复制大小不能是 8 字节：`copy_to_user` 对 8 字节有快速路径（内联/直接复制）不产生可用中断窗口，进程再多也没用（见内核 uaccess.h 实现）。
- **① 泄露 slab 地址**：竞态读已释放 buffer 的内容，得到 slab 地址；physmap 与 slab 区域很接近。
- **② 占位 physmap**：mmap 大量地址（qemu 给 128M，进程可申请 64M，占一半物理内存），使被释放 slot 复用时更高概率落在攻击者可映射范围内（“跳到控制的 physmap”，找好偏移可近 100% 成功）。
- **③ 竞态写释放后的 slab object**：为把窗口拉长，把猜的 physmap 地址 O_DIRECT（不经缓冲）写入文件并 mmap 映射读取；copy_from_user 时 buffer 被删 → 写进下一块空闲 slab（空闲链表指针被改写）→ `open("/dev/ptmx", O_RDWR)` 申请 tty_struct 落到可控 physmap 地址。
- **④ 找 physmap 别名**：遍历 mmap 地址，非 NULL 即命中第三步申请的 tty_struct，用户态即可改内核分配的 tty_struct。
- **⑤ tty_struct 常规利用**：`open("/dev/ptmx")` 实际分配两个 tty_struct（主/从），用户态可控的是 pts 那个（第一个落在被删 buffer 地址、第二个落在 physmap）→ 需再 `open(pts_name, O_RDONLY|O_NOCTTY)` 后做常规 ioctl 操作。省去 gadget：直接调 `set_memory_x` 把 shellcode 所在页设为可执行，再跳到内核态 shellcode 执行。

## 触发条件

- Linux 内核驱动存在 copy_{to,from}_user 与对象释放之间的竞态（无锁/缺引用计数）。
- 系统内存小（qemu 128M）可被 mmap 占去一半；`/dev/ptmx` 可用。
- 能引发缺页中断（新 mmap 未触页）与 O_DIRECT 文件读写。
- 已知或可猜 physmap 基址（或通过对齐偏移逼近）。

## 利用步骤

1. 竞态泄露：mmap 新页 + copy_to_user 触发缺页，配合删除线程在窗口里 kfree，读回 slab 地址。
2. mmap 64M 占位 physmap；准备 O_DIRECT 文件与 mmap。
3. 竞态写：copy_from_user 期间 kfree buffer 并复用空闲 slab 写入 target 地址，之后 `open("/dev/ptmx")` 让 tty_struct 落到 physmap 可控地址。
4. 扫描 mmap 区域找到 tty_struct 别名（非 NULL 页），在用户态伪造其 tty_operations 等字段。
5. 通过 set_memory_x（或普通 ioctl 通路）把含 shellcode 的页设为可执行，触发跳转执行内核态 shellcode 提权/读 flag。
6. 清理：恢复 tty、关闭句柄。

## PoC

无完整 PoC（原文 exp 以外部链接给出，正文只有思路与 5 步流程）。

## 变体与关联

- 经典 ret2dir（Physmap spray）思想：见该文引用的 ret2dir 资料；本卡为其“竞态 UAF + slab 复用”变体。
- 有关 GDI/tty_struct 等内核对象利用见 [[binary-pwn-kernel-gdi-bitmap-palette-pvscan0-arbitrary-rw]]（Windows 户）；linux 侧 tty_struct 溢出见其它 tty 卡。
- 边界：内核修复竞态/加锁、SMEP/SMAP/KPTI 开启、内存大于可 mmap 范围、copy_to_user 走 fast path（8 字节）都会使流程失败。

## 检测与防御

- 驱动修复：对象加锁/引用计数，copy 前 pin 住对象；copy_to_user 期间不可释放。
- 内核加固：KASLR、SMEP/SMAP、KPTI、`CONFIG_SLAB_FREELIST_HARDENED`、减少 physmap 可映射面（vhash、page allocator 隔离）。
- 检测：异常缺页风暴 + 并发 DeviceIoControl；`/dev/ptmx` 批量打开；内核 tty_struct 被用户态映射地址篡改；set_memory_x 非常规调用。
