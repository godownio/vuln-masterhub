---
id: ctf-pwn-kernel-notes-leak-uffd-fake-tty-krop
title: kno_puts revenge：/sys/kernel/notes 泄内核基址 + userfaultfd 竞态伪造 tty_struct 覆盖释放块，堆内伪造 ops 经 syscall 触发 kROP 提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: notes-leak-uffd-fake-tty-krop
tags:
- pwn
- kernel
- userfaultfd
- race-condition
- tty-struct
- kaslr
- notes-leak
- rop
- ctf
- linux
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1038
  verified_at: '2026-12-10T10:44:59+08:00'
  notes: 已对照原文与全部5图核对；exp与原文完整C逐段对应：notes[0x84]-0x19e1180泄基址、add回写heap_addr、uffd缺页handler内del+open(ptmx)+伪造tty(0x5401)页、fake_ops_addr=heap_addr-0x68、内联汇编rax16/rdi=tty_fd syscall触发kROP；文中未附图，PoC为缩略版且偏移已注明题目特定
url: /docs/binary/pwn/kernel/ctf-pwn-kernel-notes-leak-uffd-fake-tty-krop/
draft: false
kb_aliases:
- kno_puts revenge
- /sys/kernel/notes 泄露内核基址
- userfaultfd 伪造 tty_struct
- fake tty_operations 堆内 ROP
- krop commit_creds init_creds
---

## 一句话结论

CTF 内核题 `/dev/knote` 提供 add/del/write 三个操作：add 的 ioctl 会把内核分配的 note 地址回写到用户结构体（同时泄堆地址），write 从用户页拷贝数据；把 write 的用户页挂到 userfaultfd，缺页时在 handler 里先 `del` 释放 note、再 `open("/dev/ptmx")` 用 tty_struct 占位，然后把伪造的 tty 结构（magic `0x5401`、指向堆内伪造 ops 的指针等）放进缺页页，内核恢复拷贝时把它写入 tty_struct；随后对 tty fd 发起被精心布置寄存器的 `syscall`，经伪造 tty_operations 调用堆内布置的 gadget 完成栈迁移与 `commit_creds(init_creds)` 提权。内核基址由 `read("/sys/kernel/notes")` 固定偏移处的指针泄露（减固定偏移），无需常规 KASLR 泄露通道。

## 原理

- **/sys/kernel/notes 作为 KASLR 泄露面**：`/sys/kernel/notes` 是内核 notes 段的只读伪文件，本题目内核中该数据在偏移 `0x84` 处含一个内核文本指针；exp 直接 `read(note_fd, data, 0x100)` 后取 `*(u64*)&data[0x84]`，减去题目固定的 `0x19e1180` 即得 kernel_base。相比需要先拿到任意读/对象泄露的常规打法，这条泄露在题目配置下是"白给"的信息泄露面，也是本题与其它 tty 提权链的主要差异。
- **设备原语**：`add()` 以 `ioctl(fd, 0xFFF0, passwd)` 传入用户结构（`passwd+32` 处放 `{1, passwd}`），内核分配 note 后把地址写回 `passwd`，exp 因此拿到 `heap_addr`（内核堆地址+对象地址泄露）；`del()` 以 `ioctl(fd, 0xFFF1, ...)` 释放索引 0；`write(fd, buf, 0x40)` 把用户缓冲区拷入内核对象。
- **userfaultfd 稳定竞态**：exp 把将传给 `write` 的用户页注册到 userfaultfd（`UFFDIO_REGISTER_MODE_MISSING`）。内核在 `copy_from_user` 访问该页时缺页阻塞，进入攻击者 handler；handler 内先 `del()` 释放目标 note，再 `open("/dev/ptmx")` 触发内核分配 `tty_struct` 复用刚释放的块；随后 handler 用 `UFFDIO_COPY` 把准备好的伪造 tty 数据页提供给内核，内核拷贝继续，`0x40` 字节的伪造字段覆盖到 tty_struct 上。
- **伪造 tty_struct 与堆内 ops**：伪造数据首字段含 tty magic `0x5401`（`uffd_buf[0]=0x100005401`），并按目标版本偏移布置 `tty_operations` 指针等字段指向堆内伪造表（`fake_ops_addr = heap_addr - 0x68`，表项 `+0x40` 指向 `commit_creds`/`init_creds` 等 gadget 的布局）；因 `heap_addr` 已由 add 泄露，伪造表地址可精确计算。
- **触发出控制流**：exp 用内联汇编把 `pop_rdi`、`init_creds`、`commit_creds`、`swapgs_restore_regs_and_return_to_usermode` 装入 `r15/r14/r13/r12`，`rax=16`（`ioctl`）、`rdi=tty_fd`、`rsi/rdx` 置栈帧相关常量后执行 `syscall`；tty ioctl 经被覆盖的 `tty->ops` 虚表分发，进入伪造表项中的栈迁移 gadget（`add rsp, 0x188; pop rbx; ret`），ROP 链调用 `commit_creds(init_creds)` 获得 root，再经 KPTI trampoline 返回用户态执行 `get_root_shell`。
- **为什么有效（条件）**：设备允许对已释放对象继续写入（拷贝先于锁/引用检查或缺少重校验）；`tty_struct` 可从用户可打开的 `/dev/ptmx` 分配并复用释放块；内核堆地址与内核基址都可通过设备回写与 notes 泄露获得；目标内核未放置阻止伪造 ops/栈迁移的缓解（SMEP/SMAP 由 ROP 内 gadget 与 CR4 处理或题目未开）。

## 触发条件

- 目标为包含 `/dev/knote` 设备的 Linux 内核（CTF 题），设备实现 add/del/write 且拷贝接口存在可与释放竞态的对象生命周期缺陷。
- 攻击者可打开 `/dev/ptmx`（分配 tty_struct）、可使用 userfaultfd（内核允许 unprivileged userfaultfd 或题目已放开）。
- `/sys/kernel/notes` 可读且题目内核该偏移处含可用的内核指针（题目特定偏移）。
- 内核版本对应的符号/偏移（kernel_base 偏移、gadget、init_creds）已知；exp 未开 PIE 等用户态无关。

## 利用步骤

1. 打开 `/dev/knote`，`add()` 取回内核 note 地址（堆泄露）；`read("/sys/kernel/notes")` 取 `data[0x84]` 减 `0x19e1180` 得 kernel_base，计算 `commit_creds`、`init_creds`、`pop_rdi`、栈迁移 gadget、`swapgs_restore_regs_and_return_to_usermode` 等地址。
2. 计算 `fake_ops_addr = heap_addr - 0x68`；把 `write` 要用的用户缓冲区注册 userfaultfd，`UFFDIO_REGISTER_MODE_MISSING`。
3. 起 handler 线程后调用 `write(fd, uffd_buf, 0x40)` 触发缺页。
4. handler：`del()` 释放 note；`open("/dev/ptmx")` 让 tty_struct 占用释放块；构造伪造 tty 字段（magic、ops 指针、`commit_creds`/`init_creds`/栈迁移 gadget 布局）写入缺页页；`UFFDIO_COPY` 放行。
5. 内核完成拷贝后，伪造数据覆盖 tty_struct；用内联汇编装载寄存器并发起 `syscall` 触发 tty ioctl，经伪造 ops 进入栈迁移与 kROP，`commit_creds(init_creds)` 提权。
6. 返回用户态执行 root shell/读 flag。

## PoC

原文给出完整 C exp（musl-gcc 静态编译），核心结构（缩略，未执行）：

```c
// 1) 泄露
add();                                  // ioctl(0xFFF0) 内核回写 note 地址
heap_addr = *(size_t*)passwd;
read(open("/sys/kernel/notes", O_RDONLY), data, 0x100);
kernel_base = *(size_t*)&data[0x84] - 0x19e1180;

// 2) uffd + 竞态
register_userfaultfd(uffd_buf_hijack, &pwn, hijack_handler);
write(fd, uffd_buf_hijack, 0x40);       // 缺页阻塞

// handler:
del();                                  // ioctl(0xFFF1) 释放
tty_fd = open("/dev/ptmx", O_RDWR);     // tty_struct 占位
uffd_buf[0] = 0x100005401;              // 伪造 tty magic/字段
uffd_buf[2] = kernel_base + 0x13e8030 - 0x60;
uffd_buf[3] = (heap_addr - 0x68) + 0x40; // 伪造 ops 表项
uffd_buf[4] = commit_creds; uffd_buf[5] = init_creds;
uffd_buf[7] = kernel_base + 0x9369cc;    // add rsp,0x188; pop rbx; ret
ioctl(uffd, UFFDIO_COPY, &uffdio_copy);

// 3) 触发：内联汇编装入寄存器后 syscall（rax=16 ioctl, rdi=tty_fd）
//    -> 伪造 tty->ops 分发 -> 栈迁移 -> commit_creds(init_creds) -> root
```

偏移（`0x19e1180`、`0x13e8030`、`0x9369cc` 等）为题目内核特定值，需按目标 vmlinux 重新计算。

## 变体与关联

- [[binary-pwn-kernel-notebook-noteedit-uffd-race-tty-vtable-rop]]：相同点是都用 userfaultfd 稳定竞态把 tty_struct 占位后劫持虚表做 kROP；差异点为本卡入口是 `/dev/knote` 的 ioctl add/del + write 拷贝缺页、伪造 tty 字段由缺页页整块覆盖进 tty_struct、伪造 ops 表放在内核堆（heap_addr 已泄露）内，Notebook 卡则是 noteedit 的 krealloc 换块竞态、靠 tty 自身虚表读泄露并伪造 `regcache_mark_dirty` 两段式 gadget。
- [[binary-pwn-kernel-sys-kernel-notes-kaslr-leak]]：`/sys/kernel/notes` 泄露内核基址的独立手法已有专卡（Ubuntu 等 world-readable notes 中含内核地址）；本卡只是把该泄露用于本题（偏移 0x84、减 `0x19e1180` 为题目特定换算），不重复阐述泄露原理。
- [[binary-pwn-kernel-n-tty-ops-read-hijack-pt-regs-stack-migration]]：本卡的内联汇编触发与 kROP 与其同源——syscall 入口把用户寄存器按 pt_regs 压入内核栈底，经 tty 函数指针劫持进入栈迁移 gadget 后把 pt_regs 当 ROP 链；差异是本卡劫持的是伪造 tty_struct 的 per-open ops（堆内伪造表），而非全局 `n_tty_ops` 表。
- 与 [[binary-pwn-kernel-babydriver-tty-struct-uaf-smep-rop]] 一类 tty_struct UAF 提权卡同属 tty 虚表劫持家族；本卡新增的可复用构件是"缺页拷贝整块覆盖 tty 字段 + 堆内伪造 ops 表"。
- 变体：若无 userfaultfd 权限，可用多线程硬竞争或 FUSE 缺页拖时间；若 notes 泄露不可用，需另找信息泄露原语（tty 虚表读、msg_msg 等）。

## 检测与防御

- CTF 环境：限制 unprivileged userfaultfd（`vm.unprivileged_userfaultfd=0`）、加固 tty 分配（`tty->ops` 只读校验/随机化）、对 `/sys/kernel/notes` 做权限收紧或内容裁剪（只暴露 build-id）、开启 SMEP/SMAP/SMEP + KPTI 与按对象类型隔离的 slab 校验。
- 通用内核：设备驱动避免"拷贝用户指针与对象释放可交错"的锁外生命周期操作（copy_from_user 前 pin 对象、拷贝后重校验引用计数），对 ioctl 参数结构做全量校验；生产内核禁用非特权 userfaultfd。
- 监控：非特权进程注册 userfaultfd、频繁 open /dev/ptmx 做堆喷、读取 /sys/kernel/notes、对 tty fd 发起异常 ioctl 的行为组合（CTF/研究环境外属可疑）。
