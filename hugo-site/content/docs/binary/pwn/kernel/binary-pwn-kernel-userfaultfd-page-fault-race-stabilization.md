---
id: binary-pwn-kernel-userfaultfd-page-fault-race-stabilization
title: userfaultfd 缺页接管稳定内核竞态：在 copy_from_user/copy_to_user 睡眠窗口内再入漏洞函数
type: scenario
domain: binary
path: binary/pwn/kernel
technique: userfaultfd-kernel-race-stabilization
tags:
- pwn
- kernel
- userfaultfd
- race-condition
- double-free
- ctf
- primitive
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V919
  verified_at: '2026-11-17T18:50:40+08:00'
  notes: 已对照原文全文核对（本篇 0 图）：uffd 创建/UFFDIO_API/UFFDIO_REGISTER(MISSING)/handler poll+read/事件前插入操作/UFFDIO_COPY 放行的流程与原文基本步骤一致；UFFDIO_ZEROPAGE、限制说明（vm.unprivileged_userfaultfd、seccomp、FUSE 替代）为补充的通用边界，与原文不冲突。dedup 相对 notebook uffd 卡与 FUSE 卡仅 related，本卡是可复用机制卡且文中两道完整利用链各自成卡，dedup_review 成立；dup-scan 未涉及。未复跑 PoC。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-userfaultfd-page-fault-race-stabilization/
draft: false
kb_aliases:
- userfaultfd 内核竞争
- uffd 稳定化
- 缺页接管竞态
- UFFDIO_COPY 放行
- copy_from_user 睡眠窗口
- 100% 命中 double free
---

## 一句话结论

userfaultfd 允许用户态程序接管缺页异常：把一块匿名映射注册为监视区后，内核在该区域执行 `copy_from_user`/`copy_to_user` 时会因缺页而睡眠，并把缺页事件交给用户的 handler 线程；攻击者在 handler 中执行「删除/再分配/再入漏洞函数」等操作，再用 `UFFDIO_COPY` 放行，就能把概率性的内核条件竞争（UAF、double free、TOCTOU）变成 100% 命中的确定性利用。

## 原理

- 内核访问 mmap 分配但尚未映射物理页的用户内存时触发缺页中断：内核先分配物理帧、读入内容、建立页表项，再继续原来的读写。
- `userfaultfd` 把这类缺页事件的处置权交给用户态：`syscall(__NR_userfaultfd, O_CLOEXEC|O_NONBLOCK)` 返回一个 fd；`UFFDIO_API` 初始化协议，`UFFDIO_REGISTER` 把某段地址范围以 `UFFDIO_REGISTER_MODE_MISSING` 注册为监视区。
- 之后内核线程访问监视区内未驻留的页时会被挂起，事件通过 poll/read 交给用户 handler（`UFFD_EVENT_PAGEFAULT`）；handler 完成自定义操作后调用 `UFFDIO_COPY`（把一页数据拷到缺页地址）或 `UFFDIO_ZEROPAGE` 放行内核线程。
- 这等价于在「内核函数执行到一半」时插入一段用户可控的执行窗口：竞态利用中最常见的形态是漏洞函数先取指针/释放对象、再 `copy_*_user`，缺页让第二步睡眠，handler 内完成对象复用或二次释放。
- 典型用法：double free 的两次 `kfree` 之间插入一次完整的 pop/free；UAF 的 `krealloc/kfree` 与新指针写回之间插入堆喷；TOCTOU 的校验与使用之间替换用户数据。
- 限制：现代内核默认 `vm.unprivileged_userfaultfd=0` 时，非特权进程需要 `CAP_SYS_PTRACE` 才能创建 userfaultfd；部分内核/发行版默认禁用；seccomp 也可能拦截 `userfaultfd` 系统调用。此时可用 FUSE 回调制造类似阻塞（见关联卡）。

## 触发条件

- 目标内核编译开启 `CONFIG_USERFAULTFD`，且 `vm.unprivileged_userfaultfd=1` 或进程具备 `CAP_SYS_PTRACE`；
- 漏洞代码路径会对用户提供的指针做 `copy_from_user`/`copy_to_user` 等可能缺页睡眠的操作，且该操作位于锁保护区或关键状态更新之间（`unlocked_ioctl`、无锁 `read/write` 等）；
- 攻击者能在同进程创建线程/轮询 uffd，并能 mmap 一块会被内核访问的地址；
- 如内核禁止 uffd，可评估 FUSE 用户态回调作为替代阻塞点。

## 利用步骤

1. 创建 uffd：`syscall(__NR_userfaultfd, O_CLOEXEC|O_NONBLOCK)`；`UFFDIO_API` 初始化（features=0）。
2. mmap 一块可读写匿名页作为「触发页」，用 `UFFDIO_REGISTER` 以 MISSING 模式注册。
3. 起一个 handler 线程：循环 `poll(uffd, POLLIN)` → `read(uffd_msg)` → 在自定义分支执行竞态操作（释放/重分配/再入漏洞函数）→ 构造 `uffdio_copy` 并 `UFFDIO_COPY` 放行。
4. 主线程把触发页地址作为漏洞函数的用户指针传入（如 ioctl 参数），内核拷贝时挂起 → handler 获得执行窗口 → 完成精确时序操作。
5. 放行后内核继续原操作，此时堆状态已被操纵，达成 UAF/双重释放等目标。
6. 后续按常规内核利用链完成泄露与提权（见关联的 kstack / KrazyNote / notebook 卡）。

## PoC

```c
// 创建并注册
uffd = syscall(__NR_userfaultfd, O_CLOEXEC | O_NONBLOCK);
struct uffdio_api api = { .api = UFFD_API, .features = 0 };
ioctl(uffd, UFFDIO_API, &api);

void *fault_page = mmap(NULL, 0x1000, PROT_READ|PROT_WRITE,
                        MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
struct uffdio_register reg = {0};
reg.range.start = (unsigned long)fault_page;
reg.range.len   = 0x1000;
reg.mode        = UFFDIO_REGISTER_MODE_MISSING;
ioctl(uffd, UFFDIO_REGISTER, &reg);
pthread_create(&thr, NULL, handler, (void*)uffd);

// handler（简化）
for (;;) {
    struct pollfd pfd = { .fd = uffd, .events = POLLIN };
    poll(&pfd, 1, -1);
    struct uffd_msg msg;
    read(uffd, &msg, sizeof(msg));
    if (msg.event != UFFD_EVENT_PAGEFAULT) continue;

    /* 竞态窗口：delete / new / 再入漏洞函数 等 */

    static char page[0x1000];
    struct uffdio_copy uc = {0};
    uc.src  = (unsigned long)page;
    uc.dst  = msg.arg.pagefault.address & ~0xfffUL;
    uc.len  = 0x1000;
    uc.mode = 0;
    ioctl(uffd, UFFDIO_COPY, &uc);   // 放行内核线程
}
```

## 变体与关联

- 无 uffd 时可改用 FUSE：把用户页映射成 FUSE 文件页，内核访问触发用户态 FUSE 回调阻塞，见 `binary-pwn-kernel-fuse-callback-race-stabilization`。
- 应用实例：`binary-pwn-kernel-kstack-ioctl-race-double-free-seqops-setxattr-rop`（pop 的 kfree 前再入 pop 造 double free）、`binary-pwn-kernel-krazynote-edit-race-overflow-modprobe`（Edit 的 copy_from_user 前 delete+New 造堆溢出）、`binary-pwn-kernel-notebook-noteedit-uffd-race-tty-vtable-rop`（krealloc 换块窗口造 UAF）。
- 变体：用 `UFFD_FEATURE_EVENT_FORK`/`EVENT_REMOVE` 处理多进程或 unmap；`UFFDIO_COPY_MODE_DONTWAKE` + `UFFDIO_WAKE` 批量放行；`madvise(MADV_DONTNEED)` 让同页反复触发缺页。
- 注意：handler 内不要依赖「刚被释放的块立即被自己的分配取回」——很多内核分配器路径在拷贝上下文不可重入，需在主线程或另一线程完成堆喷。

## 检测与防御

- 检测：非特权进程调用 `userfaultfd` 系统调用（审计/Seccomp 日志）；短时间内大量 `UFFD_EVENT_PAGEFAULT`；配合 ioctl 的异常线程模型。
- 防御：保持 `vm.unprivileged_userfaultfd=0`，需要时仅对受信进程授予 `CAP_SYS_PTRACE`；用 seccomp 阻断 `userfaultfd`；内核对 `copy_*_user` 不在自旋锁临界区内执行（从根源消除可睡眠窗口）。
