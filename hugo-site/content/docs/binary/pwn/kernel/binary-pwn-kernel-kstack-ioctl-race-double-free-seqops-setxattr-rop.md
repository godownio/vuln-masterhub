---
id: binary-pwn-kernel-kstack-ioctl-race-double-free-seqops-setxattr-rop
title: kstack：unlocked_ioctl 竞争双释放 kmalloc-32，uffd 精确化后经 seq_operations/setxattr 栈迁移 ROP 提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kstack-ioctl-race-double-free-seqops-setxattr-rop
tags:
- pwn
- kernel
- ctf
- double-free
- race-condition
- userfaultfd
- seq-operations
- setxattr
- stack-pivot
- rop
- kpti
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V919
  verified_at: '2026-11-17T18:50:42+08:00'
  notes: 已对照原文全文（0 图）与 exp 核对：push/pop 命令号、0x20 块布局、uffd 在 pop 的 copy_to_user 缺页窗口再入 pop 造 double free、seq_operations 占位泄露、setxattr 覆写、栈迁移 ROP 均与原文一致。核对中修正卡内三处：①原文反编译显示 push 仅 copy_from_user 失败时才回滚 head 并 kfree（成功后节点留在链表），卡原写『push 立刻释放』已改；②handler 窗口内 pop 泄露的是 chunk+8 即 seq_operations.stop（start 在 +0 被 pid 覆盖），卡原写 start 已改；③setxattr 数据从块首写入，data+0x18 对应 show 指针而非 start，已按结构体布局注明（原文文字称 start）。dedup 相对 seqops-uaf 卡为 new、notebook 卡 related，非同一链；dup-scan 未涉及。未复跑 exp，偏移需按目标 vmlinux 重算。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-kstack-ioctl-race-double-free-seqops-setxattr-rop/
draft: false
kb_aliases:
- kstack
- kstack ioctl 竞态双释放
- unlocked_ioctl double free
- seq_operations 泄露内核基址
- setxattr 覆盖函数指针
- mov esp 栈迁移
---

## 一句话结论

kstack 模块用无锁的 `unlocked_ioctl` 模拟栈的 push/pop：push 分配 0x20 slub 挂链（仅 `copy_from_user` 失败时才回滚 head 并释放），pop 按线程 id 查找并 `kfree`。两个线程并发 pop 可对同一 slub 重复释放；用 userfaultfd 在 `copy_to_user` 缺页时于第一次 `kfree` 之前再入一次 pop，可 100% 造出 double free。之后用 `seq_operations`（同属 kmalloc-32）占位泄露内核基址，再次 double free 后用 `setxattr` 覆写 `seq_operations` 偏移 0x18 处的 show 指针（原文文字称 start，按结构体布局 start/stop/next/show 依次在 0/8/0x10/0x18）为栈迁移 gadget，把栈搬到用户 mmap 的 ROP，经 `swapgs_restore_regs_and_return_to_usermode` 绕过 KPTI 返回用户态完成提权。

## 原理

- **模块逻辑**：`proc_ioctl` 处理两个命令。push（`1470889985`）：`kmem_cache_alloc(kmalloc_caches[5])` 取 0x20 块，`chunk+0` 存当前 pid、`chunk+16` 指向旧 head，随后 `head = chunk`，再从用户向 `chunk+8` 拷贝 8 字节数据；拷贝成功即返回（节点保留在链表中），只有拷贝失败时才回滚 `head = *(chunk+16)` 并 `kfree(chunk)` 返回 -22。pop（`0x57AC0002`）：从 head 找 pid 匹配的块，`copy_to_user` 输出 `chunk+8`，然后读 `*(chunk+16)` 更新 head 并 `kfree(chunk)`。双线程竞态下，主线程 pop 在 `copy_to_user` 之后才读 next、kfree，该读取可能发生在另一线程已 free 掉同一块之后，结构上依赖「已释放但未复用的块内容」。
- **竞态根因**：`unlocked_ioctl` 不使用内核全局锁，push/pop 之间没有同步；两个线程同时 pop 同一块时，线程 1 已定位到目标块、线程 2 先完成 `kfree`，线程 1 随后再次 `kfree`，得到 double free（同一 0x20 slub 进入 freelist 两次）。
- **uffd 精确化**：让 pop 的 `copy_to_user` 目标地址落在注册过的缺页页上：主线程 pop 在 `kfree` 前睡眠，handler 中再执行一次 pop 完成第一次释放，再 `UFFDIO_COPY` 放行主线程，主线程继续执行自己的 `kfree`，两次释放同一块。窗口确定，无需概率竞争。
- **泄露**：0x20 大小对应 kmalloc-32。打开 `/proc/self/stat` 会让内核分配 `seq_operations`（4 个函数指针，同样 0x20），可占用刚释放的块；用 push 把该块重新申请回来时不能覆盖 `+8`（会破坏函数指针），于是先用 uffd 在 push 的 `kmem_cache_alloc` 之后、`copy_from_user` 完成之前再入 pop 读出 `+8` 处的 `seq_operations.stop` 指针（`+0` 的 start 已被 push 写入的 pid 覆盖），减去静态偏移得到内核基址。
- **覆盖函数指针**：再次构造 double free（第三次 pop 竞态）后，用一个 0x20 块先被 `open("/proc/self/stat")` 分配为 `seq_operations`，同一块的另一次释放由 `setxattr("/tmp", name, data, 0x20, XATTR_CREATE)` 的内核复制缓冲（用户数据从块首开始写）占用，把 `data+0x18` 处（即 `seq_operations` 偏移 0x18 的 show 指针；原文文字称 start）写成 `mov esp, 0x5d000010` 之类的栈迁移 gadget。
- **栈迁移与提权**：提前 `mmap(0x5d000000-0x8000, 0x10000, RW, MAP_SHARED|MAP_ANON|MAP_POPULATE)` 并布置 ROP：`pop rdi; 0; prepare_kernel_cred; mov rdi,rax; commit_creds; swapgs_restore_regs_and_return_to_usermode`，随后是用户态返回地址、`user_cs/rflags/rsp/ss`。对 `victim_fd` 调 `read(victim_fd, buf, 1)` 触发 `seq_operations` 调用（start 正常返回后进入被覆盖的 show）即跳入 ROP；KPTI 开启时用 trampoline 返回用户态，用户 `rsp` 需指向可执行的有效映射。
- **为什么成立**：模块把「释放后仍读取链表字段」当作设计的一部分，等价于用已释放对象做链表节点；攻击者只要取得释放时序控制权，就能让 freed chunk 同时属于模块链表与内核其他子系统（seq_operations / setxattr），形成重叠。

## 触发条件

- 内核模块以 `unlocked_ioctl` 提供 push/pop，且 push 的 `copy_from_user` 成功时把新块留在链表中、失败时才回滚 head 并释放（kstack.ko 类实现）；
- 目标内核开启 KASLR/SMEP/SMAP/KPTI，攻击者已知对应符号偏移（从 vmlinux 提取）；
- 允许创建 userfaultfd（或能以线程硬竞争命中窗口）；可打开 `/proc/self/stat`、可调用 `setxattr`；
- kmalloc-32 存在 seq_operations 等可利用对象。

## 利用步骤

1. 逆向确认 push/pop 命令号、0x20 块布局（`pid`、8 字节数据、next 指针）与 unlocked_ioctl 无锁特性。
2. 注册 userfaultfd 监视触发页；主线程 `pop` 到该页地址 → `copy_to_user` 缺页睡眠 → handler 内再 `pop` 一次完成第一次 `kfree`；`UFFDIO_COPY` 放行，主线程执行第二次 `kfree`，double free 完成。
3. `open("/proc/self/stat")` 让 `seq_operations` 占用该块；`push(fault_ptr+0x1000)` 并在 handler 窗口内 `pop` 读出 `+8` 处 stop 指针，减偏移得 `kernel_base`。
4. 第三次构造 double free；`open("/proc/self/stat")` 让一个 slub 成为 `seq_operations`，`setxattr` 用 0x20 用户数据改写同一块，把偏移 0x18 的 show 指针覆盖为栈迁移 gadget。
5. 提前 mmap 好迁移目标地址并布置 ROP（`prepare_kernel_cred`/`commit_creds`/KPTI trampoline 返回 `get_shell`）。
6. 对 victim fd 调 `read()` 触发 `seq_operations` 调用（被覆盖的 show 指针）→ 栈迁移 → ROP → root。

## PoC

```c
// 第一次 double free：pop 的 copy_to_user 缺页时再入 pop
puts("Doubel free:");
Output(fault_ptr);          // 主线程 pop，copy_to_user 缺页挂起
usleep(300);

// handler case 0
puts("First Double Free");
Output(&value);             // 第一次 kfree(slub)
printf("faultd free ok, popped: %016lx\n", value);
// 随后 UFFDIO_COPY 放行 → 主线程 kfree(slub) 第二次释放
```

```c
// 泄露：open /proc/self/stat 占位后，push 窗口内 pop 读出 seq_operations.stop（+8）
int fd1 = open("/proc/self/stat", O_RDONLY);
Input(fault_ptr+0x1000);    // push 在 alloc 后、copy_from_user 前挂起
// handler case 1: Output(&value); kernel_base = value - offset;
```

```c
// 覆盖 seq_operations 偏移 0x18 的 show 指针（原文称 start）为栈迁移 gadget
char data[0x30] = {0};
memset(data, '0', 0x30);
*(unsigned long*)((unsigned long)data + 0x18) = kernel_base + stack_pivot; // mov esp,0x5d000010
setxattr("/tmp", "seccon", (void*)data, 0x20, XATTR_CREATE);
read(victim_fd, buf, 1);    // 触发 seq_operations 调用 → 栈迁移 → ROP
```

```text
ROP: pop rdi; 0; prepare_kernel_cred; mov rdi,rax; commit_creds;
     swapgs_restore_regs_and_return_to_usermode; ...; get_shell
```

## 变体与关联

- 竞争稳定化机制见 `binary-pwn-kernel-userfaultfd-page-fault-race-stabilization`；无 uffd 时也可用多线程紧循环硬爆窗口。
- seq_operations 泄露与劫持的同族卡：`binary-pwn-kernel-seqops-uaf-pt-regs-stack-migration`、`binary-pwn-kernel-kqueue-maxentries-intwrap-seqops-ret2usr`；KPTI 绕过见 `binary-pwn-kernel-kpti-bypass-swapgs-restore-trampoline`。
- 栈迁移 gadget 可用 `mov esp, imm32`、`xchg eax,esp` 等；用户页需 RWX 且按 gadget 立即数选址。
- 边界：kmalloc-32 无 seq_operations 可用（版本差异）、`setxattr` 被禁用、uffd 被禁止时需要换占位对象或改硬竞争。

## 检测与防御

- 检测：对内核模块 ioctl 的高频并发调用与异常线程模型；进程创建 userfaultfd、大量缺页事件；`setxattr` 后紧跟 `read(/proc/self/stat)`；模块日志中的 double free/Oops。
- 防御：内核模块的 ioctl 使用全局锁或 refcount 保护共享链表，禁止释放后仍使用节点字段；开启 `vm.unprivileged_userfaultfd=0` 与 seccomp；开启 KASLR/KPTI/SMEP/SMAP 并限制非特权 `setxattr` 滥用。
- 说明：本卡为 CTF 赛题链整理，exp 未在本文复跑，偏移（`0x13be80`、`0x2cae0` 等）与内核版本绑定，实战需按目标 vmlinux 重新计算。
