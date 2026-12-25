---
id: binary-pwn-kernel-userfaultfd-setxattr-heap-spray-primitive
title: 内核堆喷原语 userfaultfd+setxattr：跨页缺页停驻 kvalue，全控 8/16 字节小对象且无头部，支撑 UAF 复用
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-userfaultfd-setxattr-heap-spray
tags:
- kernel
- pwn
- linux-kernel
- heap-spray
- userfaultfd
- setxattr
- uaf
- exploitation-primitive
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1426
  verified_at: '2026-12-20T13:27:39+08:00'
  notes: 已对照原文核对：setxattr 的 kmalloc(size)+copy_from_user+kfree 路径、userfaultfd 页边界缺页挂起停驻 kvalue、DCCP UAF（16 字节）与 IrDA（56 字节）案例均与原文一致；PoC 为原文描述拼装的最小示意，未实测。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-userfaultfd-setxattr-heap-spray-primitive/
draft: false
kb_aliases:
- userfaultfd 堆喷
- setxattr 堆喷
- setxattr + userfaultfd 通用堆喷
- 缺页停驻堆喷
- 无头部内核堆喷
- 小对象内核堆喷
- 通用内核堆喷
---

## 一句话结论

`setxattr()` 的 `kvalue = kmalloc(size)` 分配大小由用户决定、内容经 `copy_from_user(kvalue, value, size)` 从对象偏移 0 起整块可控（没有内核填写的头部），唯一缺点是同一调用路径末尾会 `kfree(kvalue)`；把用户源缓冲区放在两个相邻页的边界上（前 8 字节在已驻留页、其余在被 `userfaultfd` 监控页），`copy_from_user` 拷完头部字节后会在缺页上停住，使已分配的 `kvalue` 长时间停驻在内核堆里——于是在 UAF 利用窗口内得到一种"任意小对象（直到 kmalloc-8/16）、头部完全可控、且能存活"的通用堆喷原语。

## 原理

- **已有堆喷的局限（原文背景）**：`msgsnd()` → `do_msgsnd` → `load_msg` → `alloc_msg` 走 `kmalloc(sizeof(struct msg_msg) + alen)`，随后 `copy_from_user(msg + 1, src, alen)`：对象前 48 字节是内核写入的 `struct msg_msg` 头，用户数据从 48 字节之后开始，因此对 kmalloc-8/16/32 目标对象、或需要控制对象前 48 字节（如函数指针位于偏移 0）的目标没有用；`add_key()`、`sendmsg()` 等已知喷射同样存在对象大小限制或不可控头部。
- **通用堆喷的三个条件（原文归纳）**：
  1. 对象大小由用户控制，小到 kmalloc-8 也不受限；
  2. 对象内容由用户控制，对象开头没有不受控的头部；
  3. 利用阶段目标对象要能"呆"在内核中（对复杂 UAF 与条件竞争尤其关键）。
- `msgsnd` 只满足第 3 条（对象会一直留在内核，直到进程退出或 `msgrcv` 取走消息）。另有一类路径满足 1、2 却不满足 3——典型是 `setxattr()`：
  - `if (size)` 分支执行 `kvalue = kmalloc(size, GFP_KERNEL | __GFP_NOWARN)`（`size` 用户可控，超过 `XATTR_SIZE_MAX` 才 -E2BIG，kmalloc 失败才退回 vmalloc）；
  - `copy_from_user(kvalue, value, size)` 把用户数据从偏移 0 起拷入对象，无内核头；
  - 随后 `vfs_setxattr(...)`，同一函数在 `out:` 处 `kfree(kvalue)`。
  - 即分配与释放都在一次系统调用内完成，单独使用无法让对象在返回后继续存活。
- **用 userfaultfd 补齐第 3 条**：
  - `userfaultfd` 把用户态匿名页的缺页处置权交给用户态：`UFFDIO_REGISTER`（`MISSING` 模式）注册的页未驻留时，内核访问会在缺页处睡眠，事件交由用户 handler 线程；handler 不放行（或延后 `UFFDIO_COPY`），内核线程就一直停在那里。
  - 把用户源缓冲区布置在"页 A（已驻留）+ 页 B（ufd 监控、未驻留）"的边界上：目标对象的前 8 字节（如函数指针）放在页 A 末尾，其余字节落在页 B 开头。页 A 的缺页仍由内核正常处理，无需注册。
  - `setxattr` 走到 `copy_from_user(kvalue, value, size)` 时，先把页 A 上的前 8 字节拷进 `kvalue`，随后访问页 B 触发缺页，内核执行流停在 `copy_from_user` 里，`kvalue` 已分配且前 8 字节已被用户数据写入。
  - handler 线程故意 sleep N 秒（长期不放行），这个对象就"停驻"在内核堆中；另一个线程/进程在该窗口内触发目标 UAF，`kvalue` 即可复用刚被释放的同尺寸悬空块。
- **为什么能覆盖小对象与头部**：`kvalue` 的分配大小就是 `size`（原文示例：16 字节目标 → kmalloc-16；56 字节对象 → kmalloc-64），且用户数据从偏移 0 开始；把页边界切在"必须可控的前缀"之后（如前 8 或 16 字节），即可精确控制对象头部字段。
- **术语说明（原文）**：UAF 利用里说"堆喷射"其实不准确——通常不需要喷多个对象，只要有一个分配恰好落回之前释放的悬空对象内存即可；大量分配式喷射主要适用于堆溢出等其他堆相关漏洞，本技术两者都支持。
- **局限（原文）**：单一用户态线程既做 handler 又执行主路径时，主执行流会被缺页挂起；解决办法是 fork 另一个进程或创建第二个线程（如子进程做堆喷、父进程触发 UAF）。

## 触发条件

- Linux 内核开启 `CONFIG_USERFAULTFD` 且允许非特权用户创建 userfaultfd（较新内核默认 `vm.unprivileged_userfaultfd=0`，需 `CAP_SYS_PTRACE` 或相应 sysctl 放开；seccomp 也可能拦截 `userfaultfd`）；
- `setxattr` 系统调用未被 seccomp 拦截，且 `size` 可取到目标 kmalloc cache 尺寸（`0 < size <= XATTR_SIZE_MAX`）；文件/路径可写（如 tmpfs 上的文件）；
- 存在可被同尺寸 `kvalue` 复用的悬空对象（UAF），并有另一线程/进程能在停驻窗口内触发它；
- 能 mmap 相邻两页并把源对象放在页边界（对象头字节在已驻留页、其余在 ufd 监控页）。

## 利用步骤

1. 确定目标对象大小（原文示例 16 字节，前 8 字节为函数指针；另一例 56 字节，前 16 字节为目标指针）以及必须可控的前缀字节数。
2. `mmap` 两个相邻页 A、B；把用户源对象放在 `A + PAGE_SIZE - 8` 处，使前 8 字节落在页 A 末尾、其余落在页 B；先写好页 A 内的前缀字节；页 B 不要先写（保持未驻留）。
3. 创建 `userfaultfd` 并 `UFFDIO_API` 初始化，用 `UFFDIO_REGISTER`（`UFFDIO_REGISTER_MODE_MISSING`）只注册页 B；起 handler 线程，收到 `UFFD_EVENT_PAGEFAULT` 后 sleep（不放行，让对象停驻）。
4. 子进程/线程调用 `setxattr(path, name, A + PAGE_SIZE - 8, size, 0)`：内核 `kmalloc(size)` 并拷贝页 A 的前缀后，在页 B 缺页处停住，`kvalue` 停驻。
5. 在挂起窗口内由另一线程/父进程触发目标 UAF（先释放悬空对象；必要时多次重复 setxattr 提高命中率），使 `kvalue` 落在悬空地址上。
6. 之后继续常规 UAF 利用链（泄露、劫持被覆盖的函数指针等）；该次 `setxattr` 调用最终可放弃（进程退出/放行后 `kfree`）。

## PoC

原文只给了解释性代码路径与布局描述，未给出完整可运行 PoC；以下为按原文描述拼装的最小示意（目标对象 16 字节、前 8 字节为函数指针）：

```c
#define PS 4096
static void fake_fn(void) { /* 提权 payload */ }

/* 1. 页 A 已驻留，页 B 不触碰（未驻留），对象跨页边界 */
char *buf = mmap(NULL, 2*PS, PROT_READ|PROT_WRITE,
                 MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
char *obj = buf + PS - 8;          /* 前 8 字节在页 A 末尾 */
*(void **)obj = (void *)fake_fn;   /* 函数指针进入页 A */

/* 2. 只监控页 B */
int uffd = syscall(__NR_userfaultfd, O_CLOEXEC|O_NONBLOCK);
struct uffdio_api api = { .api = UFFD_API };
ioctl(uffd, UFFDIO_API, &api);
struct uffdio_register reg = {0};
reg.range.start = (unsigned long)(buf + PS);
reg.range.len   = PS;
reg.mode        = UFFDIO_REGISTER_MODE_MISSING;
ioctl(uffd, UFFDIO_REGISTER, &reg);

/* handler 线程：poll/read(uffd) 收到 UFFD_EVENT_PAGEFAULT 后 sleep 或长期挂起，
   不放行 UFFDIO_COPY —— setxattr 的内核线程停在 copy_from_user，kvalue 停驻 */

if (fork() == 0) {
    /* 3. 子进程：kmalloc(16) 后拷完前 8 字节即在页 B 缺页，停驻 kmalloc-16 */
    setxattr("/tmp/f", "user.x", obj, 16, 0);
    _exit(0);
}
/* 4. 父进程：窗口内触发目标 UAF，让悬空的 16 字节对象被停驻的 kvalue 顶替 */
trigger_target_uaf();
```

## 变体与关联

- [[binary-pwn-kernel-msgsnd-msg-msg-heap-spray-primitive]]：msgsnd/msg_msg 堆喷——满足"对象留在内核"但有 0x30 不可控头；本卡是其在"小对象/全控头部"维度的互补原语，原文即以 msgsnd 的 48 字节不可控头作为对照。
- [[binary-pwn-kernel-userfaultfd-page-fault-race-stabilization]]：同一 userfaultfd 机制的另一用法——把缺页嵌进漏洞函数自己的 `copy_from_user`/`copy_to_user` 以放大竞态（TOCTOU/double free）；本卡是让"本来会立即 kfree 的 kmalloc 对象停驻"，用于替代堆喷，不改漏洞本身的时序。
- [[binary-pwn-kernel-kstack-ioctl-race-double-free-seqops-setxattr-rop]]：另一类借 `setxattr` 的用法（作栈迁移 ROP 载荷），不是本卡的停驻堆喷。
- 原文实战案例：作者在研讨会演示中用该技术攻破最近的 DCCP UAF 漏洞（目标对象 16 字节，前 8 字节为函数指针，对应 kmalloc-16）和 IrDA 子系统的另一个 0day（对象 56 字节，前 16 字节为目标指针，对应 kmalloc-64）。
- 变体：原文称还有其它满足"用户控 size + copy_from_user 全控内容 + 同路径释放"的 kmalloc→kfree 内核路径，都可与 userfaultfd 组合成同类堆喷；无 userfaultfd 时可用 FUSE 回调制造类似阻塞，见 [[binary-pwn-kernel-fuse-callback-race-stabilization]]。
- 边界：主执行线程会被缺页挂起，须另起线程/子进程触发 UAF；对象被放行后仍会走 `kfree`，命中必须发生在挂起窗口内；`vm.unprivileged_userfaultfd=0` 的内核上非特权用户不可用。

## 检测与防御

- 检测：非特权进程出现 `userfaultfd` 系统调用 + `UFFDIO_REGISTER`（注册匿名页）且与 `setxattr` 并发；同一线程长时间阻塞在 `copy_from_user` + `setxattr` 路径（`/proc/<pid>/stack` 可见）；短时间反复以同一非标准尺寸（如 16/56 字节）调用 setxattr 并为每个调用安排缺页挂起。
- 防御：内核设 `vm.unprivileged_userfaultfd=0`（默认收紧）或仅对受信容器开启；seccomp 限制 `userfaultfd` 与非必要 `setxattr`；开启 `CONFIG_SLAB_FREELIST_HARDENED`/`SLAB_FREELIST_RANDOM` 降低命中，KASAN 提高暴露；对长时间处于内核缺页睡眠的用户线程做告警。
