---
id: binary-pwn-kernel-ecryptfs-procfs-recursive-pagefault-stack-overflow-lpe
title: ecryptfs 叠加 /proc/$pid 递归缺页撑爆内核栈（CVE-2016-1583）：FUSE 暂停 + pipe 页喷覆写相邻栈分配，返用户态保留 KERNEL_DS 改 core_pattern 提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: ecryptfs-procfs-recursive-pagefault-kernel-stack-overflow-lpe
tags:
- linux-kernel
- ecryptfs
- procfs
- stack-overflow
- recursive-pagefault
- fuse
- pipe-spray
- kernel-ds
- core-pattern
- lpe
- cve-2016-1583
cve:
- CVE-2016-1583
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1462
  verified_at: '2026-12-21T07:54:25+08:00'
  notes: 已对照原文全文与5张图核对：内核栈无防护页、FILESYSTEM_MAX_STACK_DEPTH、procfs mem/environ/cmdline 无 mmap 处理函数、ecryptfs 缺页经 kernel_read 走 environ_read 远程缺页递归、prctl(PR_SET_MM, PR_SET_MM_MAP) 布置 environ、ecryptfs matroska 链 C→B→A、thread_info 布局颜色（已修正 status/flags 颜色归属）、cmdline 底层 5-QWORD 洞、environ/cmdline 与 write()+uid_map 深度组合、FUSE 暂停 + clone/pipe 两次写覆栈、new_stack 直接返回用户态保留 KERNEL_DS、kernel_write 覆写 coredump 处理程序并 SIGSEGV 提权、修复提交 2f36db710093/e54ad7f1ee26 均与原文一致。CVE-2016-1583 原文未写，按公开披露与原文两个修复提交对应，正文已注明原文未标注，cve 字段评估后保留；affected_versions 原文未给区间，保持为空。未验证点：未复跑（原文未附完整 exploit 源码）。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-ecryptfs-procfs-recursive-pagefault-stack-overflow-lpe/
draft: false
kb_aliases:
- ecryptfs 递归缺页栈溢出
- CVE-2016-1583
- ecryptfs /proc 递归 page fault
- 内核栈溢出 FUSE pipe 页喷
- Linux 内核递归栈溢出提权
- procfs 叠加 ecryptfs
- 保留 KERNEL_DS 任意内核读写
---

## 一句话结论

Linux 内核栈只有 16KB（x86-64，且由 buddy 分配、无 guard page）。ecryptfs 支持 mmap 且缺页时用 `kernel_read()` 读下层文件，而 `/proc/$pid/environ`、`cmdline` 只有 VFS read 处理函数：把 ecryptfs 以 `/proc/$A` 为下层挂载后得到可 mmap 的 `/tmp/$A/environ`，再用非特权可用的 `prctl(PR_SET_MM_MAP)` 把进程 A 的 environ 区域指向含合法 ecryptfs 密文的内存，并嵌套加密"套娃"成 C→B→A 的链，进程 C 的一次缺页就会沿链递归触发 B、A 的缺页并让内核栈溢出；溢出落到栈前面的分配（pipe 数据页）后，用 FUSE 暂停递归线程、pipe 二次写入覆写保存的 RIP 与新栈，直接返回到用户态并保留 addr_limit=KERNEL_DS，借 pipe 读写获得任意内核读写，最后覆写 coredump 处理程序（core_pattern）并以 SIGSEGV 触发，以 root 执行脚本完成本地提权。

## 原理

- **内核栈没有防护页**：用户态进程栈约 8MB 且有防护页；内核栈（x86-32 4/8KB、x86-64 16KB，由 `THREAD_SIZE_ORDER`/`THREAD_SIZE` 指定）用 buddy 分配器按页的 2 次幂分配，不建 guard page——溢出就与相邻分配（页面）重叠，所以内核代码平时不能在栈上放大对象、也必须防过度递归。
- **堆叠文件系统放大栈深度**：ecryptfs、overlayfs 等把 VFS 操作转发到底层文件系统，每次转发都多一层调用帧，增加内核栈使用；内核用 `FILESYSTEM_MAX_STACK_DEPTH` 限制嵌套层数（最多两层堆叠 fs 叠在非堆叠 fs 之上）防止靠堆叠自身递归。
- **procfs 三个可访问他进程虚拟内存的文件**：`mem`（整个虚拟地址空间，需要 PTRACE_MODE_ATTACH）、`environ`（`mm->env_start`..`env_end`，PTRACE_MODE_READ）、`cmdline`（`mm->arg_start`..`arg_end`）。文章用假想图说明：若能把 `/proc/$B/mem` 映射进 C、把 `/proc/$A/mem` 映射进 B，就会形成递归缺页——但 `mem`/`environ`/`cmdline` 只有 `.read`/`.write` 等 VFS 处理函数（`proc_pid_cmdline_ops`、`proc_mem_operations`、`proc_environ_operations`），**没有 mmap 处理函数**，直接 mmap 不成立。
- **ecryptfs 的 mmap 恰好能走 VFS read**：ecryptfs 面向用户的是明文、下层是密文，所以它不能转发下层 mmap 而要用自己的 page cache；缺页时它通过 `kernel_read()` 调用**下层文件系统的 VFS 读处理函数**取密文页——而 `/proc/$pid/environ` 的读处理函数 `environ_read` 会 `access_remote_vm → get_user_pages → handle_mm_fault` 去同步访问目标进程虚拟内存。于是一次 ecryptfs 缺页可以引发对另一进程的远程缺页，层层递归。
- **把普通数据变成 ecryptfs 合法密文**：`/proc/$A/environ` 开头若含合法 ecryptfs 头，则 ecryptfs 挂载下的 `/tmp/$A/environ` 可 mmap。非特权进程在开启 CONFIG_CHECKPOINT_RESTORE 的内核（Ubuntu 发行版内核）可用 `prctl(PR_SET_MM, PR_SET_MM_MAP, &mm_map, sizeof(mm_map), 0)` 设置 `arg_start/arg_end/env_start/env_end`，把 environ 区域指向任意虚拟内存（如装着密文数据的匿名映射）。没有该配置的内核可用"重执行调整参数/环境长度后替换部分栈内存映射"的稍麻烦办法。
- **ecryptfs matroska（套娃）**：要让链重复，上层 environ 解出的明文必须是下一层合法的 ecryptfs 密文（密文里套密文），每层解密得到下一层的密文，形成进程链 C（mmap `/tmp/$B/environ`）→ B（environ 指向 `/tmp/$A/environ` 的密文）→ A（environ 指向匿名映射里的嵌套密文）。C 缺页 → ecryptfs 经 `kernel_read → environ_read(B)` → B 缺页 → `environ_read(A)` → A 缺页 …… 递归展开。
- **挂载可达性**：`mount.ecryptfs_private` 是 setuid helper（ecryptfs-utils 提供，Ubuntu 安装时启用主目录加密会装上），只校验用户拥有源目录——用户拥有自己进程的 `/proc/$PID`，因此非特权用户即可用 `/proc/$pid` 作为下层挂载 ecryptfs（需单密钥模式以禁用文件名加密）。
- **栈溢出后不能碰的东西**：溢出会覆盖栈底 `thread_info` 一带（图 03 布局：`STACK_END_MAGIC`、`addr_limit`、`cpu` 为红色不可破坏；`status`/`<unused>`/`bitflags` 等为绿色可改；`flags` 为黄色，视取值可能出问题）。`restart_block` 已移出 thread_info；由于溢出由含 `kernel_read()` 帧的栈触发，`addr_limit` 本来就是 KERNEL_DS、返回时才会重置为 USER_DS；Ubuntu Xenial 还开了 `CONFIG_SCHED_STACK_END_CHECK`（调度时校验栈底 canary，不对则 panic）。
- **洞与对齐**：递归底层若用 `cmdline` 而不是 `environ`，递归过程中会留下一个 5 个 QWORD 的洞，足以覆盖从 `STACK_END_MAGIC` 到 `flags` 的全部内容（图 04：调试模块用 0xdead… 标记喷栈，可见绿色洞）。要在正确深度命中该洞：每层可分别选 environ 或 cmdline（栈帧大小与洞模式不同）；任何 `copy_from_user()` 都是缺页入口；可把任意写系统调用与任意 VFS 写处理函数配对（如 `write()` 系统调用 + `uid_map` 的 VFS 写处理函数）微调深度。
- **暂停与覆写**：把映射链末尾的匿名映射换成 FUSE 映射（userfaultfd 不捕获远程内存访问），缺页就停在 FUSE；前面的分配用 pipe 数据页占位——`clone()`（比 fork 复制内容少、内存噪声小）触发缺页的同时向空管道写入以 buddy 分配页面。第一次把管道页填到"递归进程预期 RSP 之后第一个保存 RIP"之前（写多了会先破坏栈数据导致崩溃）；在 FUSE 暂停期间再对所有管道做第二次写，用攻击者构造的新栈覆盖保存的 RIP 及其后数据（图 05）。
- **保留 KERNEL_DS 返回用户态**：溢出期间 addr_limit 保持 KERNEL_DS；若沿保存的栈帧正常返回最终会重置回 USER_DS——所以构造的新栈直接 iret 回用户态（user RIP/CS/RFLAGS/RSP/SS），跳过重置，addr_limit 留为 KERNEL_DS，`copy_to_user/copy_from_user` 地址检查不再拦内核地址；用 pipe 的写/读（copy_from_user…）即可读写任意内核地址。
- **KASLR 前提**：当时 Ubuntu 的 KASLR 需在命令行手动启用（默认关闭），多数机器未开启，因此内核文本/静态数据地址（如 core_pattern、syscall 处理函数地址）已知；文中新栈使用了固定内核地址（0xffffffff...）。
- 原文未标注 CVE 编号；该 ecryptfs/procfs 递归缺页问题公开编号为 CVE-2016-1583，修复提交 e54ad7f1ee26（禁止在 procfs 上叠加任何文件系统）与 2f36db710093（无 mmap 处理函数的文件不允许经 ecryptfs 打开）均见原文。

## 触发条件

- 目标为未打上述修复的 Linux 内核，启用 ecryptfs（模块/内置）且存在 ecryptfs-utils 的 setuid helper `mount.ecryptfs_private`（Ubuntu 启用主目录加密的环境默认具备）。
- 攻击者为本地非特权用户（无需 root 启动；漏洞即本地提权）。
- 内核开启 CONFIG_CHECKPOINT_RESTORE 时可方便地用 prctl 布置 environ 区域；否则需用重执行调整 arg/env 长度的替代法。
- 可利用性前提：能把溢出对齐到洞并落在可控的相邻分配（pipe 页）、能用 FUSE 暂停递归线程、KASLR 关闭（当时默认）或已泄内核地址。

## 利用步骤

1. 进程 A：把含合法 ecryptfs 密文（最内层）的数据放进 A 的匿名映射，用 `prctl(PR_SET_MM, PR_SET_MM_MAP, &mm_map, sizeof(mm_map), 0)` 将 `env_start/env_end` 指向它（CONFIG_CHECKPOINT_RESTORE 情况）。
2. 以 `/proc/$A` 为下层、单密钥模式（禁用文件名加密）用 `mount.ecryptfs_private` 挂载到 `/tmp/$A`；`/tmp/$A/environ`（或 cmdline）即成为可 mmap 的解密视图。
3. 对进程 B 重复：把"1 层 ecryptfs 密文"放进 B 的 environ 区并经 `/tmp/$B/environ` 暴露；同理可再叠层形成 C→B→A 的 matroska 链（B 的明文数据是 A 层的密文）。
4. 进程 C mmap `/tmp/$B/environ` 并触发缺页（用户态访问或内核 `copy_from_user`），递归链展开：`environ_read(B) → access_remote_vm → get_user_pages → handle_mm_fault → ecryptfs_readpage → kernel_read → environ_read(A) …`，每层都在内核栈上多压一组帧，直至栈溢出到栈前的分配。
5. 按图 03/04 的布局选择每层 environ/cmdline 与 `write()`+`uid_map` VFS 写处理程序等组合，使溢出深度落在洞上、避开 STACK_END_MAGIC/addr_limit/cpu 等不可破坏字段（并用 cmdline 底层的 5-QWORD 洞覆盖从 STACK_END_MAGIC 到 flags 的内容）。
6. 把链末端的匿名映射换成 FUSE 映射让缺页停在 FUSE；用 `clone()` 触发缺页的进程向 pipe 写入占位页面，填到预期 RSP 后第一个保存 RIP 之前。
7. FUSE 暂停期间对管道做第二次写，用新的栈（含伪造的返回地址/新栈指针）覆盖保存的 RIP 及其后数据。
8. 杀死 FUSE 服务器进程恢复递归进程：新栈让内核直接返回用户态 `post_corruption_user_code`（不再走会把 addr_limit 重置为 USER_DS 的返回路径）。
9. 在用户态用 pipe 读写（KERNEL_DS 下 copy_to_user/copy_from_user 不再检查）实现任意内核读写；把 coredump 处理程序（静态 core_pattern）覆写为 `|/tmp/crash_to_root`，引发 SIGSEGV 让内核以 root 执行该程序，得到 root shell。

## PoC

原文是译文、未附完整 exploit 源码，给出的是关键片段（amd64）：

```c
/* 1) 通过 prctl 设置 mm 区域（原文仅提及调用，未给完整 mm_map 结构） */
prctl(PR_SET_MM, PR_SET_MM_MAP, &mm_map, sizeof(mm_map), 0);
```

```c
/* 2) 攻击者构造的新栈：直接返回到用户态；返回指针为 syscall 处理函数（内核地址，KASLR 关闭） */
unsigned long new_stack[] = {
  0xffffffff818252f2, /* return pointer of syscall handler */
  /* 16 useless registers */
  0x1515151515151515, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
  (unsigned long) post_corruption_user_code, /* user RIP */
  0x33, /* user CS */
  0x246, /* EFLAGS: most importantly, turn interrupts on */
  /* user RSP */
  (unsigned long) (post_corruption_user_stack + sizeof(post_corruption_user_stack)),
  0x2b /* user SS */
};
```

```c
/* 3) addr_limit 保留 KERNEL_DS 时的任意内核写（pipe 读写） */
void kernel_write(unsigned long addr, char *buf, size_t len) {
  int pipefds[2];
  if (pipe(pipefds))
    err(1, "pipe");
  if (write(pipefds[1], buf, len) != len)
    errx(1, "pipe write");
  close(pipefds[1]);
  if (read(pipefds[0], (char*)addr, len) != len)
    errx(1, "pipe read to kernelspace");
  close(pipefds[0]);
}

/* 4) 覆盖 coredump 处理程序后触发 SIGSEGV 拿 root */
char *core_handler = "|/tmp/crash_to_root";
kernel_write(0xffffffff81e87a60, core_handler, strlen(core_handler)+1);
```

递归栈帧（原文调用栈节选，`handle_mm_fault → __get_user_pages → ... → environ_read → ... → ecryptfs_readpage → filemap_fault → __do_fault → handle_mm_fault` 循环）：

```text
[<ffffffff811bfb5b>] handle_mm_fault+0xf8b/0x1820
[<ffffffff811bac05>] __get_user_pages+0x135/0x620
...
[<ffffffff8127a892>] environ_read+0x122/0x1a0
...
[<ffffffff812126b0>] kernel_read+0x50/0x80
[<ffffffff81304d53>] ecryptfs_read_lower+0x23/0x30
[<ffffffff81305df2>] ecryptfs_decrypt_page+0x82/0x130
[<ffffffff813040fd>] ecryptfs_readpage+0xcd/0x110
[<ffffffff8118f99b>] filemap_fault+0x23b/0x3f0
[<ffffffff811bc120>] __do_fault+0x50/0xe0
[<ffffffff811bfb5b>] handle_mm_fault+0xf8b/0x1820   # 开始下一轮递归
```

## 变体与关联

- 相关手法卡：[[binary-pwn-kernel-fuse-callback-race-stabilization]]（FUSE 缺页回调暂停内核线程的通用手法）、[[binary-pwn-kernel-stack-pivot-mov-esp-userland-fake-stack]] 与 [[binary-pwn-kernel-stack-leak-cr4-smep-smap-ret2usr]]（内核栈溢出后的控制流劫持/ROP 其它做法）、[[binary-pwn-kernel-cve-2019-2215-binder-thread-uaf-iovec-addrlimit-cred-lpe]]（改 addr_limit 提权思路）；覆写 core_pattern 提权与 modprobe_path 类卡同理。
- 无 CONFIG_CHECKPOINT_RESTORE 时：重执行目标进程使参数/环境区长度可控，再替换部分栈内存映射以定位 environ/cmdline 区域。
- 同一缺陷也可仅让内核栈溢出崩溃（DoS），文章用完整利用证明可提权到 root。
- 修复：2f36db710093 让 ecryptfs 拒绝打开没有 mmap 处理函数的文件；e54ad7f1ee26 禁止在 procfs 之上叠加任何文件系统。作者在漏洞报告中还建议内核栈加防护页、把 thread_info 从栈底移出（类似其它 OS 与 grsecurity 的做法），呼应后续内核的改动。

## 检测与防御

- 升级内核到含上述两提交的版本（ecryptfs 校验 lower 文件是否有 mmap 处理程序；procfs 禁止被堆叠）。
- 检测：非特权用户以 `/proc/<pid>` 作为下层挂载 ecryptfs（mount.ecryptfs_private 参数异常）；`prctl(PR_SET_MM, ...)` 被非特权进程调用；内核日志出现栈溢出/STACK_END_MAGIC 校验失败/oops；异常大量 clone + FUSE 挂载 + pipe 写组合。
- 防御：最小化 setuid helper（如无需加密主目录可移除 ecryptfs-utils 的 mount.ecryptfs_private）；启用 KASLR（并避免关闭）；开启 CONFIG_SCHED_STACK_END_CHECK 等栈完整性检查；限制非特权 FUSE/用户命名空间；后续内核已默认给内核栈加 guard page 并移除栈底 thread_info。
