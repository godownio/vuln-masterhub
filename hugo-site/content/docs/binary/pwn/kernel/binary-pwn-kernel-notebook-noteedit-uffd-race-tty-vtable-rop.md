---
id: binary-pwn-kernel-notebook-noteedit-uffd-race-tty-vtable-rop
title: 内核模块 noteedit 的 krealloc + copy_from_user 缺页竞态 UAF：userfaultfd 稳定化与 tty_struct 虚表劫持 ROP 提权
type: scenario
domain: binary
path: binary/pwn/kernel
technique: kernel-noteedit-krealloc-copyfromuser-race-ttyvtable-rop
tags:
- pwn
- kernel
- uaf
- race-condition
- userfaultfd
- tty-struct
- rop
- kpti
- smep
- smap
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V900
  verified_at: '2026-11-17T10:37:44+08:00'
  notes: 已对照原文与3张图核对：notebook.ko 六操作（noteadd/notedel/noteedit/notegift/mynote_read/mynote_write）、锁内 copy_from_user 缺页根因、noteedit 的 krealloc 换块与 notebook->note 更新窗口、userfaultfd 稳定化与 handler 内不能回收刚释放块、tty_struct 占位（magic 0x5401、偏移0x18虚表、偏移0xe8e440泄基址）、regcache_mark_dirty 两次调用图02、cr4 gadget 0xffffffff81063710 图03、xchg eax,esp 栈迁移与 KPTI 毒化（用户页 NX）均与原文一致；gdb 图01 显示两组相同地址 0xffff888001fa800/size 0x2e0 的 overlap。exp1 完整、exp2/3 为 uffd 与多线程变体、work_for_cpu_fn 变体均有原文文字依据；非半链。赛题未给内核版本，affected_versions 省略正确。未复跑 QEMU。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-notebook-noteedit-uffd-race-tty-vtable-rop/
draft: false
kb_aliases:
- Notebook
- notebook.ko 条件竞争
- copy_from_user 缺页 UAF
- tty_struct 堆喷内核提权
- userfaultfd 稳定内核竞态
- regcache_mark_dirty two gadget
- work_for_cpu_fn 提权
---

## 一句话结论

内核模块在自旋锁临界区内对用户指针做 `copy_from_user`，并在 `noteedit` 中用 `krealloc` 换块：让用户缓冲区缺页使拷贝睡眠，旧块已被 `kfree` 但 `notebook->note` 尚未更新，即可制造 UAF（或通过竞态让两个 note 指向同一块）。用 `tty_struct` 堆喷占位，读出 tty 虚表泄露内核基址并替换为伪造虚表，借 `regcache_mark_dirty` 的两次可控调用先关 SMEP/SMAP、再 `xchg eax,esp` 栈迁移到用户页执行内核 ROP，`commit_creds(prepare_kernel_cred(0))` 后经 KPTI trampoline 返回用户态拿 root。

## 原理

- **锁内缺页是竞态根因**：`copy_from_user`/`copy_to_user` 访问的用户页可能未驻留，会触发缺页中断并导致进程睡眠；Linux 内核规定自旋锁/`raw_read_lock` 临界区不能睡眠。模块在锁内做拷贝且 `noteedit` 用 `krealloc` 换块，睡眠窗口里其他线程可以观察到不一致状态。
- **UAF 的形成**：`noteedit` 先 `krealloc`（可能 `kfree` 旧块并分配新块），随后才把 `notebook->note` 更新为新指针；若在 `copy_from_user` 处阻塞，旧块已被释放但 note 指针仍指向它。另一种打法（exp1）通过硬竞争让两个 note 的地址字段相同（chunk overlap，原文 gdb 截图可见两组相同地址/大小），释放其中一个即产生 UAF。
- **userfaultfd 稳定化**：注册用户缓冲区范围到 userfaultfd，内核 `copy_from_user` 缺页时进入攻击者 handler，可在 handler 中完成 `free` 或布置堆状态，再放行线程，从而 100% 命中窗口；不使用 uffd 时也可用多线程紧循环硬爆窗口。注意 handler 内无法分配回刚刚释放的堆块，需要在主线程再分配/堆喷。
- **tty_struct 占位与信息泄露**：释放后的块被 `open("/dev/ptmx")` 分配的 `tty_struct` 复用；tty 对象开头是 magic（`0x5401`，小端前两字节 `01 54`）可用于确认命中。`tty_struct` 偏移 0x18 处是 `tty_operations` 虚表指针，读回即泄露内核 `.data` 地址，配合固定偏移得到内核基址。
- **虚表劫持**：把 tty 对象的虚表指针改成用户可控的伪造 `tty_operations`；对 tty 调 `ioctl` 时内核经 `tty->ops->ioctl` 间接调用，控制流进入伪造表中的函数指针。
- **两段式 gadget（one gadget to two gadget）**：`regcache_mark_dirty` 先 `call [rdi+0x20]`、再 `jmp [rdi+0x30]`，两次都可由同一对象字段控制且 rdi 相同；第一次填 `push rbp; mov rbp,rsp; mov cr4,rdi; pop rbp; ret`（rdi 设为关闭 SMEP/SMAP 的 CR4 值，保持栈平衡），第二次填 `xchg eax,esp; ret`。由于调用是 `jmp rax`，rax 可控，`xchg eax,esp` 把栈迁移到用户空间的 RWX 映射页。
- **KPTI 下仍只能用内核 gadget**：即使关掉 SMEP/SMAP，KPTI 会把内核页表中用户页 PTE 置 `_PAGE_NX`（毒化），不能直接执行用户代码；因此栈迁移后执行内核 ROP：`prepare_kernel_cred(0)` → `commit_creds` → `swapgs_restore_regs_and_return_to_usermode`（KPTI trampoline）回用户态。
- **变体**：长亭解法用 `work_for_cpu_fn` 一条 gadget 完成 `*(rdi+0x30) = ((func)(rdi+0x28))` 语义，两次调用即可完成 `commit_creds(prepare_kernel_cred(0))` 并正常返回；另有 uffd 版、多线程版等不同的竞态赢法。

## 触发条件

- 目标为开启 KASLR/SMEP/SMAP/KPTI 的 Linux 内核，存在在锁内 `copy_from_user` 且用 `krealloc` 换块的内核模块（原文 `notebook.ko`，操作 noteadd/notedel/noteedit/notegift + mynote_read/write）。
- 攻击者可打开设备并触发 ioctl；可创建多线程与 userfaultfd（或硬竞争窗口可被命中）。
- 目标上可打开 `/dev/ptmx` 以分配 `tty_struct`；内核版本对应偏移/符号已知（通过 vmlinux 或泄露计算）。
- 具备在用户空间 mmap RWX 页、触发 KPTI trampoline 返回的条件。

## 利用步骤

1. 逆向模块确认操作号与结构：`note { note, size }`、用户参数 `{ idx, size, buf }`；确认 `noteedit` 的 `krealloc` 与锁内 `copy_from_user`。
2. 竞争构造重叠/UAF：优先用 userfaultfd 挂住 `copy_from_user` 的用户页，在 handler 中释放目标块；或按 exp1 用 fork 子线程触发缺页睡眠、父线程反复 `gift` 检查 note 地址，直到两个 note 指向同一地址。
3. 释放其中一个 note，`open("/dev/ptmx")` 喷 0x100 个 tty，读回占位块：首两字节 `01 54` 确认 tty_struct 命中。
4. 读出 tty 偏移 0x18 的虚表地址，减去已知偏移（原文 `0xe8e440`）得到内核基址；同时读出 tty 对象中后续字段（锁/参数区）用于控制。
5. 伪造 `tty_operations`：`ioctl` 填 `regcache_mark_dirty`，并用 tty 对象字段布置 `[+0x20]`=mov cr4,rdi gadget、`[+0x30]`=xchg eax,esp gadget、rdi=关闭 SMEP/SMAP 的 CR4 值；把伪造虚表指针写回 tty 对象。
6. 在用户空间按 `xchg eax,esp` 的地址页对齐 mmap 0x3000 的 RWX 区域，写入 ROP：`pop rdi; 0; prepare_kernel_cred; pop rdi; 0; xor edi,edi; mov rdi,rax; commit_creds; swapgs_restore_regs_and_return_to_usermode` + 用户态 `win` 地址、cs/rflags/rsp/ss。
7. 对喷出的 tty fd 调 `ioctl(fd, 0, 0)` 触发虚表调用，完成栈迁移与 ROP，返回用户态执行 `win()`（读 /flag 或起 shell）。
8. 清理/按需修复被改的堆与虚表，避免崩溃。

## PoC

```c
// 竞争 + 重叠（exp1 核心）
for (int i = 0; i < 0x10; i += 2) edit(fd, i, 0x2e0, "will");
pid = fork();
if (!pid) { sleep(1); for (i=0;i<0x10;i+=2){ edit(fd,i,0,0); sleep(0.1);} }
else { for (i=0;i<0x10;i+=2){ gift(fd,buf); while(*(u64*)(buf+i*0x10+8)) gift(fd,buf);
        edit(fd,i+1,0x2e0,"temp"); edit(fd,i,0x2e0,"temp"); } }
// 找 note[x].note == note[y].note，del(y) 后喷 tty
for (int i=0;i<0x100;i++) spray_fd[i] = open("/dev/ptmx", O_RDWR|O_NOCTTY);
read(fd, tmp, x);                 // tmp[0]==0x01 && tmp[1]==0x54 即 tty_struct
u64 old_vtable = *(u64*)&tmp[24]; // 泄露内核 .data
// 伪造 vtable + regcache_mark_dirty 双 gadget + xchg eax,esp 栈迁移 + 内核 ROP
```

```text
ROP: pop rdi; 0; prepare_kernel_cred; xor edi,edi; mov rdi,rax;
     commit_creds; swapgs_restore_regs_and_return_to_usermode; ...
```

说明：原文 exp1 完整执行并给出 chunk overlap 的 gdb 截图；exp2/exp3 为 uffd 与多线程竞态变体，exp4 走 modprobe_path（另卡）。本卡未在 QEMU 复跑。

## 变体与关联

- 同一模块、不同利用路线的 freelist harden + modprobe_path 见 [[binary-pwn-kernel-freelist-harden-cookie-leak-arbitrary-alloc-modprobe]]。
- 用 FUSE 用户态回调（而非 userfaultfd）稳定内核缺页竞态见 [[binary-pwn-kernel-fuse-callback-race-stabilization]]；double fetch 型用户指针竞争见 [[binary-pwn-kernel-double-fetch-user-pointer-race-flag]]。
- seq_operations UAF/堆喷 ROP 的通用形态见 [[binary-pwn-kernel-seqops-uaf-pt-regs-stack-migration]]；tty 虚表劫持是另一条常用 vtable 路线。
- 边界：KASLR/符号偏移需匹配目标内核；tty_struct 实际大小随内核版本变化（原文 0x3a8，误按 0x2e0 会导致单次申请不保证命中同 slab）；KPTI 开启时禁止执行用户页代码；uffd 在 handler 内不能分配回刚释放的块。

## 检测与防御

- 检测：设备 ioctl 高频并发与 `copy_from_user` 缺页异常；`open("/dev/ptmx")` 大批量分配；tty 虚表指针被改写、`.data` 中 tty_operations 区域异常。
- 检测：userfaultfd 的大量使用（内核可限制 `vm.unprivileged_userfaultfd`）；内核 ROP 特征（CR4 修改、栈迁移到用户页、KPTI trampoline 调用）。
- 防御：驱动在锁外做用户拷贝、拷贝到内核缓冲后再处理；对 `krealloc` 结果先更新指针再使用；启用 KASLR/SMEP/SMAP/KPTI、SLAB_FREELIST_HARDENED 与 `CONFIG_STATIC_USERMODEHELPER`。
- 加固：限制非特权 userfaultfd 与 `/dev/ptmx` 滥用；内核模块审计；CTF 外场景及时修补驱动竞态。
