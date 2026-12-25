# 内核利用

## 这层是什么

内核漏洞、提权、KASLR/SMEP/SMAP 绕过。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [/sys/kernel/notes 泄露内核基址：world-readable ELF notes 中的内核地址绕过 KASLR](binary-pwn-kernel-sys-kernel-notes-kaslr-leak.md) | verified | high | 2026-11-12 |
| [access_process_vm 读取子进程内存：task_struct children 遍历取 flag](binary-pwn-kernel-access-process-vm-task-children-read.md) | verified | high | 2026-11-06 |
| [Android 3.4 内核 /proc write 栈溢出：PXN 未开启下 ret2usr 执行用户态 shellcode，commit_creds 提权后 MSR CPSR 切回用户态拿 root shell](binary-pwn-kernel-android-arm32-proc-write-stack-overflow-ret2usr.md) | verified | high | 2026-12-14 |
| [Android 内核 root 绕过缓解：thread_info.addr_limit=0xffffffffffffffff + cred uid/gid=0 与 capabilities=0xffffffffffffffff + selinux_enforcing=0；Android 未启用 KASLR（arm64 内核基址固定 0xffffffc000000000），UAF 仍需喷射/ret2dir](binary-pwn-kernel-android-root-addrlimit-cred-caps-selinux-enforcing-bypass.md) | verified | medium | 2026-12-22 |
| [ARM 异常向量表（EVT）劫持：用任意内核写原语把 0xffff0008 的 SWI 向量改成跳到 0xffff0020 的后门/两阶段 shellcode，本地提权或远程 bind shell](binary-pwn-kernel-arm-evt-swi-vector-overwrite-privilege-shell.md) | verified | medium | 2026-12-21 |
| [ATF BL31 自定义 LOG_SVC 的 pLog 结构在非安全世界可竞争篡改：一次任意地址写溢出 storage 覆写 handler 为 memcpy 得任意读写，改 AArch64 页表执行 shellcode（EL3）](binary-pwn-kernel-atf-bl31-log-svc-race-arbitrary-write-handler-overflow-pagetable-rx.md) | verified | medium | 2026-12-11 |
| [babydriver 全局 buffer UAF 的控制流路线：ptmx tty_struct 重叠 + 用户态伪造 tty_operations + mov rsp,rax 栈迁移 + CR4 关 SMEP ret2usr](binary-pwn-kernel-babydriver-tty-struct-uaf-smep-rop.md) | verified | medium | 2026-12-10 |
| [babydriver 全局 buffer UAF：双 open + ioctl 释放 0xa8 块，fork 后 cred 复用并被 write 清零提权](binary-pwn-kernel-babydriver-cred-struct-uaf-hijack.md) | verified | medium | 2026-11-06 |
| [BleedingTooth BadChoice（CVE-2020-12352）：A2MP_GETINFO_REQ 错误路径返回未初始化栈结构，泄漏 16 字节内核指针](binary-pwn-kernel-cve-2020-12352-bleedingtooth-a2mp-info-req-stack-infoleak.md) | verified | high | 2026-11-17 |
| [BleedingTooth BadKarma（CVE-2020-12351）：L2CAP/A2MP 把 amp_mgr 当 sock 传给 sk_filter，控制 sk_filter→bpf_func 实现内核 ROP RCE](binary-pwn-kernel-cve-2020-12351-bleedingtooth-a2mp-sk-filter-type-confusion-rop.md) | verified | high | 2026-11-17 |
| [buddy 页级堆风水：PF_PACKET TX_RING 在用户态批量分配/释放 2^order 连续物理页](binary-pwn-kernel-buddy-page-spray-packet-tx-ring.md) | verified | high | 2026-11-06 |
| [core 内核栈溢出：core_copy_func 16 位截断 + core_read off 越界泄露 canary + kernel ROP 提权](binary-pwn-kernel-core-stack-overflow-rop.md) | verified | medium | 2026-11-06 |
| [CreateBitmap(cx,2,1,8) 的 Paged Session Pool 块大小经验公式（Win8.1 x64）：cx≥0x80 时 (cx−0x80)×2+0x370，否则恒为 0x370；DeleteObject 释放](binary-pwn-kernel-createbitmap-paged-session-pool-size-width-formula-deleteobject.md) | verified | medium | 2026-12-20 |
| [Cross-Cache Overflow：溢出越过 slab 页边界改写相邻 kmem_cache 的 cred 提权](binary-pwn-kernel-cross-cache-overflow-adjacent-page-cred.md) | verified | medium | 2026-11-14 |
| [Cross-Cache UAF 到 cred_jar：SLUB 整页归还 buddy 后由 clone 的 cred 回收，UAF 改写 uid/gid 提权（5.14+ SLAB_ACCOUNT 隔离）](binary-pwn-kernel-cross-cache-uaf-cred-jar-clone-lpe.md) | verified | medium | 2026-11-06 |
| [CVE-2013-1763 Linux 内核 sock_diag_handlers 数组越界：sdiag_family 未校验 AF_MAX，下标取到 nl_table 使 hndl->dump 指向 hash.rehash_time（0x10000-0x130000）→ mmap 该区间 NOP 雪橇滑到跳板 ret2usr 执行 commit_creds(prepare_kernel_cred(0))](binary-pwn-kernel-cve-2013-1763-sock-diag-family-oob-nl-table-rehash-time-ret2usr.md) | verified | high | 2026-12-21 |
| [CVE-2014-1767 AFD.sys 异常路径 MDL 悬挂指针 UAF：两次 DeviceIoControl 强制释放致二次释放，WorkerFactory/NtQueryEaFile 伪造对象改 HalDispatchTable 提权](binary-pwn-kernel-cve-2014-1767-afd-mdl-dangling-double-free-workerfactory-lpe.md) | verified | medium | 2026-12-14 |
| [CVE-2014-3153 futex requeue_pi/relock UAF：复用线程栈上的 rt_waiter，借 plist 链与 sendmmsg 重叠实现任意写，改 addr_limit 后覆写 cred 提权（TowelRoot）](binary-pwn-kernel-cve-2014-3153-futex-requeue-rt-waiter-plist-addrlimit-cred-lpe.md) | verified | medium | 2026-12-14 |
| [CVE-2014-4113 win32k xxxMNFindWindowFromPoint 返回值未校验：窗口消息回调返回 -5（0xFFFFFFFB）被当作 tagWND 传入 xxxSendMessage，经 xxxSendMessageTimeout 的 call [0x5B] 跳零页伪 tagWND 中的 shellcode 提权](binary-pwn-kernel-cve-2014-4113-win32k-xxxmnfindwindowfrompoint-return-null-page-tagwnd-lpe.md) | verified | medium | 2026-12-17 |
| [CVE-2015-0057 win32k xxxEnableWndSBArrows tagWND pSBInfo UAF：tagSBINFO 被 tagPROPLIST 重占致 cEntries 0x2→0xe 溢出，改堆头二次释放 tagMENU 后 SetMenuItemInfoA 任意写 HalDispatchTable 提权](binary-pwn-kernel-cve-2015-0057-win32k-enablewndsbarrows-tagwnd-sbinfo-uaf-lpe.md) | verified | high | 2026-11-18 |
| [CVE-2015-0057 利用（另一条路线）：爆 xxxEnableWndSBArrows pSBInfo UAF 后 HOOK KernelCallbackTable 的 _ClientLoadLibrary 在回调中 DestroyWindow+SetPropA 重占 tagPROPLIST → cEntries 0xe 越界写改 window text 堆头吞 tagWND → 控 strName.Buffer 任意读写 → HalDispatchTable+8 写 0xf0000 shellcode 提权](binary-pwn-kernel-cve-2015-0057-win32k-sbinfo-uaf-kernelcallback-hook-strname-arbitrary-rw-lpe.md) | verified | high | 2026-12-16 |
| [CVE-2015-2546 win32k xxxMNMouseMove tagPOPUPMENU UAF：回调中销毁](binary-pwn-kernel-cve-2015-2546-win32k-tagpopupmenu-uaf-accelerator-spray.md) | verified | high | 2026-12-14 |
| [CVE-2016-0095 win32k bGetRealizedBrush 空指针解引用提权（MS16-034）：NtGdiSetBitmapAttributes + FillRgn 触发，零页伪造结构过两处判空后经 [eax+0x748] call edi 执行 token 窃取 shellcode](binary-pwn-kernel-cve-2016-0095-win32k-bgetrealizedbrush-null-page-ebrushobj-lpe.md) | verified | high | 2026-12-15 |
| [CVE-2016-0165 win32k RGNMEMOBJ::vCreate 整数溢出：cCurves 乘 0x28 溢出致池分配过小，EDGE 写越界覆盖相邻 SURFACE 后用位图 pvScan0 任意读写换 Token](binary-pwn-kernel-cve-2016-0165-rgnmemobj-vcreate-integer-overflow-bitmap-lpe.md) | verified | high | 2026-11-17 |
| [CVE-2016-8655：TPACKET_V3 定时器初始化与 setsockopt 切 TPACKET_V1 竞态留下悬空 timer_list（UAF），add_key 覆盖 function 两次分别调 set_memory_rw/register_sysctl_table，在 vsyscall 页伪造 ctl_table 改 modprobe_path 提权](binary-pwn-kernel-cve-2016-8655-packet-v3-timer-race-uaf-vsyscall-ctl-table-modprobe.md) | verified | high | 2026-12-19 |
| [CVE-2017-0263 win32k xxxMNEndMenuState 菜单状态 UAF：弹出菜单 hook + 阴影窗口重入二次释放 + 窗口类 MenuName 池占位翻转 bServerSideWindowProc 提权](binary-pwn-kernel-cve-2017-0263-win32k-mnendmenustate-uaf-lpe.md) | verified | high | 2026-11-17 |
| [CVE-2017-11176（Linux 4.1.1）：mq_notify SIGEV_THREAD 路径 retry 未清 sock 指针，并发 close(sigev_signo) 使 netlink sock 引用多减释放 UAF — sendmsg msg_control kmalloc-1024 堆喷覆写 netlink_sock.wait/伪造 wait_queue_t 控 RIP → ROP 关 SMEP → commit_creds 提权](binary-pwn-kernel-cve-2017-11176-mq-notify-netlink-sock-uaf-wait-queue-rop-lpe.md) | verified | high | 2026-12-15 |
| [CVE-2017-16995：eBPF verifier 对 ALU32 立即数按符号扩展记录常量、运行时按 32 位零扩展生成值，分支判断不一致绕过检查，取得 map 任意读写并覆写 cred 提权（Linux < 4.13.9）](binary-pwn-kernel-cve-2017-16995-bpf-alu32-imm-sign-extension-arb-rw-cred-lpe.md) | verified | high | 2026-12-09 |
| [CVE-2017-18019：杀软驱动 IOCTL 信任用户提交的内核指针（≥ MmHighestUserAddress）解引用，0x4B/0xFF 字节校验后经 [Ptr+0x0A]→[Ptr2+0x0C] 取函数指针调用；Private Namespace 边界名布置假对象，Win7 直打用户 payload，SMEP 下改 nt!RtlCopyLuid 做 write-what-where 写 _SEP_TOKEN_PRIVILEGES](binary-pwn-kernel-cve-2017-18019-ioctl-kernel-pointer-deref-private-namespace-fnptr-call-lpe.md) | verified | medium | 2026-12-16 |
| [CVE-2017-5123 waitid 缺失 access_ok：unsafe_put_user 把零值写入内核地址，改 cred->euid 提权](binary-pwn-kernel-cve-2017-5123-waitid-missing-access-ok-zero-write-cred.md) | verified | medium | 2026-11-15 |
| [CVE-2017-6074：DCCP 监听态收 REQUEST 时 __kfree_skb 释放仍被 pktopts 引用的 skb（UAF），timer_list 调 native_write_cr4(0x406e0) 关 SMEP&SMAP 后再覆盖 skb_shared_info 函数指针 ret2usr 提权](binary-pwn-kernel-cve-2017-6074-dccp-skb-double-free-uaf-cr4-skb-shared-info.md) | verified | medium | 2026-12-19 |
| [CVE-2017-7184 Linux xfrm：xfrm_replay_verify_len 漏校验 replay_window，NEWAE 更新 replay_esn 后发 AH 包触发 bmp 越界写；对象调成 kmalloc-192 与 fork 喷的 cred 相邻，整段清零 uid/gid 提权](binary-pwn-kernel-cve-2017-7184-xfrm-replay-window-oob-zero-cred-lpe.md) | verified | high | 2026-12-17 |
| [CVE-2017-7308：packet_set_ring 检查 tp_sizeof_priv 整数溢出被绕过，blk_sizeof_priv 截断推大 max_frame_len 致 tpacket_rcv 堆越界写；buddy/kmalloc-2048 堆风水使 ring 块邻接 packet_sock，改 timer_list 调 native_write_cr4 与 xmit 指针 ret2usr](binary-pwn-kernel-cve-2017-7308-packet-ring-tp-sizeof-priv-int-overflow-oob-write-timer-list-xmit.md) | verified | high | 2026-12-19 |
| [CVE-2017-8890 SMEP 绕过：UAF 函数指针劫持时 EAX 即被调指针，xchg eax,esp;ret 迁栈到其低 32 位 mmap 页 → pop rdi/mov cr4,rdi 清 SMEP → ret2usr 清零 cred 后恢复内核栈正常返回](binary-pwn-kernel-cve-2017-8890-uaf-xchg-eax-esp-pivot-cr4-ret2usr.md) | verified | high | 2026-12-21 |
| [CVE-2017-8890 双重释放利用：accept 复制的 inet_sock 共享 mc_list → kfree_rcu 把 rcu.func 覆写为 offset，改让 next_rcu 指向用户态伪对象并多线程抢写 func，经 __rcu_reclaim 劫持 EIP 后 ret2usr 清零 cred](binary-pwn-kernel-cve-2017-8890-accept-mc-list-double-free-rcu-hijack-ret2usr.md) | verified | high | 2026-12-21 |
| [CVE-2018-17182 vmacache 32 位 seqnum 溢出 UAF 全链：3.16 单线程 flush 跳过使旧 VMA 缓存重新有效，MAP_FIXED 三页 VMA 分裂合并刷序号，BPF map 页回收伪 VMA，dmesg WARN 寄存器转储泄露 mm/VMA/eventfd_fops 过 KASLR，vm_ops->fault JOP 调 run_cmd 提权](binary-pwn-kernel-cve-2018-17182-vmacache-seqnum-wrap-vma-uaf-dmesg-warn-jop-runcmd.md) | verified | high | 2026-12-20 |
| [CVE-2018-18281：mremap move_ptes 解锁新页表后才 flush_tlb_range 的 TLB 竞争——stale TLB 指向已释放页缓存页并重分配覆写只读文件页](binary-pwn-kernel-cve-2018-18281-mremap-move-ptes-tlb-flush-race-page-uaf.md) | verified | medium | 2026-12-18 |
| [CVE-2018-8120 win32k SetImeInfoEx 空指针解引用：NULL 页伪造结构转任意写 + GDI PvScan0 任意读写 + HalDispatchTable 劫持提权](binary-pwn-kernel-cve-2018-8120-setimeinfoex-null-page-lpe.md) | verified | high | 2026-11-18 |
| [CVE-2018-8400（ZDI-18-950）D3DKMTRender 信任用户 Resize* 标志：dxgkrnl!DXGCONTEXT::ResizeUserModeBuffers 把未校验值送入 MmUnsecureVirtualMemory 造成不可信指针解引用](binary-pwn-kernel-cve-2018-8400-d3dkmtrender-resize-flag-untrusted-pointer-lpe.md) | verified | medium | 2026-12-19 |
| [CVE-2018-8401（ZDI-18-951 / ZDI-18-949）BasicRender 竞态：D3DKMTSubmitCommand 工作线程与 D3DKMTMarkDeviceAsError 并发改同一对象，WARPKMDMABUFINFO::Discard 数据当指针 / WARPKMGPNODE::Run 越界经 guard_dispatch_icall](binary-pwn-kernel-cve-2018-8401-basicrender-submitcommand-markdeviceaserror-race-lpe.md) | verified | medium | 2026-12-19 |
| [CVE-2018-8405（ZDI-18-946）D3DKMTCreateAllocation 的 CrossAdapter 标志类型混淆：同一 hResource 先不带再带 CrossAdapter 二次分配，dxgkrnl!DXGDEVICE::CreateAllocation 越界写池](binary-pwn-kernel-cve-2018-8405-d3dkmtcreateallocation-crossadapter-type-confusion-lpe.md) | verified | medium | 2026-12-19 |
| [CVE-2018-8406（ZDI-18-947）D3DKMTRender 跨适配器分配/上下文混淆：VM3D 适配器的 hAllocation 配 MS 适配器的 hContext，dxgmms2!VIDMM_GLOBAL::ReferenceDmaBuffer 越界访问](binary-pwn-kernel-cve-2018-8406-d3dkmtrender-cross-adapter-type-confusion-lpe.md) | verified | medium | 2026-12-19 |
| [CVE-2018-8453 ITW 利用链（SysShadow + 三回调）：KernelCallbackTable 钩 fnINLPCREATESTRUCT/fnDWORD/fnNCDESTROY，NtUserSetWindowFNID 把已释放 scrollbar 的 fnid 0x8000 OR 成 0x82A1，按版本位图堆喷让 Usst 并入 Gpbm 获取任意内核读写，EPROCESS 0x2e0/0x2e8/0x358 窃取 SYSTEM Token](binary-pwn-kernel-cve-2018-8453-itw-sysshadow-three-callbacks-fnid-bitmap-merge-lpe.md) | verified | medium | 2026-12-20 |
| [CVE-2018-8453 Win32k LPE：NtUserSetWindowFNID 对已释放窗口设 FNID 引发 SBTrack Double Free，tagCLS 堆喷任意地址-1 + PALETTE 越界拿内核任意读写](binary-pwn-kernel-cve-2018-8453-win32k-setwindowfnid-sbtrack-doublefree-palette-lpe.md) | verified | medium | 2026-11-18 |
| [CVE-2019-0708 BlueKeep：重复绑定 MS_T120 虚拟通道造成 termdd.sys UAF，非分页池堆喷伪造通道结构执行内核 shellcode](binary-pwn-kernel-cve-2019-0708-bluekeep-ms-t120-uaf-nonpaged-pool-rce.md) | verified | high | 2026-11-11 |
| [CVE-2019-0808 win32k 菜单拖拽空指针解引用：零页伪造数据控 MNGetpItemFromIndex 返回值，xxxMNSetGapState 的 |=0x80000000 任意地址置位，扩 cbWNDExtra 后用 tagWND spwndParent/strName.Buffer 任意读写并窃取 System Token](binary-pwn-kernel-cve-2019-0808-win32k-mnmenu-null-page-or-write-tagwnd-lpe.md) | verified | high | 2026-12-16 |
| [CVE-2019-2000 Android binder fdget 优化 UAF：BC_FREE_BUFFER 释放 BINDER_TYPE_FDA 时 ksys_close 关掉本进程 /dev/binder fd，fdget 未加引用计数致 struct file/binder_proc 被释放](binary-pwn-kernel-cve-2019-2000-binder-fdget-bc-free-buffer-uaf.md) | verified | high | 2026-12-17 |
| [CVE-2019-2215 Android binder 线程 UAF：BINDER_THREAD_EXIT 释放后 epoll 清理仍遍历 wait 链表，用 writev/recvmsg 的内核 iovec 副本泄露 task_struct 与改写 addr_limit，再改 cred/SELinux/seccomp 完成本地提权](binary-pwn-kernel-cve-2019-2215-binder-thread-uaf-iovec-addrlimit-cred-lpe.md) | verified | high | 2026-11-17 |
| [CVE-2019-8956：sctp_sendmsg 的 SCTP_SENDALL 遍历中成员被 ABORT 删除，NULL 页伪造 sctp_association 劫持 state_fn 提权](binary-pwn-kernel-cve-2019-8956-sctp-sendall-null-deref-state-fn-hijack.md) | verified | high | 2026-12-13 |
| [CVE-2019-9213：MAP_GROWSDOWN 的 expand_downwards 缺 mmap_min_addr 检查，经 /proc/self/mem 向下扩展把 NULL 页映射进用户态](binary-pwn-kernel-cve-2019-9213-mmap-growsdown-null-page.md) | verified | high | 2026-12-13 |
| [CVE-2020-27194 eBPF verifier ALU32 OR 边界错误：64 位 umin/umax 赋给 32 位有符号边界，x=2 被当成 x=1 越界读写提权](binary-pwn-kernel-cve-2020-27194-ebpf-alu32-or-bounds-lpe.md) | verified | high | 2026-11-20 |
| [CVE-2021-22555：kmalloc-4k 空字节 OOB 经 msg_msg 主/辅消息别名化转 double free，m_ts 越界读泄露堆与内核基址后劫持 pipe_buffer ops 走 ROP 提权](binary-pwn-kernel-cve-2021-22555-msg-msg-oob-double-free-pipe-ops-rop.md) | verified | high | 2026-11-14 |
| [CVE-2021-31956 NTFS EA 查询整数下溢池溢出：WNF 对象堆喷到任意读写与 Token 窃取 SYSTEM](binary-pwn-kernel-cve-2021-31956-ntfs-ea-underflow-wnf-token-steal.md) | verified | high | 2026-11-14 |
| [CVE-2021-3490 eBPF verifier ALU32 位运算边界缺陷：低 32 位已知时 umin>umax，构造 verifier/runtime 不一致值实现越界读写提权](binary-pwn-kernel-cve-2021-3490-ebpf-alu32-bitwise-bounds-lpe.md) | verified | medium | 2026-11-15 |
| [CVE-2021-40449 win32k GreResetDCInternal UAF：打印机回调重入 ResetDC 释放 DC + CreatePalette 占位改函数指针调 RtlSetAllBits 提权](binary-pwn-kernel-cve-2021-40449-win32k-greresetdc-uaf-rtlsetallbits.md) | verified | high | 2026-11-16 |
| [CVE-2022-0185 fsconfig legacy_parse_param 无符号下溢页级越界写：msg_msg 扩 size 泄漏内核基址，FUSE 竞态改 modprobe_path 提权](binary-pwn-kernel-cve-2022-0185-fsconfig-legacy-param-underflow-msg-msg-modprobe.md) | verified | high | 2026-11-16 |
| [CVE-2022-0995 watch_queue set_filter 类型上限判断不一致：type∈[0x80,0x400) 越界置位翻转 msg_msg next 指针，复用 CVE-2021-22555 链劫持 pipe_buffer ops 提权](binary-pwn-kernel-cve-2022-0995-watch-queue-set-filter-oob-bit-msg-msg-pipe-rop.md) | verified | high | 2026-11-15 |
| [CVE-2022-21882 win32k 提权：回调中改 ConsoleWindow 标志导致 pExtraBytes 类型混淆](binary-pwn-kernel-cve-2022-21882-win32k-extrabytes-type-confusion.md) | verified | high | 2026-11-07 |
| [CVE-2022-2602 unix_gc 误回收 io_uring 注册文件闭环导致 struct file UAF：阻塞的 WRITEV 落到被 /etc/passwd 覆写的 file 对象提权](binary-pwn-kernel-cve-2022-2602-unix-gc-io-uring-file-uaf-passwd.md) | verified | high | 2026-12-11 |
| [CVE-2022-29582 io_uring 链接超时竞争 UAF：LT 替换为 TEE 拿到 struct file 悬空引用，经 filp 页跨缓存 kmalloc-512 与 tls_context 假 proto 栈迁移提权](binary-pwn-kernel-cve-2022-29582-io-uring-linked-timeout-tee-file-uaf-tls-context-lpe.md) | verified | high | 2026-11-13 |
| [CVE-2022-3910 io_uring MSG_RING fixed file 引用计数缺失 UAF：DirtyCred 换出文件对象覆写 /etc/passwd 提权](binary-pwn-kernel-cve-2022-3910-io-uring-msg-ring-fixed-file-uaf-dirtycred-passwd.md) | verified | high | 2026-12-11 |
| [CVE-2023-21768 AFD AfdNotifyRemoveIoCompletion 缺 ProbeForWrite：IOCTL 0x12127 触发写用户指定指针，配合 I/O Ring 任意读写提权](binary-pwn-kernel-cve-2023-21768-afd-notifyremoveiocompletion-probeforwrite.md) | verified | high | 2026-11-14 |
| [CVE-2023-2598 io_uring 固定缓冲区 folio 合并只判页归属不判连续：重复映射同一物理页实现物理 OOB 读写，改 /etc/passwd 文件 f_mode 提权](binary-pwn-kernel-cve-2023-2598-io-uring-fixed-buffer-folio-coalesce-physical-oob-rw.md) | verified | high | 2026-12-11 |
| [CVE-2023-35001 nftables nft_byteorder 16 位元素栈越界：改写 nft_do_chain 的 jumpstack 指针，泄漏 nf_tables.ko 与内核基址并植入假 nft_payload 表达式执行 ROP 提权](binary-pwn-kernel-cve-2023-35001-nft-byteorder-stack-oob-jumpstack-rop.md) | verified | medium | 2026-11-13 |
| [CVE-2023-3609 cls_u32/drr filter_cnt 引用计数 UAF：eBPF JIT 堆喷 shellcode + cpu_entry_area 伪造 qdisc 提权](binary-pwn-kernel-cve-2023-3609-cls-u32-drr-filter-cnt-uaf-ebpf-jit-core-pattern.md) | verified | high | 2026-11-12 |
| [CVE-2023-36802 mskssrv.sys 类型混淆：PublishRx 把 FSContextReg 当 FSStreamReg 越界，ObfDereferenceObject 递减 PreviousMode 后任意内核读写提权](binary-pwn-kernel-cve-2023-36802-mskssrv-type-confusion-previousmode-token-steal.md) | verified | high | 2026-11-12 |
| [CVE-2023-4004 nft_set_pipapo 删除缺 KEY_END 的 elem 失败：残留指针 double free，table->udata 占位转 UAF 后劫持 nft_object->ops 走 ROP 提权](binary-pwn-kernel-cve-2023-4004-nft-pipapo-elem-double-free-table-udata-nft-object-ops-rop.md) | verified | medium | 2026-11-12 |
| [CVE-2023-5345 smbfs fsconfig password 双重释放：kmalloc-32 重叠泄露内核基址与堆地址，转 ovl_dir_file UAF 后 lseek 执行 ROP](binary-pwn-kernel-cve-2023-5345-smbfs-fsconfig-double-free-ovl-dir-file-rop.md) | verified | medium | 2026-11-12 |
| [CVE-2023-6546 n_gsm 条件竞争：双线程 gsm_disconnect 释放 dlci 造成 UAF，调度优先级扩窗后 add_key 占位劫持 output 提权](binary-pwn-kernel-cve-2023-6546-n-gsm-race-dlci-uaf-sched-window.md) | verified | medium | 2026-11-12 |
| [CVE-2024-0582 io_uring PBUF_RING mmap 页引用计数缺失 UAF：悬空用户映射篡改 /etc/passwd 文件 f_mode 提权](binary-pwn-kernel-cve-2024-0582-io-uring-pbuf-ring-mmap-page-refcount-uaf-file-mode-lpe.md) | verified | high | 2026-12-10 |
| [CVE-2024-1086 nf_tables verdict 0xffff0000 double free：IP 分片队列掩盖 + Dirty Pagetable 改 modprobe_path 提权](binary-pwn-kernel-cve-2024-1086-nft-verdict-double-free-dirty-pagetable-modprobe.md) | verified | high | 2026-11-06 |
| [CVE-2024-30088 Windows 内核 TOCTOU：NtQueryInformationToken 用户缓冲区竞态污染安全属性链表，获取 winlogon 句柄提权 SYSTEM](binary-pwn-kernel-cve-2024-30088-ntqueryinformationtoken-toctou-securityattributes-lpe.md) | verified | high | 2026-11-07 |
| [CVE-2024-30090 ks.sys KSEVENT 竞争双重获取：QUERYBUFFER→ENABLE 绕过校验，KsIncrementCountedWorker 任意内核自增提权到 SYSTEM](binary-pwn-kernel-cve-2024-30090-ks-ksevent-race-arbitrary-increment-sedebug.md) | verified | high | 2026-11-07 |
| [CVE-2024-35250 ks.sys 属性反序列化 TOCTOU：伪造 RTL_BITMAP 经 RtlSetAllBits/RtlClearAllBits 任意内核位写，改 Token 特权或 PreviousMode 提权](binary-pwn-kernel-cve-2024-35250-ks-property-unserialize-toctou-rtlbitmap-lpe.md) | verified | high | 2026-11-07 |
| [CVE-2025-21333 vkrnlintvsp.sys DACL 长度 16 位截断池溢出：NtCreateCrossVmEvent → WNF 喷射 → I/O Ring 任意读写 → SYSTEM](binary-pwn-kernel-cve-2025-21333-vkrnlintvsp-dacl-truncation-pool-overflow.md) | verified | high | 2026-11-06 |
| [CVE-2025-21702 net/sched pfifo limit=0 父子 qlen 不一致：hfsc_class UAF 到 ROP 提权](binary-pwn-kernel-cve-2025-21702-pfifo-qlen-mismatch-uaf-lpe.md) | verified | high | 2026-11-06 |
| [CVE-2025-39964 AF_ALG sendmsg SGL 竞态越界：page_link 任意写 + core_pattern 提权/容器逃逸](binary-pwn-kernel-cve-2025-39964-af-alg-sgl-race-arbitrary-write-core-pattern.md) | verified | high | 2026-11-06 |
| [CVE-2026-23271 perf_event 竞态 UAF：filter 求值窗口 + msg_msg 跨缓存回收 + core_pattern 提权](binary-pwn-kernel-cve-2026-23271-perf-event-race-uaf-core-pattern-lpe.md) | verified | high | 2026-11-06 |
| [CVE-2026-31431 Copy Fail：AF_ALG AEAD + splice 污染 setuid 页缓存提权 root](binary-pwn-kernel-cve-2026-31431-page-cache-poisoning-lpe.md) | verified | high | 2026-11-05 |
| [CVE-2026-64563 rhashtable 多段遍历残留 iter->p：TIPC dump 表扩容 UAF 到 sk_destruct 劫持](binary-pwn-kernel-cve-2026-64563-rhashtable-stale-iter-p-tipc-uaf-lpe.md) | verified | medium | 2026-11-05 |
| [d3kheap：ref_count 误初始化造成双重释放转 UAF，msg_msg/sk_buff 泄露堆与内核基址、pipe_buffer ops 劫持 ROP 提权](binary-pwn-kernel-d3kheap-refcount-double-free-uaf-msg-msg-skbuff-pipe-rop.md) | verified | high | 2026-11-15 |
| [Dirty Pagetable：页表页 double free 制造 PMD/PTE 重叠，用户态任意物理内存读写与物理 KASLR 绕过](binary-pwn-kernel-dirty-pagetable-pmd-pte-overlap-physical-rw.md) | verified | high | 2026-11-06 |
| [Dirty Pipe 变体：合并判断为 ops->can_merge 的内核上篡改 splice 后 pipe_buffer 的 ops，合并写只读文件页缓存](binary-pwn-kernel-dirtypipe-ops-can-merge-pipe-buffer-overwrite.md) | verified | high | 2026-12-13 |
| [Dirty Pipe 手工利用：pipe 灌满读空置 CAN_MERGE，splice 1 字节到目标文件页缓存后 write 覆写，改 SUID 程序提权](binary-pwn-kernel-cve-2022-0847-dirtypipe-manual-exploit-suid-overwrite.md) | verified | high | 2026-11-16 |
| [Dirty Pipe 覆写只改 page cache 不置脏页：pipe_write 不调用 set_page_dirty，sync/writeback 不回写，drop_caches 或重启后文件恢复](binary-pwn-kernel-dirtypipe-page-cache-not-dirty-volatile-overwrite.md) | verified | high | 2026-11-16 |
| [eBPF verifier scalar_min_max_add 缺失溢出检查：构造 0 范围寄存器 OOB 读写，劫持 LSM task_prctl 走 poweroff_cmd 提权](binary-pwn-kernel-ebpf-scalar-min-max-add-overflow-lsm-poweroff.md) | verified | high | 2026-11-20 |
| [eBPF verifier 不一致寄存器构造与 OOB 任意读写提权（array_map_ops 劫持 / modprobe_path）](binary-pwn-kernel-ebpf-verifier-inconsistent-register-arbitrary-rw.md) | verified | medium | 2026-11-06 |
| [ecryptfs 叠加 /proc/$pid 递归缺页撑爆内核栈（CVE-2016-1583）：FUSE 暂停 + pipe 页喷覆写相邻栈分配，返用户态保留 KERNEL_DS 改 core_pattern 提权](binary-pwn-kernel-ecryptfs-procfs-recursive-pagefault-stack-overflow-lpe.md) | verified | medium | 2026-12-21 |
| [Egg Hunter 扫描物理内存残留：子进程退出后按 2GB 物理映射找 flag](binary-pwn-kernel-egg-hunter-physical-memory-scan.md) | verified | high | 2026-11-06 |
| [FGKASLR 绕过：用 __ksymtab 中 kernel_symbol.value_offset 的 32 位相对偏移复原被函数粒度随机化的 commit_creds 地址](binary-pwn-kernel-fgkaslr-ksymtab-kernel-symbol-value-offset-recovery.md) | verified | high | 2026-12-13 |
| [FreeBSD bpf_d 对象任意内核读原语（某游戏主机 4.05 固件内核）：改写 bd_hbuf(0x18)/bd_hlen(0x2C)/bd_bufsize(0x30) 后 read(/dev/bpf) 读取任意内核地址](binary-pwn-kernel-freebsd-bpf-d-bd-hbuf-hlen-bufsize-arbitrary-read.md) | verified | medium | 2026-12-21 |
| [FreeBSD 系内核 BPF 过滤程序竞态 → bpf_filter 栈越界写：双线程 ioctl(BIOCSETWF) 把已验证过滤程序换成恶意程序，STX M[0x1E..0x21] 越过 mem[16] 覆写返回地址为 pop rsp; ret 转 kROP，再改 sysent[11] 安装自定义系统调用拿 ring0 代码执行](binary-pwn-kernel-freebsd-bpf-filter-race-bpfwrite-stack-oob-pop-rsp-krop-sysent-kexec.md) | verified | high | 2026-12-21 |
| [FUSE 用户态回调稳定内核竞态：mmap FUSE 页制造可控缺页阻塞，读写回调内用管道与漏洞线程握手](binary-pwn-kernel-fuse-callback-race-stabilization.md) | verified | high | 2026-11-16 |
| [HalDispatchTable 钩子调用内核 shellcode 后的栈平衡与返回恢复：Win8.1 x64 用 sub rsp,0x30 对齐原调用栈并把 KeQueryIntervalProfile+0x25 压栈 ret，特权操作后原函数不蓝屏](binary-pwn-kernel-haldispatchtable-kequeryintervalprofile-shellcode-return-restore.md) | verified | medium | 2026-12-15 |
| [HEVD NonPagedPool UAF：同尺寸 FakeObject 覆盖悬空回调指针执行内核 shellcode](binary-pwn-kernel-hevd-nonpaged-pool-uaf-fake-object-callback.md) | verified | high | 2026-11-14 |
| [HEVD 任意写 Win7 x64 提权：两次 4 字节写把 HalDispatchTable+0x4 改成 64 位 token 窃取 shellcode 地址，NtQueryIntervalProfile 触发](binary-pwn-kernel-hevd-arbitrary-write-win7-x64-haldispatchtable-shellcode.md) | verified | high | 2026-12-15 |
| [HEVD 任意写驱动（Write-What-Where）利用：What/Where 指针反转构造任意读写，经句柄表定位 PID 4 EPROCESS 窃取 System Token 提权](binary-pwn-kernel-hevd-arbitrary-write-what-where-token-steal.md) | verified | high | 2026-12-12 |
| [HEVD 非分页池溢出：覆写相邻 Event 对象 OBJECT_HEADER.TypeIndex=0，在零页伪造 OBJECT_TYPE 并劫持 CloseProcedure 执行内核 shellcode 提权](binary-pwn-kernel-hevd-pool-overflow-event-typeindex-nullpage-closeprocedure-lpe.md) | verified | medium | 2026-12-15 |
| [HFS/HFS+ bnode key_len 未校验：损坏镜像在 split 后读取最小 record 触发 hfs_bnode_read_key 堆溢出（CVE-2025-37782）](binary-pwn-kernel-hfs-bnode-keylen-oob-heap-write.md) | verified | medium | 2026-11-08 |
| [HijackPrctl：内核任意写把 LSM security_hook_heads.task_prctl 的 hook 指针改成 poweroff_work_func 并改写 .data 的 poweroff_cmd，prctl 触发 run_cmd→call_usermodehelper 以 root 执行](binary-pwn-kernel-hijack-prctl-lsm-hook-poweroff-cmd-lpe.md) | verified | high | 2026-12-20 |
| [kernel-rop：hackme 模块栈溢出 + hackme_read 越界读 canary + kernel ROP commit_creds 提权](binary-pwn-kernel-hackme-module-stack-overflow-canary-kernel-rop.md) | verified | medium | 2026-11-17 |
| [kernfs_pr_cont_buf 内核数据布置：iptables cgroup match 的 --path 把可控数据写进已知地址全局缓冲区](binary-pwn-kernel-kernfs-pr-cont-buf-cgroup-path-data-placement.md) | verified | medium | 2026-11-12 |
| [kno_puts revenge：/sys/kernel/notes 泄内核基址 + userfaultfd 竞态伪造 tty_struct 覆盖释放块，堆内伪造 ops 经 syscall 触发 kROP 提权](ctf-pwn-kernel-notes-leak-uffd-fake-tty-krop.md) | verified | medium | 2026-12-10 |
| [KPTI 绕过：ROP 链尾跳 swapgs_restore_regs_and_return_to_usermode+22 trampoline 切页表返回用户态](binary-pwn-kernel-kpti-bypass-swapgs-restore-trampoline.md) | verified | high | 2026-11-17 |
| [kptr_restrict 生效前落盘的 /tmp/kallsyms：世界可读符号表副本泄露内核符号运行时地址绕过 KASLR](binary-pwn-kernel-kallsyms-dump-before-kptr-restrict-leak.md) | verified | high | 2026-12-17 |
| [KrazyNote：Edit 的 copy_from_user 缺页窗口改 note 长度造堆溢出，泄漏 key/module/page_offset/kernel_base 后改 modprobe_path](binary-pwn-kernel-krazynote-edit-race-overflow-modprobe.md) | verified | medium | 2026-11-17 |
| [kstack：unlocked_ioctl 竞争双释放 kmalloc-32，uffd 精确化后经 seq_operations/setxattr 栈迁移 ROP 提权](binary-pwn-kernel-kstack-ioctl-race-double-free-seqops-setxattr-rop.md) | verified | medium | 2026-11-17 |
| [KVA Shadow 下绕过用户页 NX：ROP 调 ExAllocatePoolWithTag 分配可执行非分页池 + RtlCopyMemory 复制 shellcode 并 jmp rax](binary-pwn-kernel-windows-kvas-nonpaged-pool-executable-shellcode-rop.md) | verified | high | 2026-11-12 |
| [Linux 4.20 BPF queue_stack_map 整数溢出：max_entries=0xffffffff 使 size 回绕为 0 只分配 0x100，map_update_elem 堆溢出改相邻 map 的 ops 虚表，close 触发 map_free 走内核 ROP 提权](binary-pwn-kernel-bpf-queue-stack-maxentries-intwrap-vtable-rop-lpe.md) | verified | high | 2026-12-14 |
| [Linux root/内核态修改任意进程内存保护的三条路线：ptrace 注入 mprotect 系统调用、内核模块改 vma 调 change_protection、工作队列 use_mm + do_mprotect_pkey 绕过目标 seccomp 禁 mprotect](binary-pwn-kernel-linux-arbitrary-process-memory-protection-ptrace-kmodule-use-mm.md) | verified | medium | 2026-12-19 |
| [Linux 内核栈溢出 + ioctl 栈泄露：泄露 canary 与 KASLR 基址后 ROP 写 CR4=0x6f0 关闭 SMEP/SMAP 再 ret2usr](binary-pwn-kernel-stack-leak-cr4-smep-smap-ret2usr.md) | verified | high | 2026-12-13 |
| [Linux 内核漏洞利用开发：SystemTap probe 追踪 mq_notify/netlink 路径，Guru 模式改 sock 字段与 FDT 从内核侧强制触发 double-put 释放](binary-pwn-kernel-systemtap-guru-force-trigger-mq-notify-double-put.md) | verified | high | 2026-12-16 |
| [Linux 字符设备驱动 double fetch：uid 校验后二次 copy_from_user 拷贝整结构，多线程改 uid 以 root 经 call_usermodehelper 执行命令](binary-pwn-kernel-shell-driver-double-fetch-uid-call-usermodehelper.md) | verified | high | 2026-11-17 |
| [macOS Broadcom AirPort kext setOFFLOAD_NDP 计数未校验：经 ol_nd_hostip 属性回读越界栈数据，泄 io80211 基址与 KASLR slide](binary-pwn-kernel-macos-airport-brcmnic-offload-ndp-count-oob-read-kaslr-leak.md) | verified | medium | 2026-12-20 |
| [macOS VirtualBox kext VBoxDrv：IOServiceOpen(org_virtualbox_SupDrv, cookie 0x64726962) + root 打开 /dev/vboxdrv 走 SUP_IOCTL_COOKIE → LDR_OPEN（RTMemExecAlloc 分配 ring-0 可执行内存）→ LDR_LOAD 把 pfnModuleInit 设为用户传入指针并在内核直接调用，root 获任意 ring-0 代码执行](binary-pwn-kernel-macos-virtualbox-vboxdrv-ioctl-ldr-load-pfnmoduleinit-ring0-code-exec.md) | verified | medium | 2026-12-20 |
| [macOS 内核态禁用 SIP：shellcode 沿 rbp 帧链取栈帧里的 spec_ioctl 内核地址，减无 kASLR 基准得 slide，再经 PE_state.bootArgs+0x498 把 csrActiveConfig 写 0x67（含 CSR_ALLOW_UNRESTRICTED_FS），/System 从不可写变可写](binary-pwn-kernel-macos-sip-disable-boot-args-csractiveconfig-kaslr-stack-backtrace.md) | verified | medium | 2026-12-20 |
| [MS16-098（CVE-2016-3309）win32k bFill 整数溢出：点数乘 3 按 32 位截断致池分配过小，页尾池布局溢出扩大位图 sizlBitmap 换内核任意读写并提权](binary-pwn-kernel-ms16-098-cve-2016-3309-bfill-integer-overflow-pool-fengshui-bitmap-arbitrary-rw.md) | verified | medium | 2026-12-14 |
| [n_tty_ops->read 全局函数表劫持：任意地址分配改写 read 指针，read 系统调用触发 pt_regs 栈迁移 ROP 提权并修复函数表](binary-pwn-kernel-n-tty-ops-read-hijack-pt-regs-stack-migration.md) | verified | high | 2026-11-16 |
| [netfilter 模块 8bit hash 冲突 UAF：伪造 sec_conn AAR/AAW，改 kmem_cache->ctor 执行 slab shellcode](binary-pwn-kernel-netfilter-hash-collision-uaf-kmem-cache-ctor.md) | verified | high | 2026-11-06 |
| [NtAllocateReserveObject 非分页池堆喷：IoCompletionReserve 0x60 块布局与间隔释放挖洞](binary-pwn-kernel-nonpaged-pool-spray-ntallocatereserveobject-holes.md) | verified | high | 2026-11-14 |
| [NtQuerySystemInformation 的 SystemModuleInformation（0xB）类：用户态枚举内核模块并泄露 ntoskrnl.exe 基址](binary-pwn-kernel-ntquerysysteminformation-systemmoduleinformation-kernel-base-leak.md) | verified | high | 2026-11-12 |
| [pipe_buffer 自指与三管道互修：页级 UAF 升级为任意物理页读写](binary-pwn-kernel-self-writing-pipe-arbitrary-rw.md) | verified | high | 2026-11-06 |
| [poll_list 对象利用：do_sys_poll 按 fd 数量分配 kmalloc-32~4k、链表释放被 off-by-null 改 next 后变成任意 kfree/UAF（CoRJail）](binary-pwn-kernel-poll-list-off-by-null-arbitrary-free-uaf.md) | verified | high | 2026-11-14 |
| [ret2dir + physmap spray：内核模块 ioctl 间接调用用户函数指针，借直接映射区用户页作内核 ROP 栈完成 commit_creds 提权](binary-pwn-kernel-ret2dir-physmap-spray-rop-commit-creds.md) | verified | high | 2026-11-06 |
| [seccomp 逃逸：内核 shellcode 清 TIF_SECCOMP 位](binary-pwn-kernel-shellcode-clear-tif-seccomp.md) | verified | high | 2026-11-06 |
| [simple_xattr 双向链表泄露内核堆地址：list_add 改写 list.prev，借重叠读定位用户数据堆块](binary-pwn-kernel-simple-xattr-list-heap-address-leak.md) | verified | medium | 2026-11-12 |
| [SLAB_FREELIST_HARDENED 下泄露 slab cookie 伪造 freelist 任意分配：控 notebook 结构后改 modprobe_path 提权](binary-pwn-kernel-freelist-harden-cookie-leak-arbitrary-alloc-modprobe.md) | verified | medium | 2026-11-17 |
| [SLUB freelist 投毒实现任意地址分配：UAF 改 next 指针 + 双次 alloc 拿到目标地址对象，猜 page_offset_base 读 secondary_startup_64 泄内核基址](binary-pwn-kernel-slub-freelist-poisoning-arbitrary-alloc-kaslr-leak.md) | verified | high | 2026-11-16 |
| [SMBGhost（CVE-2020-0796）：SMB2 压缩头 OriginalSize+Offset 整数溢出，解压越界覆盖 Srvnet UserBufferPtr 实现任意写提权](binary-pwn-kernel-smbghost-cve-2020-0796-srv2decompressdata-int-overflow-lpe.md) | verified | high | 2026-11-18 |
| [SMEP 开启下内核栈溢出提权：kernel ROP 调 commit_creds(prepare_kernel_cred(0)) 替代 ret2usr](binary-pwn-kernel-smep-bypass-kernel-rop-commit-creds.md) | verified | high | 2026-11-17 |
| [SMEP 绕过：内核 ROP 链 pop rcx;ret + mov cr4,rcx 清 CR4.SMEP 后跳用户态 shellcode](binary-pwn-kernel-windows-smep-bypass-cr4-rop.md) | verified | high | 2026-11-12 |
| [sock UAF 的 refcount 竞态：利用 lock_sock 双层锁阻塞把 1→2→1 制造 double free](binary-pwn-kernel-sock-refcount-race-lock-sock-double-free.md) | verified | medium | 2026-11-05 |
| [struct file UAF：用 f_count 的 dup 自增当「PTE 值 +0x1000」原语，dma-heap 邻接映射收拢控制权后任意物理读写并补丁内核 text（nsjail 逃逸）](binary-pwn-kernel-file-uaf-fcount-pte-overlap-dmaheap-physical-rw.md) | verified | medium | 2026-11-08 |
| [timer_list 函数指针劫持提权原语：UAF 后 add_key user_key_payload 堆喷覆盖 packet_sock 内 timer_list.function/data（偏移 0x35E），定时器到期经 call_timer_fn 调任意内核函数](binary-pwn-kernel-timer-list-function-hijack-add-key-spray.md) | verified | high | 2026-12-19 |
| [userfaultfd 缺页接管稳定内核竞态：在 copy_from_user/copy_to_user 睡眠窗口内再入漏洞函数](binary-pwn-kernel-userfaultfd-page-fault-race-stabilization.md) | verified | high | 2026-11-17 |
| [USMA：把 packet ring 的 pg_vec 指针改成内核只读页的虚拟地址，用 packet_mmap 把该内核页映射进用户态直接改写内核代码/数据（modprobe_path、__sys_setresuid 判断分支）](binary-pwn-kernel-usma-packet-ring-kernel-page-mapping.md) | verified | high | 2026-11-09 |
| [vm_close 每次 munmap 都无条件减引用：拆分 munmap 把 ChunkManager 引用多减一次造成 UAF，再用 USMA 伪造成 page 表劫持 vm_fault](binary-pwn-kernel-d3kshrm-vm-close-refcount-uaf-page-table-hijack.md) | verified | medium | 2026-11-08 |
| [win32k EngRealizeBrush 图案刷池大小 32 位整数溢出：((cx*0x20)>>3)*cy 回绕使 PALLOCMEM 分配过小，vSrcCopyS1D32 按真实宽度把 1bpp 源每字节展开为 8 个 DWORD（0x20 字节）越界写（CreateDiscardableBitmap→CreatePatternBrush→DrawIconEx 触发，Win7 x86 0x50 蓝屏）](binary-pwn-kernel-win32k-engrealizebrush-pattern-brush-integer-overflow-vsrccopys1d32-pool-oob.md) | verified | high | 2026-12-20 |
| [Win7 x64 内核栈溢出 ret2usr 完整提权：ret 劫持到用户态 shellcode 后恢复被覆盖的 RDI 并模拟 add rsp,0x28; ret 返回内核调用链](binary-pwn-kernel-hevd-win7-x64-stack-overflow-ret2usr-return-restore.md) | verified | high | 2026-11-22 |
| [Win7 x86 HEVD 内核栈溢出 ret2usr：偏移 2080 覆盖 ret 到用户态 RWX shellcode，pop ebp; ret 8 恢复调用链后窃取 System Token](binary-pwn-kernel-hevd-win7-x86-stack-overflow-ret2usr-token-steal.md) | verified | high | 2026-11-22 |
| [Win7 x86 池风水 0xfe8 位图页首 + 0x18 页尾洞：让漏洞的 0x10 分配（0x18 Gebr 块）落洞，EngRealizeBrush 结构体字段（可控到 +0x3C）跨页覆写下一页位图 SURFOBJ 把 sizlBitmap 扩大，GetBitmapBits 返回值 != 0xe88 定位受害位图](binary-pwn-kernel-win32k-0xfe8-0x18-page-tail-hole-fengshui-engbrush-field-sizlbitmap-expand.md) | verified | high | 2026-12-20 |
| [Windows 10 Segment Heap 池溢出：POOL_HEADER 的 CacheAligned/PreviousSize 造 ghost chunk 并借伪造 PipeAttribute 任意读提权](binary-pwn-kernel-windows-segment-heap-ghost-chunk-pipe-attribute-lpe.md) | verified | low | 2026-11-12 |
| [Windows 7/8 内核池溢出覆写 OBJECT_HEADER.TypeIndex=1：ObTypeIndexTable[1] 伪条目 0xBAD0B0B0 零扩展为用户态地址，映射该页伪造 OBJECT_TYPE 劫持 CloseProcedure 提权](binary-pwn-kernel-pool-overflow-typeindex-1-bad0b0b0-fake-object-type-lpe.md) | verified | medium | 2026-12-20 |
| [Windows CLFS 驱动 BLF 元数据漏洞族：篡改 SignaturesOffset/cbSymbolZone/控制记录索引与校验和，改写 CLFS_CONTAINER_CONTEXT.pContainer 虚表指针提权](binary-pwn-kernel-windows-clfs-blf-metadata-pcontainer-hijack-lpe.md) | verified | low | 2026-11-12 |
| [Windows CNG.sys CVE-2020-17087 整数截断非分页池溢出：命名管道 DATA_QUEUE_ENTRY 池喷射到任意读写与 token 窃取](binary-pwn-kernel-windows-cng-pool-overflow-pipe-data-queue-token-steal.md) | verified | high | 2026-11-06 |
| [Windows GDI 对象任意内核读写原语：Bitmap pvScan0 / Palette pFirstColor 指针劫持与各版本地址泄露绕过](binary-pwn-kernel-gdi-bitmap-palette-pvscan0-arbitrary-rw.md) | verified | medium | 2026-11-16 |
| [Windows I/O Ring + 命名管道任意读写：伪造 IOP_MC_BUFFER_ENTRY 并篡改预注册缓冲区指针](binary-pwn-kernel-windows-io-ring-pipe-arbitrary-rw.md) | verified | high | 2026-11-06 |
| [Windows WNF 分页池喷射与挖洞：0x50 块布局、状态标记定位与洞填充](binary-pwn-kernel-windows-wnf-paged-pool-spray-hole-digging.md) | verified | high | 2026-11-06 |
| [Windows x64 内核 Shadow ROP：NtMapUserPhysicalPages 喷射内核栈 + x64 影子空间未初始化 0x20 槽承载分片 ROP（add rsp 跳板 → CR4 清 SMEP → 用户 shellcode）](binary-pwn-kernel-shadow-rop-ntmapuserphysicalpages-shadow-space-rop-smep.md) | verified | high | 2026-12-20 |
| [Windows 内核 shellcode 遍历 EPROCESS ActiveProcessLinks 窃取 System Token 提权](binary-pwn-kernel-windows-shellcode-token-steal-eprocess.md) | verified | high | 2026-11-12 |
| [Windows 内核未初始化分页池堆变量：CreateEventW 的 lpName 分页池喷射回收 0xF0 块，未初始化 Callback(+4) 指向用户 shellcode 提权](binary-pwn-kernel-hevd-uninitialized-paged-pool-heap-callback-lpname-spray.md) | verified | high | 2026-12-15 |
| [Windows 内核未初始化栈变量（HEVD TriggerUninitializedStackVariable）：NtMapUserPhysicalPages 栈喷射铺满内核栈，让未初始化 Callback 取到用户态 shellcode 地址提权](binary-pwn-kernel-hevd-uninitialized-stack-var-ntmapuserphysicalpages-stack-spray-lpe.md) | verified | medium | 2026-12-15 |
| [Windows 内核池风水（pool fengshui）：按 0x808→0x5F8→0x200→0x538→0xC0 七步分配/释放制造 0x200 空洞，让漏洞缓冲区落入 0xC0 目标对象旁；含 0x1000 页分配方向、同池类型、pool header 三原则](binary-pwn-kernel-win32k-pool-fengshui-seven-step-0x200-hole-layout-rules.md) | verified | medium | 2026-12-20 |
| [Windows 内核空指针解引用（HEVD TriggerNullPointerDereference）：UserValue 不匹配时对象指针被置 NULL 仍调用 Callback，NtAllocateVirtualMemory 映射 0 页并在 +4 放 shellcode 指针调用户态 shellcode 提权](binary-pwn-kernel-hevd-null-pointer-dereference-null-page-callback-shellcode-lpe.md) | verified | medium | 2026-12-15 |
| [Windows 命名管道 Attribute 泄露 _NP_CCB：Flink → FileObject → DriverObject → NpFsdCreate 恢复内核基址](binary-pwn-kernel-windows-pipe-attribute-np-ccb-kaslr-leak.md) | verified | medium | 2026-11-06 |
| [Windows 第三方驱动 MDL double free → Ws2P 对象 UAF 与任意递减改 KTHREAD.PreviousMode 提权](binary-pwn-kernel-windows-driver-mdl-doublefree-ws2p-arbitrary-decrement-previousmode.md) | verified | low | 2026-11-10 |
| [Windows 自引用页表 PTE 重映射：改可控虚拟地址的 PTE 指向内核物理页（HalDispatchTable），把用户态写变成内核写并借固定 HAL 堆地址绕 KASLR](binary-pwn-kernel-windows-self-ref-pte-remap-haldispatchtable-kaslr.md) | verified | medium | 2026-11-20 |
| [Windows 驱动 IOCTL 栈溢出：memmove 超长用户缓冲覆盖内核栈返回地址](binary-pwn-kernel-windows-driver-stack-overflow-ioctl-ret-hijack.md) | verified | high | 2026-11-12 |
| [x86_64 Linux 内核模块两例入门提权：NULL 函数指针 mmap(0)（sysctl vm.mmap_min_addr=0）与 8 字节栈溢出 ret2usr（关 CONFIG_CC_STACKPROTECTOR，swapgs+iretq 返回用户态）](binary-pwn-kernel-linux-qemu-gdb-null-deref-stack-overflow-ret2usr-demo.md) | verified | high | 2026-12-15 |
| [zerofs 内核文件系统越界读写：文件大小 -1 + 可控偏移直接读写内核内存，扫 cred 清零 uid 提权](binary-pwn-kernel-zerofs-fs-oob-rw-cred-scan-lpe.md) | verified | medium | 2026-11-15 |
| [内核 64 字节堆喷原语：setsockopt IP_ADD_SOURCE_MEMBERSHIP 触发 ip_mc_source 的 sock_kmalloc(64)，首 8 字节固定 0x000000010000000a 可 mmap 复用为指针](binary-pwn-kernel-ip-mc-source-sock-kmalloc-64b-heap-spray.md) | verified | high | 2026-12-21 |
| [内核 chunk 池 UAF + sendmsg msg_control 堆喷：覆盖悬空 chunk 的 call_func/arg1，先写 CR4 关 SMEP/SMAP 再 ret2usr](binary-pwn-kernel-uaf-sendmsg-msg-control-call-hijack-cr4-ret2usr.md) | verified | medium | 2026-12-13 |
| [内核 kmem_cache UAF + 同池对象复用：泄露 encoded_cb 并 XOR 改写成后门提权](binary-pwn-kernel-kmem-cache-uaf-encoded-callback-hijack.md) | verified | high | 2026-11-05 |
| [内核 pwn 环境搭建与调试：bzImage/initramfs/9P 共享与 GDB 符号加载](binary-pwn-kernel-qemu-initramfs-gdb-workflow.md) | verified | high | 2026-11-05 |
| [内核 RWX vmalloc + 用户 shellcode 执行：commit_creds 提权](binary-pwn-kernel-rwx-vmalloc-user-shellcode-exec.md) | verified | high | 2026-11-06 |
| [内核 seq_operations UAF + pt_regs 栈迁移：泄露内核基址后 ROP commit_creds(init_cred)](binary-pwn-kernel-seqops-uaf-pt-regs-stack-migration.md) | verified | high | 2026-11-06 |
| [内核 shellcode 干净返回用户态：修 KernelApcDisable，从 _KTRAP_FRAME 恢复 Rip/Rsp 后 swapgs + sysret](binary-pwn-kernel-windows-kernel-shellcode-return-trapframe-swapgs-sysret.md) | verified | high | 2026-11-12 |
| [内核 UAF 对象自带读写：与 kmalloc-1k pipe_buffer 重叠读 ops 泄内核基址，篡改 release 经 push-rsi 栈迁移 ROP 提权](binary-pwn-kernel-uaf-self-rw-pipe-buffer-ops-stack-pivot-rop.md) | verified | high | 2026-12-13 |
| [内核 UAF 无读写原语：user_key_payload 重叠篡改 datalen 用 keyctl_read 越界读，user_free_payload_rcu 泄内核基址后 pipe_buffer ops 劫持提权](binary-pwn-kernel-user-key-payload-datalen-oob-read-kaslr-leak.md) | verified | high | 2026-12-13 |
| [内核任意写劫持 vdso 页：改 gettimeofday 为反弹 shell shellcode，用户态调用 vdso 触发提权收尾](binary-pwn-kernel-vdso-page-hijack-gettimeofday-shellcode-lpe.md) | verified | medium | 2026-11-22 |
| [内核任意读下复刻 find_task_by_pid_ns：从 init_pid_ns 的 idr/radix tree 按 pid 下钻 xa_node.shift/slots 取 struct pid，再经 pid->tasks hlist 与 pid_links 反推 task_struct](binary-pwn-kernel-init-pid-ns-idr-radix-tree-task-struct-lookup.md) | verified | high | 2026-12-13 |
| [内核任意读写后 prctl 打 comm 标记线性扫描 direct map 定位 task_struct：读 comm 前 real_cred/cred 指针并原地清零 uid..fsgid 提权](binary-pwn-kernel-prctl-comm-directmap-scan-cred-zero-lpe.md) | verified | high | 2026-12-20 |
| [内核任意读写后按 comm 扫描 task_struct 并沿 real_parent 找 init_task，覆写 cred/nsproxy 提权](binary-pwn-kernel-task-struct-comm-scan-init-cred-lpe.md) | verified | high | 2026-11-06 |
| [内核堆喷原语 msgsnd/msg_msg：0x30 头不可控、其后数据用户可控，按同 cache 复用 UAF 块](binary-pwn-kernel-msgsnd-msg-msg-heap-spray-primitive.md) | verified | high | 2026-12-14 |
| [内核堆喷原语 userfaultfd+setxattr：跨页缺页停驻 kvalue，全控 8/16 字节小对象且无头部，支撑 UAF 复用](binary-pwn-kernel-userfaultfd-setxattr-heap-spray-primitive.md) | verified | high | 2026-12-20 |
| [内核堆溢出打相邻 cred：cred 0xa8 字节实占 kmalloc-192（0xc0），先 80 次 0xa8 分配清碎片让后续 10 块连续（间距 0xc0），free 中间块后 fork 让子进程 cred 落位，再从上一块溢出 0xc0+0x30 字节把 uid..egid 清零](binary-pwn-kernel-heap-overflow-adjacent-cred-struct-kmalloc-192-fork-lpe.md) | verified | high | 2026-12-21 |
| [内核栈地址泄露 → thread_info = 栈地址 & ~(THREAD_SIZE-1)（0x4000 对齐）→ 改 thread_info->addr_limit（偏移 0x18）为 0xffffffffffffffff → pipe write/read 组成 kmemcpy 任意内核读写 → thread_info->task 找 task_struct，清零 real_cred 指向的 cred 字段提权](binary-pwn-kernel-thread-info-addr-limit-stack-mask-pipe-arb-rw-cred-lpe.md) | verified | high | 2026-12-21 |
| [内核栈溢出空间不足时栈迁移：mov esp, imm32 gadget 切到用户态 mmap 的 fake stack 执行完整 ROP 链](binary-pwn-kernel-stack-pivot-mov-esp-userland-fake-stack.md) | verified | medium | 2026-11-17 |
| [内核栈溢出覆盖结构体函数指针：run_cmd/call_usermodehelper 提权与 printk KASLR 泄露](binary-pwn-kernel-stack-overflow-struct-function-pointer-run-cmd.md) | verified | high | 2026-11-06 |
| [内核模块 chronos_ring 的 view 原语改写 /tmp/job page cache：root 定时任务执行脚本提权](binary-pwn-kernel-chronos-ring-view-page-cache-job-root-helper.md) | verified | high | 2026-11-06 |
| [内核模块 double free + io_uring personality cred 清零：SETXATTR 写 ACL 读 /flag](binary-pwn-kernel-double-free-io-uring-personality-zeroed-cred-acl.md) | verified | high | 2026-11-06 |
| [内核模块 ioctl 抬高全局 MaxBuffer + sread 越界栈读：泄露 canary 与内核基址后 kernel ROP commit_creds 提权](binary-pwn-kernel-ioctl-maxbuffer-stack-read-leak-rop-commit-creds.md) | verified | high | 2026-11-08 |
| [内核模块 ioctl 无符号 offset+len 校验被负 offset 回绕绕过：堆块向前越界读写 → SLUB freelist fd 覆写拿到 pool 指针数组 → 任意地址读写，mod_tree 泄模块基址后改 modprobe_path 提权](binary-pwn-kernel-ioctl-offset-wrap-slab-freelist-pool-arb-rw-modprobe.md) | verified | medium | 2026-12-15 |
| [内核模块 ioctl 直接调用用户函数指针：无 KASLR 固定模块基址调用 win 提权](binary-pwn-kernel-module-ioctl-user-function-pointer-call.md) | verified | high | 2026-11-06 |
| [内核模块 ioctl 隐藏提权命令：objdump 还原命令码/魔数后 commit_creds(prepare_kernel_cred(0)) 提权](binary-pwn-kernel-module-ioctl-magic-commit-creds.md) | verified | high | 2026-11-08 |
| [内核模块 noteedit 的 krealloc + copy_from_user 缺页竞态 UAF：userfaultfd 稳定化与 tty_struct 虚表劫持 ROP 提权](binary-pwn-kernel-notebook-noteedit-uffd-race-tty-vtable-rop.md) | verified | medium | 2026-11-17 |
| [内核模块 splice 外部页 + CRC commit：可读文件 page cache 4 字节写并 patch busybox 入口提权](binary-pwn-kernel-splice-external-page-crc-commit-page-cache-write.md) | verified | high | 2026-11-06 |
| [内核模块 vm_fault 用 `pgoff <= page_num` 判界，配合未注册 vm_mremap 的 mremap 扩容，跨缓存接到 pipe_buffer.page 改写只读文件页](binary-pwn-kernel-d3kshrm-vm-fault-pgoff-offbyone-mremap-cross-cache.md) | verified | high | 2026-11-08 |
| [内核模块函数指针指向可映射低地址：mmap 0x10000 写入用户态 shellcode 的 ret2usr 提权](binary-pwn-kernel-module-mmap-low-address-shellcode-ret2usr.md) | verified | high | 2026-11-16 |
| [内核队列驱动 max_entries=-1 整数回绕：0x20 堆溢出 + seq_operations 堆喷 + ret2usr 提权](binary-pwn-kernel-kqueue-maxentries-intwrap-seqops-ret2usr.md) | verified | high | 2026-11-06 |
| [内核驱动 double fetch 条件竞争：多线程改写用户指针，校验用假 buf、比较读真 flag（baby kernel）](binary-pwn-kernel-double-fetch-user-pointer-race-flag.md) | verified | high | 2026-11-06 |
| [内核驱动 ioctl 越界读：全局长度控制 copy_to_user 泄露相邻 flag](binary-pwn-kernel-ioctl-global-length-oob-read-flag.md) | verified | high | 2026-11-05 |
| [内核驱动 krealloc 负数长度下溢返回 ZERO_SIZE_PTR：data_size 变 SIZE_MAX 后的任意地址读写](binary-pwn-kernel-krealloc-negative-size-zero-size-ptr-arbitrary-rw.md) | verified | high | 2026-12-14 |
| [内核驱动 mmap fault 处理程序越界读内核内存：fault 中 offset 上限（0x10000）大于私有缓冲区（0x1000），只读映射即可 hexDump 内核内存；未注册 vm_mremap 时用 mremap 扩容可绕过 mmap 阶段的 size 校验](binary-pwn-kernel-driver-mmap-fault-handler-oob-read-mremap-bypass.md) | verified | high | 2026-12-21 |
| [内核驱动 mmap 处理程序 remap_pfn_range 缺校验：用户可控 vma->vm_pgoff 直接当物理页号（或长度不校验/整数溢出/有符号绕过），用户态映射内核物理内存后扫描 cred 结构清零 uid/gid 并写满 capabilities 提权](binary-pwn-kernel-driver-mmap-handler-remap-pfn-range-cred-scan-lpe.md) | verified | high | 2026-12-21 |
| [内核驱动 ptr[40] 指针数组 UAF/堆溢出（kfree 不清空 + copy_from_user 长度不限）→ tty_struct（0x2e0，kmalloc-1024）ops 劫持：ops->ioctl 填 xchg eax,esp;ret，调用瞬间 rax=rip=被调指针，rsp 落到其低 32 位 mmap 页的 ROP 链 → 写 CR4=0x6f0 关 SMEP → ret2user → swapgs; iretq](binary-pwn-kernel-ptr-array-uaf-heap-overflow-tty-struct-ops-xchg-eax-esp-pivot-rop.md) | verified | high | 2026-12-21 |
| [内核驱动 write 无限累加文件长度 + seek 只按逻辑大小校验：任意偏移越界读写物理内存扫残留 flag](binary-pwn-kernel-write-size-growth-seek-oob-physical-scan.md) | verified | medium | 2026-11-06 |
| [内核驱动栈变量未初始化：预布置内核栈劫持函数指针，native_write_cr4 关 SMEP 后 commit_creds 提权](binary-pwn-kernel-uninitialized-stack-var-fn-pointer-cr4-smep-bypass.md) | verified | high | 2026-12-14 |
| [同一内核 shellcode 跨两个内核版本：cpu_entry_area 固定地址泄 kbase、entry_SYSCALL_64 机器码指纹分版本、commit_creds(init_cred) 后 swapgs_restore 返回用户态](binary-pwn-kernel-cpu-entry-area-kbase-cross-version-shellcode.md) | verified | medium | 2026-12-13 |
| [抢占式内核竞态窗口精确定时：SCHED_IDLE 降权目标线程 + 管道阻塞的普通优先级 spinner 抢占 + 轮询 VmPTE 判断页表分配时刻](binary-pwn-kernel-sched-idle-pipe-spinner-vmpte-race-window-timing.md) | verified | medium | 2026-12-18 |
| [按 SLUB cpu_partial 与 objs_per_slab 精确布点：七步申请/释放把指定 slab 页整页归还 buddy，完成可控的 cross-cache 页回收](binary-pwn-kernel-slub-cpu-partial-stepwise-page-release-cross-cache.md) | verified | high | 2026-11-08 |
| [无 SMEP 的内核栈溢出 ret2usr：返回地址覆盖为用户态 getroot() 函数，ring0 执行用户代码调 commit_creds(prepare_kernel_cred(0)) 后 swapgs+iretq 返回用户态](binary-pwn-kernel-stack-overflow-ret2usr-no-smep.md) | verified | medium | 2026-12-17 |
| [无 vmlinux 偏移时运行时定位内核导出数据符号：任意读扫描 __kstrtab 符号名串，按 kernel_symbol 32 位 name_offset 的"谁指向我"相对关系反查 __ksymtab 条目得 value_offset](binary-pwn-kernel-ksymtab-kstrtab-string-scan-data-symbol-locate.md) | verified | high | 2026-12-13 |
| [用未校验的 map_info_offset 把 map_info 指进 linux_binprm 结构体：length 字段落在 bprm->cred(0xe0) 上经 printk 泄露 cred 地址，再按 cred 地址 5 个一组循环反复重试命中提权](binary-pwn-kernel-binfmt-map-info-offset-bprm-cred-leak-cycle.md) | verified | high | 2026-12-17 |
| [窃取 System Token 后开启全部特权：直接覆写 _SEP_TOKEN_PRIVILEGES 的 Present/Enabled 掩码](binary-pwn-kernel-windows-sep-token-privileges-enable-all.md) | verified | high | 2026-11-12 |
| [窗口类菜单名 lpszMenuName 的 Paged Session Pool 块大小公式：长度≥0x10 时 2n+0x20、否则 0x20（Ustx 块，UNICODE）；tagWND+0x98→tagCLS+0x88 取指针，HMValidateHandle 泄露 tagWND，UnregisterClass 释放](binary-pwn-kernel-lpszmenuname-registerclass-pool-size-formula-tagwnd-tagcls-offset.md) | verified | medium | 2026-12-20 |
| [自定义 binfmt 内核模块未校验 map_info：type=1 的 load_addr 直接传给 _clear_user 零写内核内存，把 bprm->cred 清零后在 commit_creds 前完成提权](binary-pwn-kernel-binfmt-clear-user-cred-zero-write-lpe.md) | verified | high | 2026-12-17 |
| [自定义 BPF helper 的 arg3 误标 MEM_RDONLY：验证器把只读 map 值当常量跟踪而 helper 实际写入，寄存器值与验证器认知脱钩后用 bpf_skb_load_bytes 栈溢出 ROP](binary-pwn-kernel-bpf-helper-arg3-mem-rdonly-verifier-runtime-mismatch-skb-load-bytes-rop.md) | verified | medium | 2026-12-11 |
| [跨缓存 off-by-null 命中 pipe_buffer.page 低字节：制造两管道同页的页级 UAF](binary-pwn-kernel-page-level-uaf-pipe-buffer-off-by-null.md) | verified | high | 2026-11-06 |
| [页级 UAF 重分配为 victim 对象 slab：整页读写同一 cache 的全部结构体，改 file->f_mode/f_mapping 等数据字段做 data-only 提权](binary-pwn-kernel-page-uaf-victim-object-data-only-lpe.md) | verified | medium | 2026-11-10 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
