# ROP

## 这层是什么

ROP/JOP/COP、gadget 与链构造。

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
| [0x10 栈溢出可用空间不足：leave 栈迁移到 BSS 扩 ROP，借 init_array 辅助函数把 read 地址搬进 BSS，清高位后低 2 字节改 write 泄 libc](binary-pwn-rop-tiny-overflow-pivot-bss-pointer-patch-low2-leak.md) | verified | high | 2026-12-13 |
| [64 位 NX 二进制 split：40 字节栈溢出 + pop rdi; ret 传 /bin/cat flag.txt 指针调用 system@plt 读 flag](binary-pwn-rop-split-pop-rdi-ret-system-cat-flag.md) | verified | high | 2026-11-14 |
| [64 位 ROP 任意写 gadget：pop r14; pop r15; ret 加 mov qword ptr [r14], r15; ret 把 /bin/sh 写入 .bss 再 pop rdi 调 system，32 位用 mov [edi], ebp 每次 4 字节](binary-pwn-rop-x64-mov-r14-r15-arbitrary-write-bss-binsh.md) | verified | high | 2026-12-18 |
| [64 位短溢出 + 堆指针泄露：pop rax → xchg rax, rsp 把栈迁到堆，先调 foothold_function 解析 GOT 再用 pop rbp/add rax 偏移算出 ret2win 调 system("/bin/cat flag.txt")](binary-pwn-rop-x64-xchg-rax-rsp-heap-pivot-got-ret2win.md) | verified | high | 2026-12-17 |
| [AArch64 ret2csu（x22→x0 参数映射变体）：main 结尾弹栈落到 csu，三段调用 write 泄 libc → read 写 BSS → system](binary-pwn-rop-aarch64-ret2csu-register-mapping-ret2libc.md) | verified | high | 2026-11-13 |
| [AArch64 ret2csu：借 __libc_csu_init 的 LDP 装载 x19-x24 控制 x0-x3 调 mprotect 后跳 BSS shellcode](binary-pwn-rop-aarch64-ret2csu-mprotect-shellcode.md) | verified | high | 2026-11-12 |
| [AArch64(qemu-user) ret2libc：puts 泄 libc 被地址中间 0x00 截断，按 qemu 固定高段补全基址，再用 ldr x0,[sp,#0x18] 栈取参 gadget 调 system](binary-pwn-rop-aarch64-qemu-libc-leak-truncation-ldr-x0-stack-arg.md) | verified | medium | 2026-12-10 |
| [ARM32 ret2csu：__libc_csu_init 的 mov r2,sb/mov r1,r8/mov r0,r7 + blx r3 循环 gadget，连续三参调用 write/read/system](binary-pwn-rop-arm32-ret2csu-csu-init-loop-gadget.md) | verified | medium | 2026-11-13 |
| [ARM32 ret2libc 续链：pop {pc} 直跳 puts@plt 因 LR 未设而崩溃，改用程序内 bl puts 调用点 + mov r0,r3 供参泄 libc](binary-pwn-rop-arm32-ret2libc-bl-callsite-continuation.md) | verified | medium | 2026-12-10 |
| [ARM32 ret2mprotect 绕过 NX：ROP 调 mprotect 把线程栈页改 RWX，BLX SP 执行链后 shellcode（BX LR 滑板续链）](binary-pwn-rop-arm32-ret2mprotect-stack-rwx-blx-sp.md) | verified | high | 2026-12-14 |
| [ARM32 无直控 r0 gadget 时的两段式组合：pop {r4-r10,pc} 设 r7、pop {r3,pc} 设 r3，再由 mov r0,r7; blx r3 完成 call func(arg1) 并继续 ROP](binary-pwn-rop-arm32-composed-gadget-r0-from-r7-blx-r3.md) | verified | medium | 2026-11-09 |
| [ARM32 静态去符号程序 ret2libc：用 Rizzo 恢复符号定位 system/bin/sh，再以 pop {r0,r4,pc} 供参跳转](binary-pwn-rop-arm32-stripped-ret2libc-pop-r0-static.md) | verified | medium | 2026-11-09 |
| [BROP 盲打：无源码/二进制时逐字节探测 stop gadget 与 pop rdi，dump plt 定位 libc 拿 shell](binary-pwn-rop-brop-blind-stop-gadget-plt-dump-libc.md) | verified | high | 2026-11-13 |
| [COOP vfgadget 取 RWX 页：ATL::CComControl::CreateControlWindow 经 _stdcallthunk 的 VirtualAlloc(PAGE_EXECUTE_READWRITE) 分配 thunk](binary-pwn-rop-coop-vfgadget-atl-createcontrolwindow-rwx-thunk.md) | verified | medium | 2026-12-19 |
| [COOP 伪造面向对象编程绕过 CFI：伪造 vptr/vtable + 主循环 gadget (ML-ARG-G) 串联 vfgadget，不覆盖返回地址/不做 ROP/不迁栈](binary-pwn-rop-coop-cfi-bypass-fake-vtable-mainloop-gadget.md) | verified | medium | 2026-12-19 |
| [fini_array 循环复用任意写 + leave_ret 栈迁移：静态无符号二进制在退出链上布置 execve ROP](binary-pwn-fini-array-loop-leave-ret-pivot-rop.md) | verified | high | 2026-11-12 |
| [flag 文件名未知时不靠 shell：ROP 用 read 把路径写进 bss → open 目录 → getdents64 把 dentry 列表读到 bss → write 输出，纯 syscall 链列出目录](binary-pwn-rop-getdents64-directory-listing-unknown-flag-filename.md) | verified | medium | 2026-11-09 |
| [FULL RELRO 且无输出函数：借程序内指针搬运函数把 read@GOT 复制到 BSS，低位覆盖 read→write 泄露 libc 后 ret2libc](binary-pwn-rop-full-relro-bss-got-pointer-copy-low2-read-to-write-leak.md) | verified | high | 2026-11-13 |
| [Full RELRO 无输出栈题：magic gadget 加写 .bss 中的 stdout 指针合成 libc 输出函数泄露 libc（ret2csu + add [rbp-0x3d], ebx）](binary-pwn-rop-bss-stdout-pointer-magic-gadget-leak-orw.md) | verified | high | 2026-11-13 |
| [Hexagon DSP ROP：trap0 系统调用 gadget + 两级栈迁移读取 /flag](binary-pwn-rop-hexagon-dsp-trap0-two-stage-pivot.md) | verified | high | 2026-11-06 |
| [i386 堆节点 unlink 式双地址任意写：覆盖栈上保存的 ecx，借尾声 lea esp,[ecx-4] 栈迁到堆，retn 弹 one_gadget（两次任意读 leak libc/environ）](binary-pwn-rop-unlink-write-saved-ecx-lea-esp-pivot-heap-onegadget.md) | verified | medium | 2026-12-19 |
| [i386 静态程序 ret2mprotect：栈上布参调用 mprotect 把 bss 页改 RWX，再 read 写入 shellcode 跳转执行](binary-pwn-rop-i386-ret2mprotect-pop3-read-shellcode.md) | verified | high | 2026-12-13 |
| [i386 静态程序借「弹栈到 ecx + 跳 [ecx-4]」gadget 把栈迁移到 BSS 假栈帧，ret2mprotect(bss,0x1000,7) 后执行 shellcode](binary-pwn-rop-bss-fake-stack-frame-ecx-indirect-jump-mprotect-shellcode.md) | verified | medium | 2026-12-10 |
| [JOP 分发器 + 分发表链构造：无 ret 时以 add rbp,rbx; jmp [rbp-0x39] 为调度器，串联 xchg 类 gadget 凑 execve(59) syscall](binary-pwn-rop-jop-dispatcher-jumptable-xchg-syscall-execve.md) | verified | medium | 2026-12-11 |
| [Linux x64 __libc_csu_init 万能 Gadget 与错位解码隐藏 Gadget：pop6 段 + call [r12+rbx*8] 段调任意 1/2/3 参函数，pop rdi;ret 藏于 pop r15 字节内](binary-pwn-rop-x64-csu-hidden-pop-rdi-rsi-gadgets.md) | verified | high | 2026-12-15 |
| [Linux x64 gets 栈溢出 ret2csu 链的两个坑：目标 GOT 地址含 0x0a 被 gets 当换行截断 → 用 call [r12+rbx*8] 的 rbx 索引偏移绕开坏字节；call GOT 里的 printf 前还须 rax=0](binary-pwn-rop-ret2csu-x64-gets-0x0a-got-address-rbx-index-rax-zero-printf.md) | verified | medium | 2026-12-22 |
| [MIPS mipsrop 控制 $fp/$a2 跳栈上 shellcode：addiu $a2,$sp,0x58; jalr $fp 接 move $t9,$a2; jalr $a2](binary-pwn-rop-mips-fp-a2-gadget-stack-shellcode.md) | verified | high | 2026-11-12 |
| [MIPS ret2csu：__libc_csu_init 的 s0-s5 装载与 a0-a2 布置 gadget](binary-pwn-rop-mips-ret2csu-libc-csu-init.md) | verified | high | 2026-11-07 |
| [MIPS ret2libc：csu 式装载 gadget + move $t9,$s2 / move $a0,$s1 调用 gadget 调 puts(read@GOT) 泄 libc，返回 vuln 二次溢出 system("/bin/sh")](binary-pwn-rop-mips-ret2libc-csu-puts-got-two-stage.md) | verified | high | 2026-12-09 |
| [MIPS ROP 构造字符串到 .bss：sw 任意写、badchar XOR 解码与 fluff 寄存器交换](binary-pwn-rop-mips-bss-string-write-badchars-xor.md) | verified | high | 2026-11-07 |
| [MIPS uClibc 0.9.30 ret2libc 式 gadget 链：lw $ra,0x18($sp) 弹栈 → addiu $a1,$sp,0x18 取栈地址 → move $t9,$a1; jr $t9 跳到栈上 stub（无需泄露栈地址）](binary-pwn-rop-mips-uclibc-gadget-stack-address-a1-jump.md) | verified | high | 2026-12-18 |
| [MIPS 栈溢出：用 mipsrop.stackfinders 的 addiu $a1,$sp,imm; jr imm2($sp) 型 gadget 把 $a1 指向栈上 /bin/sh 并跳到栈槽中保存的 do_system](binary-pwn-rop-mips-stackfinder-a1-stack-arg-do-system.md) | verified | high | 2026-12-17 |
| [MIPS 栈迁移 + GOT 泄露：pivot 到可控堆缓冲区并计算 libpivot 中 ret2win 偏移](binary-pwn-rop-mips-pivot-got-libpivot-ret2win.md) | verified | high | 2026-11-07 |
| [MIPS32 ROP 基础：fp+4 返回地址定位、t9/ra 跳转与 s0-s7 参数 gadget（ret2win/split/callme）](binary-pwn-rop-mips32-stack-frame-gadget-args.md) | verified | high | 2026-11-07 |
| [MIPS32 小端无 getshell 栈溢出：用 uClibc scandir/scandir64 尾声弹栈 gadget 一次装载 $ra/$fp/$s0-$s7（补足不可控的 $s1），xor $t0 无零字节 NOP 滑板后落栈上 execve shellcode](binary-pwn-rop-mips-uclibc-scandir-epilogue-register-loader-xor-nop-sled-execve-shellcode.md) | verified | medium | 2026-12-22 |
| [MIPS32 栈上 shellcode 的 I/D cache 同步：ROP 调 sleep 后跳转，兼 qemu-user 下 system() fork 失败](binary-pwn-rop-mips32-shellcode-cache-coherence-sleep.md) | verified | high | 2026-11-07 |
| [netatalk CVE-2022-23121：AppleDouble 元数据 ADEID_FINDERI/RFORK 偏移未校验导致 mmap 相对写与栈泄露 → GOT 劫持 ROP 以 root 执行 afprun_bg](binary-pwn-rop-netatalk-cve-2022-23121-appledouble-metadata-oob-got-afprun.md) | verified | high | 2026-11-10 |
| [noret 题：用 jmp 结尾的 gadget 组 JOP 链，栈迁移到 BSS 后布置 read + execve 系统调用](binary-pwn-rop-noret-jop-chain-bss-pivot-read-execve.md) | verified | low | 2026-12-10 |
| [NX 且 gadget 不足时用 ROP 调 mprotect 再 jmp rsp 切换执行 shellcode](rop-mprotect-jmprsp-shellcode-transition.md) | draft | high | 2026-11-08 |
| [one_gadget 约束不满足时的环境布置：p64(0) 填栈、leave 迁 BSS、借返回值清 rax、万能 gadget 调 rsp](binary-pwn-rop-one-gadget-constraint-stack-register-setup.md) | verified | high | 2026-12-14 |
| [PIE 下借固定地址 vsyscall 入口当 gadget：0xffffffffff600000/400/800 仅入口可执行，vDSO 可中途进入但地址随机](binary-pwn-rop-vsyscall-fixed-entry-gadget-pie-bypass.md) | verified | medium | 2026-12-14 |
| [PowerPC 32-bit 大端间接调用劫持：写 40 字节偏移处的函数指针，用 addi r9,r31,0x1C + mr r3,r9 把 /bin/sh 喂给 system](binary-pwn-rop-powerpc32-indirect-call-hijack-register-arg.md) | verified | medium | 2026-11-09 |
| [printf arginfo 表一次调用升级为静态链接 ROP：借 _dl_scope_free_list 非空分支与 _dl_wait_lookup_done 间接调用接 xchg eax, esp; ret 栈迁移到 .bss 执行 execve](binary-pwn-rop-printf-arginfo-table-dl-scope-free-list-xchg-pivot-rop-execve.md) | verified | medium | 2026-12-19 |
| [ret2csu 写 /bin/sh 到 bss：libc 符号偏移正确但字符串偏移不一致时的栈溢出利用](binary-pwn-rop-ret2csu-bss-binsh-libc-offset-mismatch.md) | verified | high | 2026-11-05 |
| [ret2csu 的 call 目标来源选择：GOT 项被清零 / setvbuf 会把 rdx 改成 0xffffffff 时，改调 .init_array 的 frame_dummy 指针让 rdx 保持 0xdeadcafebabebeef](binary-pwn-rop-ret2csu-call-target-init-array-frame-dummy-rdx-preserve.md) | verified | high | 2026-12-17 |
| [ret2mprotect + ret2memcpy：32 位 NX 程序无 system 时把固定地址页改 RWX，用 memcpy 把栈上 shellcode 拷入后跳转](binary-pwn-rop-i386-ret2mprotect-memcpy-stack-shellcode.md) | verified | high | 2026-12-20 |
| [ROP 多函数顺序调用链：pop rdi; ret 与 pop rsi; pop rdx 型 gadget 逐组设参依次调用三个函数，32 位用 pop esi; pop edi; pop ebp; ret 吃掉栈参数保持栈平衡](binary-pwn-rop-x64-multicall-pop-rdi-pop-rsi-rdx-chain.md) | verified | high | 2026-12-18 |
| [ROP 调 mprotect 把 bss 改 RWX 再 read 写入 shellcode：无程序内 mprotect 时的 NX 绕过](binary-pwn-rop-mprotect-bss-rwx-read-shellcode.md) | verified | high | 2026-11-13 |
| [strncpy 溢出不能含 NUL 导致溢出区内放不了地址：返回槽填 add rsp,X;ret 抬高栈顶，越过受限区执行栈高处的 ROP 链](binary-pwn-rop-rsp-adjust-gadget-skip-null-constrained-overflow-region.md) | verified | medium | 2026-12-14 |
| [system("$0") 绕过 sh 关键字过滤：借 argv[0] 拉起 shell](binary-pwn-rop-system-dollar0-bypass-sh-filter.md) | verified | high | 2026-11-06 |
| [Thumb2 的 ldm.w gadget 是 ROP 工具盲区：ROPgadget 需 --align 2 才能检出，ropper/xrop 直接漏报](binary-pwn-rop-thumb2-ldm-gadget-tool-blindspot.md) | verified | high | 2026-11-11 |
| [Titan M Keymaster ImportKey 单字节越界写：DIGEST 参数整数只校验低字节，改写请求缓冲区指针撞 idle 栈返回地址，两段栈迁移 ROP 任意读泄露 StrongBox 密钥](binary-pwn-rop-titan-m-keymaster-importkey-digest-offset-oob-request-pointer-rop.md) | verified | high | 2026-11-14 |
| [任意地址读写劫持 net-snmp handler 回调指针（v8[3]）为 libc 的 pc 相对加载 gadget：两处数据槽写 system 与命令串地址，snmpget 触发 blx r3 执行 system(cmd)](binary-pwn-rop-arm32-snmp-handler-funcptr-hijack-pc-relative-gadget-system.md) | verified | medium | 2026-12-17 |
| [嵌入式 ARM32 栈溢出后无 NX 也执行不了栈上 shellcode：数据进 D-Cache、取指走 I-Cache，需 ROP 做 D-Cache→I-Cache 的复制/同步并分阶段载入网络 loader](binary-pwn-rop-arm32-dcache-icache-cache-copy-rop-network-loader.md) | verified | medium | 2026-12-20 |
| [无 libc 泄露 + seccomp 禁 execve：magic gadget（add [rbp-0x3d], ebx）配合 CSU 写 BSS 伪造参数，调用 fopen/fread/send 读 flag](binary-pwn-rop-magic-gadget-csu-bss-write-orw-no-libc-leak.md) | verified | high | 2026-11-06 |
| [无 libc 泄露的 seccomp ORW：单字节改写 alarm@GOT 指向 alarm+9 的 syscall，ret2csu 设 rdx 调 open/read/write](binary-pwn-rop-alarm-got-syscall-ret2csu-orw.md) | verified | medium | 2026-11-07 |
| [无 mprotect PLT 时的 NX 绕过：GOT 覆写已有函数为 mprotect 真址，ret2csu 三参改 bss 为 RWX，再覆写另一函数 GOT 为 bss 地址执行 shellcode](binary-pwn-rop-got-overwrite-mprotect-ret2csu-bss-shellcode.md) | verified | medium | 2026-12-17 |
| [无 pop rdx 的 ORW 第三参数：用 mov dl, imm; ret 设置 rdx 低字节](binary-pwn-rop-mov-dl-imm-set-rdx-lowbyte.md) | verified | high | 2026-11-06 |
| [无 system 的 i386 ROP 用 dlsym 现取地址：strncpy@plt 把程序内已有字符串片段拼成 'system' 与命令到已知可写地址，dlsym(0,'system') 返回值在 eax 后 jmp eax 调 system('halt')；链首 ret 0x1bb 先跳过运行期会被改写的栈区](binary-pwn-rop-i386-strncpy-build-string-dlsym-system-jmp-eax.md) | verified | high | 2026-12-21 |
| [无直接写 gadget 时的 XOR 寄存器间接赋值链：xor r11,r11 清零 + xor r11,r12 赋值 + xchg r11,r10 换址 + mov [r10], r11 写 .bss](binary-pwn-rop-x64-fluff-xor-register-assign-arbitrary-write.md) | verified | high | 2026-12-18 |
| [栈溢出 ROP：借 mov %rsp,%rdi + jmp *%r13 的自定义函数调用 system](binary-pwn-rop-mov-rsp-rdi-jmp-r13-system.md) | verified | high | 2026-11-05 |
| [纯 ROP 侧信道：strcmp 返回值直接当 syscall 号执行，rax=0 时触发 read 阻塞，按连接是否存活逐字符爆破内存中的 flag](binary-pwn-rop-strcmp-rax-syscall-read-block-side-channel.md) | verified | medium | 2026-12-13 |
| [缺 pop rdx 时的 ret2csu：借 __libc_csu_init 两段 gadget 调 write(1, GOT, n) 泄 libc 再二次溢出拿 shell](binary-pwn-rop-ret2csu-write-got-leak-ret2libc.md) | verified | high | 2026-11-12 |
| [输入坏字符过滤下的 ROP：把 /bin/sh 逐字节 XOR 2 后写入 .bss，再用 xor byte ptr [r10], r12b / xor [r15], r14b gadget 原地解密后调 system](binary-pwn-rop-x64-badchars-xor-encode-bss-inplace-decode.md) | verified | high | 2026-12-18 |
| [间接调用点只有 ecx 持有堆指针：xchg eax,ecx; call [eax] 接 xchg eax,esp 两步栈迁移到堆执行 ROP](binary-pwn-rop-two-stage-xchg-heap-stack-pivot.md) | verified | medium | 2026-12-14 |
| [静态链接无 PIE 栈溢出：用二进制内置 system 与 /bin/sh 直接 ROP](binary-pwn-rop-static-link-ret2system-sh.md) | verified | high | 2026-11-05 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
