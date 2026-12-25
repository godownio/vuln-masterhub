# 栈利用

## 这层是什么

栈溢出、ROP、ret2libc、SROP。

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
| [/proc/self/mem 一字节改 text：把 sys_exit 号 0x3C 改成 0 变 sys_read，延长执行流打 ROP](binary-pwn-proc-self-mem-text-syscall-number-patch-rop.md) | verified | high | 2026-12-12 |
| [0x10 溢出 + 未截断 printf 泄漏 saved rbp：leave;ret 迁回栈缓冲区分段 ROP，seccomp ORW 读 flag](binary-pwn-stack-0x10-overflow-printf-rbp-leak-leave-ret-orw.md) | verified | high | 2026-11-09 |
| [0x10 短溢出 + printf("%p") 直泄栈缓冲地址：leave;ret 迁回栈先调 secret 泄 puts 再重启 main，读出新栈地址二轮迁移打 ret2libc](binary-pwn-stack-short-overflow-pivot-stack-printf-bufaddr-secret-leak-ret2libc.md) | verified | medium | 2026-12-13 |
| [0x10 短溢出 + 两轮 read 接力调整 rsp 迁 BSS：ret2libc 泄 libc 接 one_gadget，或 seccomp 下分两段 ORW](binary-pwn-stack-0x10-two-round-read-relay-bss-pivot.md) | verified | high | 2026-11-13 |
| [0x10 短溢出经 BSS 栈迁移串联三段 SROP ORW：区分 syscall 包装器与裸 syscall 指令的传参布局](binary-pwn-stack-short-overflow-bss-pivot-3stage-srop-orw-syscall-wrapper.md) | verified | high | 2026-11-12 |
| [10 字节任意文件写改写 /proc/self/mem：覆写非 PIE text 注入 syscall 读取 stub，二段 ROP 拿 shell](binary-pwn-proc-self-mem-text-stub-injection-staged-rop.md) | verified | high | 2026-12-14 |
| [2 字节稀疏写栈溢出：改写 max_units/write_index 维持循环并两阶段 ret2libc](binary-pwn-stack-sparse-word-write-struct-field-rewrite-ret2libc.md) | verified | high | 2026-11-05 |
| [32 位 0x40 短 read 溢出且 main 只跑一次：两次 leave;ret 经 read@plt 把 ROP 写到 buf1/buf2，puts(puts@got) 泄 libc、pop ebx 栈平衡后 system("/bin/sh")](binary-pwn-stack-i386-two-stage-leave-ret-bss-pivot-puts-leak.md) | verified | high | 2026-12-17 |
| [32 位 gets 栈溢出 ret2win：0x14+4 字节填充覆盖 EIP 直跳 system("/bin/sh") 后门](binary-pwn-stack-32bit-gets-ret2win-backdoor.md) | verified | high | 2026-11-11 |
| [32 位 Partial RELRO 伪造 reloc_arg 与动态符号结构 ret2dlresolve](binary-pwn-stack-ret2dlresolve-partial-relro-32-fake-reloc.md) | verified | high | 2026-11-05 |
| [32 位 PIE 无限堆分配占位 + TLS 栈溢出覆写 SSL 结构体函数指针](binary-pwn-stack-tls-ssl-struct-overwrite-32bit-pie-heap-spray.md) | verified | medium | 2026-11-06 |
| [32 位 ret2libc GOT 三连泄露：puts@plt 泄 puts/gets/setvbuf、按低 12 位定 libc 版本、返回 main 二次溢出 system('/bin/sh')](binary-pwn-stack-ret2libc-32bit-got-leak-libc-version-second-stage.md) | verified | high | 2026-11-09 |
| [32 位 ret2shellcode：借程序自身 strncpy 把 payload 搬进 RWX .bss，再 ret 到 buf2 执行](binary-pwn-stack-ret2shellcode-rwx-bss-strncpy-self-copy.md) | verified | high | 2026-11-16 |
| [32 位 ret2syscall：用 pop 链布置 execve 系统调用](binary-pwn-stack-ret2syscall-32bit.md) | verified | high | 2026-11-05 |
| [32 位 ret2vdso：无 libc 无 gadget 栈溢出时爆破 vDSO 基址（1/256）并用 write 泄出 vDSO，调 __kernel_rt_sigreturn 走 SROP execve](binary-pwn-stack-ret2vdso-vdso-brute-leak-srop-rt-sigreturn.md) | verified | high | 2026-12-16 |
| [32 位 SROP：read 返回值置 eax=0x77，伪造 sigreturn frame 执行 execve("/bin/sh")](binary-pwn-stack-32bit-srop-read-return-sigreturn.md) | verified | medium | 2026-11-06 |
| [32 位受限字符栈溢出 + 堆喷 + pop ebp;cld;leave;ret 栈迁移：仅用 0x30/0x31/0x0a 字节构造 ROP 绕过 ASLR](binary-pwn-stack-restricted-char-overflow-heap-spray-pivot-32bit.md) | verified | medium | 2026-11-06 |
| [32 位栈溢出 ret2shellcode：全局 name 缓冲区写入 shellcode，溢栈覆盖返回地址跳回 name](binary-pwn-stack-i386-name-buffer-shellcode-overflow-return.md) | verified | high | 2026-12-18 |
| [32 位栈溢出链：read 满 0x40 不补 NUL 经 fprintf("Hello %s") 泄栈指针与 setbuf+21，atoi 负数过 signed 上限检查触发超大 read，回填被覆盖的 v5=&a1 后 ret2system](binary-pwn-stack-atoi-negative-length-fprintf-nonul-leak-restore-pointer-ret2system.md) | verified | high | 2026-12-16 |
| [32 位静态链接无 system 无 /bin/sh：ret2syscall 前用 mov dword ptr [eax], edx 把 /bin/sh 写进 .bss 再 int 0x80](binary-pwn-stack-ret2syscall-32bit-mov-write-bss-binsh.md) | verified | high | 2026-12-18 |
| [5 字节短 shellcode：rbx 已持有近处指针时用 sub bl, imm8 调整低字节后 jmp rbx](binary-pwn-stack-short-shellcode-sub-bl-jmp-rbx.md) | verified | medium | 2026-12-13 |
| [64 位 Partial RELRO 伪造 link_map 实施 ret2dlresolve](binary-pwn-stack-ret2dlresolve-partial-relro-64-fake-linkmap.md) | verified | medium | 2026-11-05 |
| [64 位 Partial RELRO 伪造 reloc_arg 与 Elf64_Sym/Rela 结构 ret2dlresolve](binary-pwn-stack-ret2dlresolve-partial-relro-64-fake-reloc.md) | verified | high | 2026-11-05 |
| [64 位 ret2syscall：静态链接无 /bin/sh 时先 read 写入 BSS 再 execve](binary-pwn-stack-ret2syscall-64bit-bss-binsh-execve.md) | verified | high | 2026-11-06 |
| [64 位 strcpy 栈溢出因 NUL 截断只能覆盖低 4 字节 RIP：借同段 call rsp gadget 跳 shellcode](binary-pwn-stack-strcpy-nul-truncated-partial-rip-call-rsp.md) | verified | high | 2026-11-12 |
| [64 位受控 heap_backup 指针 + memcpy 写栈：environ 泄露、空字节整形 ROP 与 seccomp ORW](binary-pwn-stack-controlled-pointer-memcpy-environ-orw.md) | verified | medium | 2026-11-06 |
| [64 位字符串拷贝溢出改写相邻 heap_backup 指针：两阶段任意 8 字节写覆写 free_hook 为 system](binary-pwn-stack-string-overflow-adjacent-heap-backup-freehook.md) | verified | medium | 2026-11-06 |
| [abs(INT_MIN) 负数取模绕过长度检查：0x30 栈缓冲区被 read 到 0xe0 字节](binary-pwn-stack-abs-intmin-negative-remainder-stack-overflow.md) | verified | medium | 2026-11-06 |
| [accept 循环网络服务的组合栈溢出：DEBUG 分支格式串泄露 PIE、POST 分支 memcpy 溢出后 ROP dup2(连接 fd,0/1)+execve 才能拿到交互 shell](binary-pwn-stack-tcp-service-fmtstr-pie-rop-dup2-shell.md) | verified | high | 2026-12-12 |
| [alloca 大小按 32 位回绕计算：buf[2]=0xffffffff 时 v8=buf[2]+0x20 得 0x1f、仅分配 0x30 字节，read 长度仍为 0xffffffff 导致栈溢出 ROP 泄 libc 后 system](binary-pwn-stack-alloca-int-wrap-huge-read-stack-overflow-rop.md) | verified | high | 2026-12-19 |
| [ARM32 栈溢出 ret2win：0x24 填充覆盖保存的 LR，直跳后门函数 getshell/读 flag](binary-pwn-stack-arm32-ret2win-backdoor-qemu.md) | verified | high | 2026-11-12 |
| [ARM32 栈溢出：snprintf 返回值当 write 长度越界读泄漏 canary（read 填满 0x14 缓冲不补 NUL），回填 canary 后经 pop {r4..r10,pc} + pop {r3,pc} + mov r0,r7; blx r3 组合 gadget 调 system](binary-pwn-stack-arm32-snprintf-write-length-canary-leak-composed-gadget-system.md) | verified | medium | 2026-12-18 |
| [ARM32 栈迁移：read 缓冲区与函数尾声 SP 同源 r11，两跳 pop {r11, pc} 把假栈帧写进 BSS 并执行 shellcode](binary-pwn-stack-arm32-r11-read-bss-pivot-shellcode.md) | verified | medium | 2026-12-10 |
| [ARM32 静态程序栈 canary：`%N$p` 按栈偏移泄 canary 后 fgets 溢出，`pop {r0, pc}` 设参直接调用 system 后门](binary-pwn-stack-arm32-fmt-canary-leak-pop-r0-ret2win-qemu.md) | verified | medium | 2026-12-13 |
| [ASCII→Unicode 转换（每字节后插 0x00）约束下的 shellcode 指令集与对齐：0x00XX00XX 返回地址、单字节 opcode 清单、04 00 伪 NOP 与双落点安全字节对](binary-pwn-stack-unicode-null-interleaved-shellcode-opcode-set-alignment.md) | verified | medium | 2026-12-21 |
| [C++ 异常展开伪造调用帧：把返回地址改成 catch landing pad 跳过 canary 校验并 ROP](binary-pwn-stack-cpp-exception-unwind-landing-pad-canary-bypass.md) | verified | high | 2026-11-08 |
| [C++ 栈上容器 push 超容量越界：edit 只用对象内「容量」字段做边界，覆写容量后获得 32 位粒度栈读写，泄 libc 后按槽写 ROP](binary-pwn-stack-cpp-stack-vector-capacity-overwrite-32bit-word-write-rop.md) | verified | medium | 2026-11-08 |
| [Canary 低字节 NUL 覆盖泄露：溢出 1 字节让 puts/%s 带出剩余 7 字节，左移 8 位还原后二次溢出 ROP](binary-pwn-stack-canary-lowbyte-nul-overwrite-string-leak.md) | verified | high | 2026-11-06 |
| [CHOP 异常利用：改写返回地址进 __cxa_call_unexpected try 块，借 .eh_frame CFI 从栈恢复 r12 指向后门再由 __terminate 调用](binary-pwn-stack-chop-cxa-call-unexpected-golden-gadget.md) | verified | high | 2026-11-13 |
| [cJSON 转义注入任意字节实现栈溢出与返回地址部分覆盖](binary-pwn-stack-cjson-unicode-byte-injection-partial-overwrite.md) | verified | high | 2026-11-05 |
| [cJSON_Minify 未闭合块注释越过 NUL 继续扫描：相邻栈内存被拷回输入缓冲区后定长回显泄露](binary-pwn-stack-cjson-minify-unclosed-comment-oob-read-backcopy-leak.md) | verified | high | 2026-12-12 |
| [close(1) 关闭 stdout 的盲态栈溢出：write(fd2,got) 泄露 libc 后 system("/bin/sh") 再 exec 1>&0 恢复输出](binary-pwn-stack-close-stdout-blind-ret2libc-fd-restore.md) | verified | high | 2026-11-08 |
| [CVE-2010-3333 MSO.DLL pFragments RTF 栈溢出：回溯复制长度来源、借大写字母清零绕过校验后 jmp esp 执行 shellcode](binary-pwn-stack-cve-2010-3333-mso-pfragments-rtf-overflow.md) | verified | medium | 2026-11-18 |
| [CVE-2010-3333 变体利用布局：qmemcpy 长度直取 RTF 数据低 16 位，eax=0 让 je 直达 epilogue，retn 0x14 后接 jmp esp；另附 SEH 覆盖路线](binary-pwn-stack-cve-2010-3333-qmemcpy-length-retn14-seh-variant.md) | verified | medium | 2026-12-14 |
| [CVE-2012-0158（MS12-027）MSCOMCTL.OCX CObj::Load 栈溢出：Excel ListView/Cobj 记录构造 + jmp esp + shellcode](binary-pwn-stack-cve-2012-0158-mscomctl-cobj-load-listview-overflow.md) | verified | high | 2026-11-17 |
| [D-Link DCS-960L ipfind UDP 服务的 FIVI 协议 Base64 解码栈溢出：mipseb ROP 写 net_get_dns 函数指针跳栈上 shellcode](binary-pwn-stack-ipfind-dcs960l-fivi-base64-mipseb-ret2shellcode.md) | verified | medium | 2026-11-14 |
| [DIR-505 my_cgi.cgi CONTENT_LENGTH 解析栈溢出：mipseb ROP 调 system 执行命令](binary-pwn-stack-dir505-my-cgi-content-length-overflow-mipseb-rop.md) | verified | high | 2026-11-06 |
| [DIR-815 hedwig.cgi Cookie uid 栈溢出：MIPS ROP 绕过 system 空字节执行命令](binary-pwn-stack-mips-hedwig-cgi-uid-rop.md) | verified | high | 2026-11-06 |
| [DIR-815 hedwig.cgi 第二处 sprintf Cookie uid 栈溢出：image_sign/haystack/REQUEST_URI 门槛与延迟槽 gadget 链 ret2system(/bin/sh)（偏移 1009）](dir815-hedwig-cookie-uid-second-sprintf-delay-slot-rop.md) | verified | high | 2026-12-09 |
| [DIR-815 hedwig.cgi 第二处 sprintf 溢出：POST 体须含 uid= 且 /var/tmp 存在，偏移 1009 的 MIPS ROP getshell](binary-pwn-stack-dir815-hedwig-second-sprintf-post-uid-vartmp-rop.md) | verified | high | 2026-11-22 |
| [Easy File Sharing Web Server 超长路径栈溢出覆盖 SEH：nSEH 短跳 0x14 + pop pop ret + NOP sled 执行 WinExec shellcode](binary-pwn-stack-win32-easy-file-sharing-seh-pop-pop-ret-jmp-nseh.md) | verified | medium | 2026-12-14 |
| [firmAE 仿真复现 DIR-815 hedwig.cgi Cookie uid 栈溢出：gdbserver follow-fork 跟子进程、cyclic 定位偏移 1009，0x158c8 的 jalr 延迟槽 addiu 修正 system-1 后 0x159cc 传栈上 telnetd 命令](dir815-hedwig-firmae-gdbserver-delay-slot-telnetd-rop.md) | verified | high | 2026-12-10 |
| [fork 共享 PIE 基址逐页爆破：p16 部分覆盖返回地址低 2 字节，16 次尝试命中后门所在页](binary-pwn-stack-pie-page-bruteforce-fork-partial-overwrite.md) | verified | high | 2026-11-12 |
| [fork 子进程共享 canary：逐字节爆破栈保护值绕过栈溢出](binary-pwn-stack-fork-canary-bytewise-bruteforce.md) | verified | high | 2026-11-06 |
| [fork 循环服务 + base64 解码到 0x101 字节栈缓冲后 printf("Result is:%s")：溢出 0x102 盖掉 canary 低字节 0x00 让 %s 带出其余 3 字节（前补 \x00 还原），再溢出 0x151 直读到 __libc_start_main 返回地址泄 libc（-0x18637），带 canary 覆盖返回地址为 one_gadget（+0x3ac69）](binary-pwn-stack-i386-fork-base64-printf-s-canary-nul-overread-libc-onegadget.md) | verified | medium | 2026-12-22 |
| [Free WMA MP3 Converter 1.8 解析 wav 音频数据栈溢出：sub_4B0FF4 无长度校验逐字节循环拷贝，偏移 4112 覆盖 EIP 后 jmp esp (0x45CD1A) + shellcode](binary-pwn-stack-free-wma-mp3-converter-wav-sub-4b0ff4-jmp-esp-shellcode.md) | verified | high | 2026-11-17 |
| [FreeFloat FTP 1.0（Windows XP）MKD 命令栈溢出：1000 字节 A 崩溃定位 EIP 偏移 247，msvcrt.dll jmp esp（0x77c21025）+ NOP 滑板 + msfvenom bind shell 避坏字符 \x00\x0a\x0d](binary-pwn-stack-freefloat-ftp-mkd-eip-jmp-esp-bindshell.md) | verified | high | 2026-12-21 |
| [gets 溢出覆盖数字结构体的指针字段转任意地址写：改 free@got 为 main 重入、借 stderr 全局指针泄 libc，再把 atoi@got 写成 system](binary-pwn-stack-gets-pointer-field-arbitrary-write-got-hijack.md) | verified | medium | 2026-12-16 |
| [Go gRPC 服务端的 pwn：用 pbtk 从二进制还原 .proto 重建客户端，再打 base64 解码缺少长度校验的固定栈缓冲区，ROP ORW 把 flag 写到连接 fd](binary-pwn-stack-grpc-go-protobuf-extract-base64-fixed-buffer-orw.md) | verified | medium | 2026-11-09 |
| [Go 二进制栈溢出与 ROP：栈帧偏移探测、defer 干扰与 syscall gadget 链](binary-pwn-stack-go-stack-overflow-rop.md) | verified | medium | 2026-11-06 |
| [gostack：Go 栈溢出保留 convT 字符串指针的 read+execve ROP](binary-pwn-stack-go-gostack-convt-pointer-rop.md) | verified | medium | 2026-11-06 |
| [Hexagon 小栈溢出免栈迁移：控制保存的 FP 让 libc system 内部从 [fp-0x10] 取命令指针，返回地址跳 system 中段直接执行 /bin/sh -c /bin/sh（类 one-gadget）](binary-pwn-stack-hexagon-system-fp-alias-onegadget.md) | verified | medium | 2026-12-12 |
| [Hexagon 架构栈溢出（qemu-hexagon 无 ASLR）：改写 FP 触发 dealloc_return 栈迁移，用 r0=memw(fp-8) gadget 给 system 传参](binary-pwn-stack-hexagon-qemu-fp-pivot-dealloc-return.md) | verified | medium | 2026-11-08 |
| [HTTP 头解析循环不终止：重复字段名让写入指针持续后移、绕过单次 127 字节上限，bss 溢出覆盖 FILE* fd 指针与随机数校验变量](binary-pwn-stack-http-header-dup-field-loop-bss-overflow-file-flags.md) | verified | high | 2026-12-19 |
| [i386 栈溢出 ret2text：用 gets@plt 把文件路径写入 .bss 全局串后接程序自带 exec_string 读 flag；或按魔数参数校验顺序调用 add_home/add_flag 拼路径](binary-pwn-stack-ret2text-gets-bss-exec-string-magic-check-helper-call.md) | verified | medium | 2026-12-22 |
| [i386 栈题两漏洞串 ROP：fprintf("%s") 未终止缓冲泄漏栈/libc 地址；有符号比较 int(nbytes)>63 用 -1 绕过得到 0xFFFFFFFF 读入，再用可覆盖的 [ebp-8]→ecx 借尾声 lea esp,[ecx-4] 栈迁移调 system(/bin/sh)](binary-pwn-stack-i386-signed-length-bypass-uninit-leak-ecx-stack-pivot-rop.md) | verified | medium | 2026-12-16 |
| [IoT httpd 多阶段链：自定义 S-box AES 登录绕过 + 负索引泄露 + YCB2025 标记触发栈溢出 ORW](binary-pwn-stack-iot-httpd-custom-aes-negative-index-marker-overflow-orw.md) | verified | medium | 2026-11-06 |
| [Ivanti Connect Secure CVE-2025-0282：clientCapabilities 栈溢出覆盖 this 指针劫持虚表调用 ROP](binary-pwn-stack-ivanti-cve-2025-0282-clientcapabilities-vtable-rop.md) | verified | medium | 2026-11-06 |
| [LearnX 控件 LoadWaveFile 栈溢出：sprintf(&v39, "%s%s", &String, a2) 写穿 0x114 栈缓冲，XP/IE8 无 DEP 用 heaplib 堆喷 0x0c0c0c0c 滑行 shellcode](binary-pwn-stack-learnx-loadwavefile-sprintf-stack-overflow-heapspray.md) | verified | high | 2026-12-18 |
| [LearnX 控件 SaveMp3 的 sprintf 栈溢出：页面输入直接写进 0x240+ 字节栈缓冲，512 个 A 即可触发](binary-pwn-stack-learnx-savemp3-sprintf-stack-overflow.md) | verified | medium | 2026-12-18 |
| [ls as a service（laas）命令注入：gets 输入经 run_cmd 拼进 system("ls %s")，无长度限制时用 && cat flag.txt 追加命令（strchr 只过滤 /，不影响）](binary-pwn-stack-laas-ls-command-injection-andand-cat-flag.md) | verified | medium | 2026-12-17 |
| [memcmp 定长比较长度超出字符串常量：含内嵌 NUL 的期望值可用可含 NUL 的输入构造，过校验触发后门](binary-pwn-stack-memcmp-length-exceeds-literal-nullbyte-backdoor.md) | verified | high | 2026-12-14 |
| [minihttpd POST /setmode 值拷贝栈溢出：recv 二阶段写 BSS + 调内置 getflag 读 /flag](binary-pwn-stack-minihttpd-setmode-overflow-ret2getflag.md) | verified | medium | 2026-11-06 |
| [miniupnpd CVE-2013-0230 路由器 UPnP 栈溢出（MIPS 大端）：SOAPAction 头超长 memcpy 覆盖 ra（偏移 2076），mipsrop 取 libc gadget 组 ROP 链 + sleep 清 I/D cache 后落栈上反弹 shell shellcode](binary-pwn-stack-miniupnpd-cve-2013-0230-soapaction-mipseb-rop-shellcode.md) | verified | medium | 2026-12-21 |
| [MIPS SROP：sigreturn(v0=4119) 栈迁移到 .bss + execve 两阶段利用](binary-pwn-stack-mips-srop-sigreturn-bss-execve.md) | verified | high | 2026-11-07 |
| [MIPS 栈地址泄露 + 长度变量篡改扩大 read：ret2shellcode 在栈上执行 execve](binary-pwn-stack-mips-stack-leak-length-tamper-ret2shellcode.md) | verified | medium | 2026-11-12 |
| [MIPS 栈溢出 ret2text 到现成 system("/bin/sh") 函数：直接跳因 $t9/$gp PIC 约定崩溃，改用 lw $t9, arg_0($sp); jalr $t9 gadget 设 $t9；qemu-user 无 maps 用 GOT 泄 libc 基址，strcpy 尾部 NUL 做 3 字节 partial overwrite](binary-pwn-stack-mips-ret2text-t9-gp-gadget-got-libc-base.md) | verified | medium | 2026-12-22 |
| [mprotect 将 bss 页改为 RWX 后的 ret2shellcode：短 shellcode 写入全局缓冲区再覆盖返回地址](binary-pwn-stack-ret2shellcode-mprotect-bss-rwx-page.md) | verified | high | 2026-11-06 |
| [MS09-032（CVE-2008-0015）msvidctl.dll 把 SafeArray 数据指针误写成栈地址 &buff：ReadFile 写入畸形 MPEG-2 数据覆盖 SEH，配合 0x0C0C0C0C 堆喷射执行 shellcode](binary-pwn-stack-cve-2008-0015-msvidctl-andbuff-readfile-seh-heapspray.md) | verified | high | 2026-12-15 |
| [MS12-027 未编号漏洞：MSCOMCTL.OCX LoadMFCPropertySet 对 MultiByteStr 属性 0x148 栈缓冲越界复制](binary-pwn-stack-mscomctl-loadmfcpropertyset-multibytestr-overflow.md) | verified | medium | 2026-11-17 |
| [NIK Router CGI 组合链：凭据解密 + snprintf 目录截断读 rootkey + 共享内存字符逃逸 + ARM 栈溢出 ROP](binary-pwn-stack-nik-router-cgi-shm-negative-len-arm-rop.md) | verified | high | 2026-11-06 |
| [No RELRO ret2dlresolve 堆路线：堆溢出任意地址写改 .dynstr 与 .dynamic，free 解析为 system 无栈溢出 getshell](binary-pwn-stack-ret2dlresolve-heap-arbitrary-write-dystrtab.md) | verified | high | 2026-11-14 |
| [No RELRO 改写 .dynamic 的 DT_STRTAB 实施 ret2dlresolve](binary-pwn-stack-ret2dlresolve-no-relro-dystrtab.md) | verified | high | 2026-11-05 |
| [PDFResurrect 0.15 (CVE-2019-14267) startxref 反向扫描致 fread 栈溢出：ROP 用 sub rax,1 清零后接 one_gadget 拿 shell](binary-pwn-stack-pdfresurrect-cve-2019-14267-startxref-overflow-onegadget-rce.md) | verified | high | 2026-12-13 |
| [PHP 扩展 lverifier.so 用户名栈溢出：固定 800 拷贝 + SHORT_USERNAME_LEN 16 位截断，写入 root docroot 的 PHP WebShell](binary-pwn-stack-php-extension-lverifier-username-overflow-root-webshell.md) | verified | medium | 2026-11-08 |
| [PIE partial write 绕过：覆盖返回地址低 2 字节跳同页后门，第 4 个 nibble 未知按 1/16 概率重连爆破](binary-pwn-stack-pie-partial-overwrite-low2-bytes-1-in-16-brute.md) | verified | high | 2026-11-13 |
| [PIE 下 strncpy 多拷 1 字节覆盖栈上函数指针最低字节：0x1F 字节拷进 0x1E 的 dest 越界到 v3，把 two 的低字节改成 0xD8 跳到同页后门函数](binary-pwn-stack-pie-strncpy-offbyone-function-pointer-lowbyte.md) | verified | medium | 2026-12-17 |
| [PIE 基址泄露：puts 越界打印栈上 __libc_csu_init 返回地址并读 6 字节还原 elf.address](binary-pwn-stack-pie-base-leak-csu-init-return-address.md) | verified | high | 2026-11-08 |
| [PowerPC64 栈溢出：memcpy 覆盖保存的 LR（偏移 152 = 0xf0+0x10-0x68）跳 bss 上 execve shellcode，前导 \x00 截断 strlen 绕过 XOR 0xcb](binary-pwn-stack-powerpc64-le-lr-overwrite-bss-shellcode-xor-nul-truncation.md) | verified | high | 2026-12-16 |
| [printf("%p") 泄露栈缓冲地址 + NX 关闭的 i386 程序 ret2shellcode：gets 溢出返回地址填 泄露地址+0x12A+8，紧跟 shellcode 直接执行](binary-pwn-stack-printf-p-leak-stack-buffer-ret2shellcode.md) | verified | high | 2026-12-17 |
| [protobuf 登录字段反复 strcpy 进同一栈帧：借 NUL 终止符倒序逐 8 字节伪造完整 ROP，登录成功返回时 read 写 BSS 后 execve](binary-pwn-stack-strcpy-nul-bytewise-backward-rop-protobuf-login.md) | verified | high | 2026-11-14 |
| [puts 泄露 libc 地址的截断收尾：recvuntil 换行后按 address+len(data) 多次续读凑 8 字节，把 puts 补在 \x00 处的 0x0a 换回 0x00 再 u64](binary-pwn-stack-puts-leak-null-truncation-newline-replace-multi-recv.md) | verified | medium | 2026-12-19 |
| [read 循环只认返回值 0/-1：让 read 写到不可写地址返回 -1(EFAULT) 结束循环而不 shutdown stdin，保留第二轮输入做泄露 + ret2one_gadget](binary-pwn-stack-read-efault-unwritable-buffer-exit-loop-two-stage-leak-rop.md) | verified | high | 2026-12-19 |
| [read 无 NUL 的跨缓冲区复制栈溢出：越界写改写循环变量延续拷贝，puts 指针泄露 libc 后 one_gadget](binary-pwn-stack-read-no-nul-cross-buffer-copy-overflow-onegadget.md) | verified | medium | 2026-12-12 |
| [ret2dl-resolve：伪造 rela/dynsym/dynstr 假链让动态链接器把 system 解析进 GOT，x64 需先清 link_map+0x1c8 绕过 VERSYM](binary-pwn-stack-ret2dlresolve-fake-rela-dynsym-dynstr-versym-bypass.md) | verified | high | 2026-12-14 |
| [ret2dlresolve 不泄露 libc 基址执行任意 libc gadget/one_gadget：st_other 非 0 走 l_addr+st_value 分支，以已解析 GOT 槽当假 link_map（32/64 位）](binary-pwn-stack-ret2dlresolve-st-other-libc-gadget-onegadget.md) | verified | medium | 2026-12-15 |
| [ret2gets 泄露 libc：gets 返回后 rdi 残留 _IO_stdfile_0_lock，覆盖 cnt 绕过 NUL 截断由 puts 打印 owner 中的 TLS 指针](binary-pwn-stack-ret2gets-stdfile-lock-tls-leak.md) | verified | high | 2026-11-08 |
| [ret2hellor：无 pop rdi 时借 deregister_tm_clones + mov rdi,rax;call puts 泄露 libc，并用 BSS 多段迁移构造 ORW/system 链](binary-pwn-stack-ret2hellor-deregister-tm-clones-bss-migration.md) | verified | medium | 2026-11-06 |
| [ret2libc 无 /bin/sh 字符串：先用 gets@plt 写入 bss 再 system@plt 两阶段链](binary-pwn-stack-ret2libc-no-binsh-gets-bss-two-stage.md) | verified | high | 2026-11-06 |
| [ret2libc 绕过 NX](ret2libc.md) | draft | high | 2026-11-04 |
| [ret2reg：溢出返回时 eax 指向可控缓冲区，EIP 改为 call eax 执行栈上 shellcode](binary-pwn-stack-ret2reg-call-eax-stack-shellcode.md) | verified | high | 2026-11-13 |
| [ret2text：栈溢出跳后门函数及 win+1 栈对齐修正](binary-pwn-stack-ret2text-win-plus-one-align.md) | verified | medium | 2026-11-05 |
| [robust_list offset 可控：线程退出把任意地址写成 FUTEX_OWNER_DIED，放大 BSS 长度字段后泄露 canary/libc](binary-pwn-stack-robust-list-offset-futex-owner-died-arbitrary-write.md) | verified | high | 2026-11-06 |
| [RouterOS SMB CVE-2018-7445 完整 RCE 链：NetBIOS 名字解析栈溢出 → 98 字节覆盖 EIP → ROP mprotect 把固定基址堆标为 RWX，跨请求残留的堆 shellcode 跳到硬编码地址得反向 shell](binary-pwn-stack-routeros-smb-cve-2018-7445-mprotect-heap-shellcode.md) | verified | high | 2026-12-17 |
| [RouterOS SMB NetBIOS 名字解析未授权栈溢出：64 字节覆盖 EIP，借固定地址 vdso 的 int 0x80 走 ret2syscall](binary-pwn-stack-mikrotik-routeros-smb-netbios-cve-2018-7445-vdso-ret2syscall.md) | verified | high | 2026-11-08 |
| [scanf 下标的 32 位有符号缩放无边界检查：输入 -14 使 4*v4+0x6010a0 落到 .data 全局 a，写 0 满足 if(!a) 直接打印 flag](binary-pwn-stack-scanf-negative-index-global-data-zero-flag.md) | verified | high | 2026-12-19 |
| [seccomp ORW 下的自定义 RBP 栈帧校验绕过与栈迁移](binary-pwn-stack-fake-rbp-check-seccomp-orw.md) | verified | high | 2026-11-05 |
| [seccomp 禁 open/execve 时的 64 位 SROP 链：mprotect 改 bss 为 RWX 后执行 openat ORW shellcode](binary-pwn-stack-srop-mprotect-openat-shellcode-seccomp.md) | verified | medium | 2026-11-07 |
| [SIGSEGV + sigaltstack 的 ucontext 劫持：伪造 rt_sigreturn 帧调用 system](binary-pwn-stack-sigaltstack-ucontext-sigreturn-hijack.md) | verified | high | 2026-11-05 |
| [snprintf 返回值当 read 长度：格式化截断后仍按“应写长度”读入导致栈溢出](binary-pwn-stack-snprintf-return-length-read-overflow.md) | verified | high | 2026-11-05 |
| [SSP Leak：溢出改写栈上 argv[0] 指针，借 __stack_chk_fail→__fortify_fail 打印实现任意地址读](binary-pwn-stack-ssp-leak-argv0-arbitrary-read.md) | verified | high | 2026-11-13 |
| [stb_image PIC 噪声数组越界写相邻栈变量：构造 PIC 像素把 privilege 改成 0x1337](binary-pwn-stack-stb-image-pic-noise-offbyone-adjacent-variable.md) | verified | high | 2026-11-07 |
| [stdout 全缓冲导致 libc 泄露刷不出：ROP 把 rdi 指向 stdout 调 fgetc@plt，经 __uflow→_IO_switch_to_get_mode→_IO_OVERFLOW→_IO_do_write 触发 write(1, buffer)](binary-pwn-stack-stdout-full-buffer-fgetc-overflow-flush.md) | verified | high | 2026-12-10 |
| [strcmp 空字节截断绕过登录 + 覆盖局部指针回填堆地址的 ret2backdoor](binary-pwn-stack-strcmp-nullbyte-local-ptr-backfill-ret2text.md) | verified | high | 2026-11-05 |
| [strcpy 在输入串 strlen 处追加提示语越界写入相邻密码缓冲区，puts 越过被破坏的 NUL 泄露栈上密码](binary-pwn-stack-strcpy-append-at-strlen-adjacent-secret-puts-leak.md) | verified | high | 2026-12-13 |
| [strcpy 栈溢出 argv 载荷不能含空字节：null-free ROP 调 read(0,buf,n) 从 stdin 读入 execve shellcode 再跳转](binary-pwn-stack-strcpy-nul-free-read-second-stage-shellcode-rop.md) | verified | medium | 2026-12-20 |
| [strncmp 用 strlen(NUL 截断) 作比较长度绕过随机数校验，返回 buf[7]=0xff 经 char 转负放大 read 长度溢出 231 缓冲区 ret2libc](binary-pwn-stack-strncmp-nullbypass-buf7-length-read-overflow-ret2libc.md) | verified | high | 2026-11-13 |
| [SUID 二进制 strcpy 栈溢出 ret2shellcode：无 NX 下 NOP 滑板 + 硬编码栈地址，普通用户直接获得 root shell](binary-pwn-stack-suid-strcpy-ret2shellcode-nop-sled-root.md) | verified | medium | 2026-11-14 |
| [SUID 的 TCP 文件存储服务 文件名缓冲栈溢出：无 ASLR 下 ROP 调 open/read/write 把 flag 读回已连接 socket](binary-pwn-stack-suid-tcp-filestore-filename-overflow-open-read-write.md) | verified | medium | 2026-12-20 |
| [Synology BC500 摄像头 libjansson parse_object 的 sscanf("%s %s") 栈溢出：未授权 JSON key 打穿 v9/v10，ARM32 gadget 执行 $HTTP_A 命令](binary-pwn-stack-synology-bc500-jansson-parse-object-sscanf-overflow.md) | verified | high | 2026-11-11 |
| [TEEgris KEYMST 可信小程序 RSA 公钥指数栈溢出：pub_exp_size 可控泄到 0x1f8 字节，qiling 构造输入后在安全世界 ROP](binary-pwn-stack-teegris-keymst-rsa-pubexp-overflow-secure-world-rop.md) | verified | high | 2026-11-11 |
| [Tenda AC15 httpd addressNat entrys/mitInterface sprintf 栈溢出：entrys 填 0x317 + 分号补齐，mitInterface 承载 ROP 链调 system（CVE-2020-13390）](binary-pwn-stack-tenda-ac15-addressnat-entrys-mitinterface-sprintf-arm-rop.md) | verified | high | 2026-11-18 |
| [Tenda AC15 httpd addWifiMacFilter deviceId/deviceMac 栈溢出：单条件直达 sprintf 拼接，偏移 793/796 接 ARM ROP 调 system（CVE-2018-18731）](binary-pwn-stack-tenda-ac15-addwifimacfilter-deviceid-devicemac-arm-rop.md) | verified | medium | 2026-12-10 |
| [Tenda AC15 httpd fromAddressNat 的 page 参数 sprintf 栈溢出：偏移 248 的 ARM ROP 泄 libc 调 system（CVE-2018-18708）](binary-pwn-stack-tenda-ac15-addressnat-page-sprintf-arm-rop.md) | verified | high | 2026-12-10 |
| [Tenda AC15 httpd R7WebsSecurityHandler 的 Cookie password 经无宽度 sscanf 溢出：非黑名单 URI + .png 后缀过扩展名检查，ARM uClibc ret2libc 劫持控制流](binary-pwn-stack-tenda-ac15-r7webssecurityhandler-cookie-password-sscanf-arm-rop.md) | verified | high | 2026-11-15 |
| [Tenda AC15 httpd setcfm funcpara1 sprintf 栈溢出：funcname=save_list_data + 后缀 .list 补分号，偏移 0x58 ROP 调 system（CVE-2020-13392）](binary-pwn-stack-tenda-ac15-setcfm-funcpara1-sprintf-arm-rop.md) | verified | high | 2026-11-18 |
| [Tenda AC15 httpd SetFirewallCfg firewallEn strcpy 栈溢出：ARM 偏移 52 + ret2libc 构造 system 命令执行（CVE-2023-27021）](binary-pwn-stack-tenda-ac15-setfirewallcfg-firewallen-strcpy-arm-rop.md) | verified | high | 2026-11-12 |
| [Tenda AC15 httpd setMacFilterCfg deviceList strcpy 栈溢出：ARM ROP 调 system（CVE-2018-18727）](binary-pwn-stack-tenda-ac15-setmacfiltercfg-devicelist-strcpy-arm-rop.md) | verified | high | 2026-11-07 |
| [Tenda AC15 httpd SetNetControlList list strcpy 栈溢出：偏移 0x260 + pop{r3,pc}/mov r0,sp;blx r3 调 system（CVE-2020-13394）](binary-pwn-stack-tenda-ac15-setnetcontrollist-list-strcpy-arm-rop.md) | verified | high | 2026-11-18 |
| [Tenda AC15 httpd SetPptpServerCfg startIp/endIp 栈溢出：serverEn=1 + startIp 占位绕过解析条件，偏移 372/404 接 ARM ROP 调 system（CVE-2018-18730）](binary-pwn-stack-tenda-ac15-setpptpservercfg-startip-endip-arm-rop.md) | verified | medium | 2026-12-10 |
| [Tenda AC15 httpd SetSpeedWan speed_dir sprintf 栈溢出：用户区偏移 25、返回地址偏移 35，末尾分号截断 JSON 后缀 ROP 调 system（CVE-2020-13391）](binary-pwn-stack-tenda-ac15-setspeedwan-speed-dir-sprintf-arm-rop.md) | verified | high | 2026-11-18 |
| [Tenda AC15 httpd SetSysTimeCfg ntpServer 栈溢出：timeType=sync + CommitCfm 恒真，模拟环境补丁绕过 cfm_socket 缺失的条件三，偏移 572 接 ARM ROP（CVE-2018-18732）](binary-pwn-stack-tenda-ac15-setsystimecfg-ntpserver-arm-rop.md) | verified | medium | 2026-12-10 |
| [Tenda AC15 httpd sub_4F9E4 循环赋值无长度限制：QuickIndex PPPOEPassword 与 WizardHandle PPW/pppl2_pwd 两入口栈溢出（CVE-2024-3906 / CVE-2024-4171）](binary-pwn-stack-tenda-ac15-sub4f9e4-quickindex-wizardhandle-arm-rop.md) | verified | medium | 2026-12-10 |
| [Tenda httpd fast_setting_wifi_set 的 ssid 两次 strcpy 栈溢出：覆盖第二次 strcpy 源指针后 ARM uClibc ROP 调 system（CVE-2018-16333）](binary-pwn-stack-tenda-cve-2018-16333-fast-setting-wifi-set-ssid-strcpy-arm-rop.md) | verified | high | 2026-11-17 |
| [TLV 协议长度低字节检查绕过：16 位 memcpy 栈溢出 + 隐藏遥测泄露 libc](binary-pwn-stack-tlv-length-low-byte-check-memcpy-overflow.md) | verified | high | 2026-11-06 |
| [Unicode shellcode 自解码 header：00 填充成合法宽字符 + add [ebp+0], al（00 45 00）无害填充，自修补 loop 去 00 还原原始 shellcode](binary-pwn-stack-unicode-shellcode-00-padded-selfdecode-header.md) | verified | medium | 2026-12-21 |
| [Unicode 约束下 shellcode 自定位三法：邻近寄存器 XCHG + add eax,0x??00??00、POPAD 取栈上地址、可写内存补丁 pop eax/push eax/ret + 相对 call + add dword [eax],imm8](binary-pwn-stack-unicode-shellcode-eax-position-three-methods.md) | verified | medium | 2026-12-21 |
| [Unicode（0x00 交替）约束 shellcode 的 32 位常量拼装：mov r32,0x??00??00 打底 + add r8,ch 补字节、push+dec esp+pop 字节移位、ah 加 0x100-x 归零、push eax;ret 转移](binary-pwn-stack-unicode-null-interleaved-shellcode-constant-build-push-ret.md) | verified | medium | 2026-12-21 |
| [unordered_map 单桶 bucket_size 无界复制栈溢出：键模数控制同桶并强制 13→29 扩容](binary-pwn-stack-unordered-map-bucket-copy-stack-overflow.md) | verified | high | 2026-11-06 |
| [Vivotek CC8160 httpd upgrade.cgi Content-Length 差值 strncpy 栈溢出：ARM 32 位偏移 52 + pop{r1,pc}/mov r0,r1 调 system 反弹 shell](binary-pwn-stack-vivotek-cc8160-upgrade-cgi-content-length-strncpy-arm-rop.md) | verified | high | 2026-11-08 |
| [vulnserver TRUN 栈溢出：SPIKE fuzz 定位 2002 字节 EIP 偏移，essfunc.dll JMP ESP 0x625011AF + NOP sled + msfvenom bind shell](binary-pwn-stack-vulnserver-trun-eip-jmp-esp-bind-shell.md) | verified | high | 2026-11-14 |
| [wget chunked 响应负块长度整数截断：read 0x1000 字节写爆 513 字节栈缓冲区并覆盖返回地址（CVE-2017-13089）](binary-pwn-stack-wget-negative-chunk-length-int-truncation.md) | verified | high | 2026-12-14 |
| [Win32 _except_handler4 scope table 伪造：伪造 GSCookieOffset/EHCookieOffset 通过 GS 校验并劫持 FilterFunc](binary-pwn-stack-win32-except-handler4-scope-table-forgery-gs-cookie.md) | verified | medium | 2026-11-20 |
| [Win32 ActiveX 栈溢出：WideCharToMultiByte 后 strrchr 未命中反斜杠，指针差负长度传给 mbsnbcpy 覆盖返回地址](binary-pwn-stack-win32-activex-mbsnbcpy-pointer-diff-underflow.md) | verified | high | 2026-11-14 |
| [Win32 SEH 覆盖后仅 4 字节 nSEH：短跳回退 50 字节接 egghunter，egg 与 shellcode 藏同一缓冲区头部](binary-pwn-stack-win32-seh-shortjump-egghunter-gmon.md) | verified | high | 2026-11-14 |
| [Win32 坏字符受限 shellcode 的可见字符 custom decoder：0 减目标 DWORD 拆成三个可见立即数，sub eax/push eax 在栈上生成任意 opcode](binary-pwn-stack-win32-visible-char-custom-decoder-sub-push.md) | verified | medium | 2026-12-14 |
| [Windows /GS 双写绕过：任意 4 字节写同时改 .data 中的 Cookie 种子与栈上 canary，让校验等式成立](binary-pwn-stack-win-gs-dotdata-cookie-replace-bypass.md) | verified | low | 2026-11-11 |
| [Windows /GS 虚函数绕过：溢出改写栈上 this 指针，虚调用在 canary 校验前 call 到缓冲区 shellcode](binary-pwn-stack-win-gs-vtable-overwrite-bypass.md) | verified | medium | 2026-11-11 |
| [Windows 32 位 ASCII→Unicode 输入转换的 SEH 溢出：宽字符 0x00XX00XX 覆写、venetian shellcode 对齐 EAX 与 alpha2 编码载荷（DameWare Remote Support 12.1.0.34）](binary-pwn-stack-win32-ascii-to-unicode-seh-venetian-alpha2.md) | verified | medium | 2026-12-14 |
| [Windows 32 位 ASLR 部分地址覆盖绕过：仅覆写返回地址低 2 字节跳到固定偏移 jmp eax](binary-pwn-stack-win32-aslr-partial-overwrite-jmp-eax.md) | verified | high | 2026-11-11 |
| [Windows 32 位 ROP 绕过 DEP：经 SharedUserData 固定地址 0x7FFE0300 的 SystemCallStub 跳 KiFastSystemCall（mov edx,esp; sysenter）直接发起系统调用，把数据页改为可执行](binary-pwn-stack-win-shareduserdata-kifastsystemcall-syscall-dep-bypass.md) | verified | medium | 2026-12-22 |
| [Windows 32 位栈溢出 ret2dll：IAT 泄露 printf 真实地址算 msvcrt.dll 基址，system("cmd.exe") getshell](binary-pwn-stack-win32-ret2dll-iat-msvcrt-system-cmd.md) | verified | high | 2026-11-15 |
| [Windows 32 位栈溢出字符集受限利用：mona -cp ascii 选全 ASCII JMP ESP + msfvenom alpha_mixed/BufferRegister=ESP 纯 ASCII shellcode](binary-pwn-stack-win32-ascii-charset-jmp-esp-alpha-mixed.md) | verified | high | 2026-11-14 |
| [Windows 32 位栈溢出栈空间过短：短跳回跳板 + egghunter 扫描其他命令缓冲区里的二阶段 shellcode](binary-pwn-stack-win32-short-buffer-egghunter-second-stage-other-commands.md) | verified | high | 2026-11-14 |
| [Windows DEP 绕过：pushad;ret 一次性布局调用 SetProcessDEPPolicy(dwFlags=0) 后 ret 回栈上 shellcode](binary-pwn-stack-win-dep-setprocessdeppolicy-pushad-rop.md) | verified | medium | 2026-12-14 |
| [Windows DEP 绕过：Ret2Libc 调 VirtualProtect/VirtualAlloc 恢复页执行并跳入 shellcode](binary-pwn-stack-win-dep-ret2libc-virtualprotect-bypass.md) | verified | medium | 2026-11-11 |
| [Windows x64 服务栈溢出：movsx 有符号长度检查绕过 + IRETD 运行时构造 CS/SS 跳 shellcode](binary-pwn-stack-win64-movsx-length-iret-segment-shellcode.md) | verified | medium | 2026-11-09 |
| [Windows x64 栈溢出绕过 GS/ASLR：puts 泄露 StackCookie 与返回地址，ntdll gadget 做 ret2dll 调 ucrtbase system](binary-pwn-stack-win64-gs-aslr-leak-ntdll-ret2dll.md) | verified | high | 2026-11-15 |
| [Windows 栈溢出 + 任意地址读泄露 __security_cookie：栈上伪造 SEH 记录并覆写 XOR 编码的异常处理链指针，触发异常跳转后门函数](binary-pwn-stack-win32-arbitrary-read-cookie-seh-forge.md) | verified | high | 2026-12-15 |
| [x86-64 SROP：栈上伪造 rt_sigreturn frame，借 read 返回值置 rax=15 一次恢复全部寄存器执行 execve](binary-pwn-stack-x64-srop-sigreturn-frame-execve.md) | verified | high | 2026-11-08 |
| [不泄露 libc 的 64 位栈溢出：利用 vul 里被 F5 隐藏的 mov rdi,rsp 把 rdi 指向输入缓冲区，返回到同程序 call system 指令中间执行 /bin/sh](binary-pwn-stack-mov-rdi-rsp-system-callsite-ret2text.md) | verified | high | 2026-12-19 |
| [仅 gets 栈溢出 + 伪造 link_map ret2dlresolve：跳过 PLT0 push 传假 link_map，ret2gets 复用 rdi 传 /bin/sh](binary-pwn-stack-gets-only-ret2dlresolve-fake-linkmap-ret2gets.md) | verified | medium | 2026-11-06 |
| [任意 1 字节写改 DT_STRTAB 低 2 字节指向程序内 'system' 字符串 − 0x44（memset 的 st_name 偏移）：懒绑定把 memset 解析成 system，同时把参数全局写成 '$0' 触发 system('$0')](binary-pwn-stack-byte-write-dt-strtab-fake-strtab-memset-system.md) | verified | medium | 2026-12-18 |
| [任意空字节写入改返回地址低位：栈上 NOP 滑板 + shellcode 劫持](binary-pwn-stack-arbitrary-null-byte-return-redirect-shellcode.md) | verified | high | 2026-11-07 |
| [伪造异常调用帧借用无关函数的 catch 后门：返回地址写进其 try 区、saved rbp 指向可写区，canary 校验被展开跳过](binary-pwn-stack-cpp-exception-borrowed-catch-handler-landing-pad.md) | verified | high | 2026-12-13 |
| [分隔符拆分逐段追加且累计偏移不设上限：用多个空段推进写指针绕过单段长度检查的栈溢出](binary-pwn-split-token-accumulated-offset-overflow.md) | verified | high | 2026-12-13 |
| [单字节栈溢出只覆盖返回地址最低字节：把 ret 落到同函数页内的后门 system("/bin/sh")](ctf-pwn-onebyte-ret-overwrite-backdoor-system.md) | verified | high | 2026-11-09 |
| [单次 read 后一字节改写 main 返回地址：ret 抖回 main 重启，printf("%s") 越界输出被改返回地址直接泄 libc，再打 ret2libc](binary-pwn-stack-ret2main-onebyte-overwrite-printf-leak-libc.md) | verified | medium | 2026-12-13 |
| [可打印字符检查下的 shellcode 编码：x86 用 msfvenom x86/alpha_upper 并指定 BufferRegister 定位，x64 用 ecx86/shellcode_encoder 按 rax+29 生成纯可打印两阶段载荷](binary-pwn-stack-printable-shellcode-alpha-upper-bufferregister-x64-shellcode-encoder.md) | verified | medium | 2026-12-15 |
| [可控偏移的历史写入覆写结构体内指针低字节：printf 回显泄露 PIE 基址，并把退出路径改指含栈溢出的函数](binary-pwn-stack-controlled-offset-history-write-pointer-lowbyte-leak-redirect.md) | verified | medium | 2026-12-13 |
| [多线程 HTTP 服务跨连接共享 BSS：一条连接写入 /flag 并保活，另一条连接复用完成 ROP 读文件](binary-pwn-stack-multithread-http-cross-connection-bss-reuse.md) | verified | medium | 2026-11-06 |
| [多线程 Web 服务线程栈相邻（pthread_attr_setstacksize 固定 0x20000）：线程 1 用 alloca 抬栈的溢出跨进相邻线程 2 的线程栈，cyclic 定偏移改其返回地址，关闭 s2 触发线程 2 返回即控 EIP](binary-pwn-stack-multithread-adjacent-thread-stack-cross-thread-return-overwrite.md) | verified | high | 2026-12-21 |
| [定长 read 读长大于口令缓冲 + strcmp 在 NUL 处判等：正确口令后接 \0 填充，边过校验边覆盖返回地址跳后门](binary-pwn-stack-strcmp-nullbyte-read-overflow-ret2backdoor.md) | verified | high | 2026-11-09 |
| [异常处理中的 saved RBP 劫持：溢出改写 rbp，handler 尾声 leave;ret 从 [rbp+8] 取返回地址调用任意 GOT 函数](binary-pwn-stack-cpp-exception-rbp-overwrite-handler-leave-ret.md) | verified | high | 2026-11-13 |
| [数字输入越界写栈数组：构造值的高位 dword 改写循环计数器跳到返回地址，返回地址填跳板执行栈上 shellcode](binary-pwn-stack-numeric-input-array-oob-loop-counter-stack-shellcode.md) | verified | medium | 2026-12-14 |
| [数组负下标把 strdup 出来的跳板指针写进 puts@got：NUL 截断绕过 strlen 的 8 字节检查，call puts 时执行 `add esp,0x36; jmp esp` 落到栈上 shellcode](binary-pwn-stack-negative-index-strdup-got-stub-jmp-esp-shellcode.md) | verified | medium | 2026-12-18 |
| [无 NX 无 PIE 的 gets 双入口题：welcome 的 gets 把 shellcode 写入 BSS，do_calc 第二处 gets 用 0x98 字节栈溢出返回 BSS 地址，填充串须保留运算符变量为 + 以免提前 exit](binary-pwn-stack-two-gets-bss-shellcode-overflow-preserve-operator.md) | verified | high | 2026-12-17 |
| [无 PIE/无 Canary 的 read 栈溢出：本地 root 服务经 SSH/Chisel 隧道 ret2plt system('sh')](binary-pwn-stack-ret2plt-system-sh-local-root-service.md) | verified | high | 2026-11-06 |
| [无 pop rdi 的 64 位栈题：返回 mov rdi,rax; call printf 调用点用格式化串泄露 libc，覆盖 saved rbp 借函数自身 lea rax/read 写 BSS 后双 leave;ret 迁移](binary-pwn-stack-no-pop-rdi-printf-callsite-leak-bss-pivot.md) | verified | high | 2026-12-10 |
| [无栈泄漏两段 SROP：首次 sigreturn 用 read 把 /bin/sh 写入 data 段，借 leave;ret 续链再 execve](binary-pwn-stack-two-stage-srop-read-data-leave-ret-execve.md) | verified | medium | 2026-11-13 |
| [无输出函数 + 0x20 短读的 BSS 栈迁移：借 _libc_start_main 内 write gadget 泄 libc 并反复 _start 分块写 ORW](binary-pwn-stack-bss-pivot-write-gadget-chunked-orw.md) | verified | high | 2026-11-06 |
| [有符号 alloca 传负数：sub esp, eax 反向抬栈 0x70，message 的局部 t_buf 落到 main 的 ebp-0xC 上，getline(&t_buf, 0x40) 写穿 saved ebp 与 main 返回地址（0x10 padding，恰好不碰 canary），ret2plt printf(got['printf']) 泄 libc 后回 entry 二次触发 system('/bin/sh')](binary-pwn-stack-signed-alloca-negative-esp-lift-tbuf-overwrite-return-rop.md) | verified | high | 2026-12-21 |
| [某 MIPS 路由器 Web 管理 ping 功能 ping_addr 栈溢出（CVE-2017-13772）：httpGetEnv 取参后 ipAddrDispose 用 strcpy 覆盖栈，认证后 ROP 调 sleep 同步 I/D cache 跳 XOR 编码 bind shell](binary-pwn-stack-router-ping-addr-strcpy-mips-rop-sleep-xor-bind-shell-cve-2017-13772.md) | verified | medium | 2026-12-22 |
| [栈上 C++ 对象的虚表指针被溢出改写 + raise() 抛异常走 unwind 跳过 __stack_chk_fail：unique_ptr 析构时的虚调用变成任意代码执行（自定义 canary 也拦不住）](binary-pwn-stack-cpp-unwind-destructor-vtable-hijack-skip-canary.md) | verified | high | 2026-11-09 |
| [栈上 NOTE 链表 next = node + strlen(data) + 5 且不按结构体对齐：edit 写 data 即可改写下一块的 next 指针，show 当任意读、add 当任意写，泄 __libc_start_main 后把 one_gadget 写到返回地址](binary-pwn-stack-note-linkedlist-next-pointer-overflow-arb-rw-onegadget.md) | verified | medium | 2026-12-18 |
| [栈上相邻局部函数指针覆盖：gets 溢出改写结构体内函数指针，经程序自身间接调用实现 ret2win](binary-pwn-stack-adjacent-function-pointer-overwrite-ret2win.md) | verified | high | 2026-11-14 |
| [栈溢出 + mmap 地址泄露后改用 ld-linux 的 pop rax/ret gadget 完成 execve](binary-pwn-stack-ld-linux-rop-mmap-leak-execve.md) | verified | low | 2026-11-07 |
| [栈溢出后用可控 rbp 逐轮任意写：GOT 改写 read→write 泄露 libc、_dl_runtime_resolve 重解析恢复 read、0x30 分块 ROP 完成 seccomp ORW](binary-pwn-stack-rbp-arbitrary-write-got-read-write-dlresolve-chunked-rop.md) | verified | high | 2026-11-06 |
| [栈溢出改 saved rbp 指向预 mmap 的 RWX 页并返回 read 包装函数：二段写入 open+sendfile shellcode，leave-ret 直接执行（seccomp 禁 execve）](binary-pwn-stack-leave-ret-rwx-mmap-read-wrapper-shellcode-sendfile.md) | verified | high | 2026-12-13 |
| [栈溢出改写 sscanf 的指针参数：借 %d 把解析值写到任意地址实现 4 字节任意写（高地址用负数补码）](binary-pwn-stack-sscanf-int-controlled-pointer-arbitrary-write.md) | verified | medium | 2026-12-13 |
| [栈溢出返回地址范围校验绕过：ret2libc 直进 system('/bin/sh')，或用 .text 中 ret gadget 两跳骗过放宽的 0xb0000000 掩码](binary-pwn-stack-return-address-range-check-ret2libc-ret-trampoline.md) | verified | medium | 2026-12-11 |
| [栈缓冲区溢出覆盖相邻局部变量绕过判断：改 32 位 int 与 64 位魔数让校验走进 system('/bin/sh') 分支](binary-pwn-stack-adjacent-local-variable-overwrite-check-bypass.md) | verified | high | 2026-11-09 |
| [栈迁移（leave; ret）：把栈切到 BSS 上的预置 ROP 链](binary-pwn-stack-pivot-leave-ret-bss.md) | verified | high | 2026-11-05 |
| [没有 leave;ret 可用来迁移栈时，把 __stack_chk_fail 的 GOT 改成 vuln 内部的 ret，让 Canary 失败路径重新进入漏洞函数打第二轮溢出](binary-pwn-stack-stack-chk-fail-got-reenter-vuln-ret-second-overflow-jmp-rsp.md) | draft | high | 2026-11-08 |
| [登录用户名有长度检查而密码 fgets(800) 无校验写入 48 字节缓冲：登录失败照常返回，覆盖 saved RIP 直跳后门](binary-pwn-stack-login-fgets-unbounded-password-ret2backdoor.md) | verified | high | 2026-11-09 |
| [短溢出仅 14 字节可控且 ASLR 开启：返回地址填 jmp esp，返回槽后注入 sub esp,X; jmp esp 指令桩把 esp 退回栈上 shellcode](binary-pwn-stack-short-overflow-injected-sub-esp-jmp-esp-stub-shellcode.md) | verified | high | 2026-12-14 |
| [短读栈迁移：覆盖 saved rbp 后跳回函数内 lea rax,[rbp+buf]，借原 read 把二段 ORW 链读入 BSS 再 leave;ret 迁栈](binary-pwn-stack-lea-rax-rbp-buf-short-read-bss-migration-orw.md) | verified | high | 2026-11-09 |
| [程序自带 syscall(15) 的 SROP：call 压栈使伪造 frame 前移 8 字节，改 rip/rsp 迁移 libc bss 后 ORW](binary-pwn-stack-sigreturn-call-offset8-libc-bss-orw.md) | verified | high | 2026-11-13 |
| [索引型任意地址读写打全保护 PIE：读 main 栈帧泄 libc/PIE 基址，改写返回地址重入 main 后任意写 ROP](binary-pwn-stack-index-arbitrary-rw-main-frame-leak-ret2main-rop.md) | verified | high | 2026-12-14 |
| [线程 TLS stack_guard 覆盖绕过栈 Canary：保留 tcbhead 关键字段后 ROP](binary-pwn-stack-tls-stack-guard-overwrite-canary-rop.md) | verified | high | 2026-11-06 |
| [线程栈大溢出直达 TLS：用同一填充值同时覆盖栈 Canary 与 tcbhead_t.stack_guard 绕过检查](binary-pwn-stack-thread-large-overflow-tls-stack-guard.md) | verified | high | 2026-11-13 |
| [自制 HTTP 服务 URL 解码栈溢出：%p 泄露栈地址 + URI 编码 shellcode](binary-pwn-stack-http-uri-unescape-overflow-stack-leak-shellcode.md) | verified | medium | 2026-11-05 |
| [自定义栈机的 pop/push 共用栈上索引槽：push(93) 把索引基准推到 main 保存的返回地址槽，pop 泄 __libc_start_main+247，push(one_gadget) 再覆盖回去](binary-pwn-stack-vm-push-pop-index-base-leak-onegadget-overwrite.md) | verified | medium | 2026-12-18 |
| [自定义长度函数对空串返回 -1 存入 unsigned __int8 变 255：256 字节栈越界拷贝改写 file 变量读 flag](binary-pwn-stack-negative-one-length-uint8-truncation-oob-copy.md) | verified | medium | 2026-11-09 |
| [自研 HTTP 服务伪造 Content-Length：|| 短路绕过长度校验，memcpy 栈溢出打 syscall ROP](binary-pwn-stack-http-content-length-or-guard-bypass-overflow.md) | verified | high | 2026-12-12 |
| [菜单下标可为负：fgets 写入点前移覆盖自身返回地址，jmp rax 跳入写入区执行 shellcode](binary-pwn-stack-negative-index-fgets-return-address-jmp-rax-shellcode.md) | verified | high | 2026-12-10 |
| [菜单任意地址读（输入十进制地址回显内容）泄 puts@got：32 位栈溢出 ret2libc 取 shell](binary-pwn-stack-arbitrary-read-leak-ret2libc-32bit-menu.md) | verified | high | 2026-12-18 |
| [菜单全局数组下标检查 `>5` 放行 index 5：tickets[5] 写穿相邻随机口令进入 admin，再用 fmt 泄 canary/PIE + 栈溢出 ret2system](binary-pwn-stack-global-ticket-array-index5-overwrite-password-admin-rop.md) | verified | high | 2026-12-13 |
| [菜单程序先溢出覆盖魔数变量启用栈地址泄露，再二次溢出 ret2shellcode](binary-pwn-stack-menu-magic-var-leak-ret2shellcode.md) | verified | high | 2026-12-14 |
| [菜单题 dead() 的 mov [rdx], al 单字节写改函数指针低字节重定向到 to_read：read 0x30 进栈缓冲区（ret 距 0x10）溢出差龙 ret2one_gadget](binary-pwn-stack-dead-byte-write-funcptr-lowbyte-to-read-overflow-ret2system.md) | verified | medium | 2026-12-19 |
| [蓝牙 RFCOMM cmd_perso(0x205) 命令解析栈溢出：wpp_unpack_perso 对 262 字节结构多次 memcpy 无边界检查覆盖栈上 fp/lr；单字段限 0xFF，ARM32 ROP 分两段——strb 写内存 gadget 每轮写 3 字节拼命令串，再借 fp 相对 gadget 调 system()](binary-pwn-stack-arm32-rfcomm-cmd-perso-memcpy-rop-strb-system.md) | verified | medium | 2026-12-22 |
| [计算器程序把最多 255 个整数运算结果 memcpy 到栈上 v5（长度 4*n 可控）造成 dword 级栈溢出：输入只能经 scanf 读十进制整数（用 x+0 的结果写入任意 dword），memcpy 后还要 free(v7) 所以 padding 必须填 0，静态 i386 NX 下用 pop edx/pop eax/mov [edx],eax 在 .data 拼 /bin//sh 再 xor+11 次 inc eax 后 int 0x80](binary-pwn-stack-calc-result-memcpy-overflow-decimal-int-ret2syscall-data-binsh.md) | verified | medium | 2026-12-22 |
| [购买流程两段栈溢出：首次 read 溢出改余额并保留 bss 校验串，check 将下一次 read 长度改为 70 后二次溢出 ROP](binary-pwn-stack-shop-balance-check-length-double-read-rop.md) | verified | medium | 2026-12-13 |
| [路由器 ARM32 httpd SafeEmailFilter：sprintf(page) 溢出覆盖相邻字符串指针，strncmp 的 ldrb 解引用受控指针导致 PC 控制并接 ARM ROP](binary-pwn-stack-arm32-httpd-sprintf-local-string-pointer-overwrite-strncmp-ldrb-pc-control.md) | verified | medium | 2026-12-10 |
| [返回地址校验失败分支 + 全局 syscall 参数表：溢出同时改写 0x4040a0 参数表，让程序自带 stub 执行 execve("/bin/sh",0,0)](binary-pwn-stack-return-check-global-syscall-args-execve.md) | verified | medium | 2026-12-10 |
| [重启 main（ret2main）：部分覆写 main 返回地址低字节到 __libc_start_call_main 的 call rax 前置 gadget 再执行 main](binary-pwn-stack-ret2main-libc-start-call-main-call-rax-partial-overwrite.md) | verified | high | 2026-12-13 |
| [长度检查变量为 unsigned __int8：strlen(260) 截断成 4 绕过 3-8 限制，strcpy 仍按全量复制溢出栈 ret2text](binary-pwn-stack-uint8-strlen-truncation-length-check-strcpy-ret2text.md) | verified | high | 2026-11-13 |
| [阿里旺旺 ImageMan.dll AutoPic 栈溢出 SEH 覆盖利用：0x0D0D0D0D 堆喷，长串覆盖异常处理指针执行 shellcode](binary-pwn-stack-win32-activex-autopic-seh-heapspray-0d0d0d0d.md) | verified | high | 2026-12-15 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
