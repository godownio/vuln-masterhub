# CTF Pwn

## 这层是什么

Pwn 题型技巧。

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
| [/proc/self/mem 任意内存写：把文件编辑器变成 .rodata 改写器，篡改硬编码黑名单首字节绕过 /secret.txt 拦截](ctf-pwn-proc-self-mem-rodata-string-patch.md) | verified | high | 2026-11-07 |
| [16 位 YOLOOS VM 逃逸：guest 越界写内核栈 + MMIO cache 映射宿主栈 + instruction limit 泄露 PIE](ctf-pwn-yoloos-vm-escape-mmio-cache-instruction-limit.md) | verified | high | 2026-11-06 |
| [16 字节字符白名单 + 第 17 字节漏检：用 0x50–0x5F 单字节 push/pop 布局寄存器，ret 跳入预置 syscall 以 0x50f 长度 read 续写第三段，dup2+ORW 绕过 seccomp](ctf-pwn-shellcode-16byte-whitelist-17th-unchecked-pop-ret-syscall.md) | verified | high | 2026-11-13 |
| [2025 easy_rw：proxy 配置覆盖令 RSA d=1 + 哈希 NUL 截断绕过认证，后端 2.31 堆泄露与 backdoor 栈溢出 ORW](ctf-pwn-webpwn-proxy-config-overwrite-heap-leak-backdoor-orw.md) | verified | high | 2026-11-06 |
| [26 字节机器码查表条目 pwn：delete 把条目改成 EB 19 跳到下一条 +1 字节（0xBA）处错位解码，key/value 字节拼出 execve("/bin/sh") shellcode](ctf-pwn-mcode-lookup-entry-delete-jmp-misaligned-decode-shellcode.md) | draft | high | 2026-12-25 |
| [32 位 VM 越界读写升级宿主任意写：两次 4 字节改写全局 CODE_END 栈基址指针，借 PUSH 打到 __free_hook，删断点触发 free→system](ctf-pwn-vm-32bit-oob-rw-code-end-push-freehook.md) | verified | medium | 2026-12-20 |
| [32 位格式化字符串 printf(&buf)（No PIE/Partial RELRO/Canary/NX）：%35$p 泄 __libc_start_main 减 0x18637 算 libc 基址，FmtStr 测偏移后 fmtstr_payload 把 atoi@got 覆写为 system，再喂 /bin/sh 给 atoi(&buf)](ctf-pwn-32bit-fmtstr-startmain-leak-atoi-got-to-system.md) | verified | high | 2026-12-21 |
| [32 位格式化字符串全流程：for 循环 AAAA,%i$x 爆破参数位置（第 6 个）→ p32(printf_got)+%6$s 泄 libc → LibcSearcher 按 printf 地址定位 libc 版本 → fmtstr_payload(6,{printf_got:system}) 覆写 GOT，再发 /bin/sh 拿 shell](ctf-pwn-32bit-fmtstr-offset-brute-printf-got-system-fmtstr-payload.md) | verified | high | 2026-12-20 |
| [32/64 双子校验堆题：off-by-null → unlink 任意写 → BSS 栈迁移 ROP + ret2dlresolve 打开 flag，盲注逐字符爆破](ctf-pwn-mimic-note-offbynull-unlink-bss-rop-ret2dlresolve-blind-brute.md) | verified | medium | 2026-12-15 |
| [4 字节 shellcode oracle 爆破 flag：push r9; pop rax; ret 把 printf 的返回长度写入 rax（v5 返回值校验），用 name padding 长度逐字符碰撞出 flag[index]](ctf-pwn-4byte-shellcode-push-r9-pop-rax-printf-length-oracle.md) | verified | medium | 2026-12-15 |
| [6 字节 shellcode：push rsp; pop rsi; mov edx,esi; syscall 以栈指针低 32 位为长度 read(0,rsp,rdx)，二阶段从 rsp 覆写到当前 rip 处执行](ctf-pwn-6byte-shellcode-push-rsp-edx-read-rip-overwrite.md) | verified | high | 2026-12-20 |
| [64 位仅 NX 栈溢出不写 SROP：借 __libc_csu_init 的 call[r12+rbx*8] 循环把栈上 gadget 当分派表，先 call mov eax,3Bh 再 call pop rdi/pop rsi 后 syscall 执行 execve("/bin//sh")](ctf-pwn-csu-syscall-dispatch-mov-eax-3b-execve-binsh.md) | verified | medium | 2026-12-15 |
| [64 位格式化字符串 + PIE：%41$p 泄 main 低 12 位得 ELF 基址、%43$p 泄 __libc_start_main 得 libc，3 次 %hn 把 one_gadget 写进 exit@got](ctf-pwn-amd64-fmtstr-pie-libc-leak-onegadget-exit-got.md) | verified | high | 2026-12-19 |
| [64 位静态程序仅 NX：手写 syscall execve 的 ROP 链（pop rsi/rax + mov [rsi],rax 写 /bin//sh，pop rdi/rsi/rdx/rax=59 + syscall），整链逐字节 XOR 0x66 后发送](ctf-pwn-static-xor66-encrypted-ropchain-execve-syscall.md) | verified | medium | 2026-12-15 |
| [7 字节 shellcode 启动：xchg rdi,rsi + mov dl,0x80 + syscall 拉起 read 读入后续 orw 链；flag 目录未知时用 sys_getdents(78) 当 ls 递归爆破目录名](ctf-pwn-shellcode-7byte-xchg-read-getdents-dir-bruteforce.md) | verified | high | 2026-12-16 |
| [AArch64 OpenWrt ubus base64 decode 栈溢出：固件 diff 定位新增 rpcd 模块，mprotect gadget 链 + orw shellcode 远程 getshell](ctf-pwn-aarch64-openwrt-ubus-base64-decode-stack-overflow.md) | verified | high | 2026-11-14 |
| [ASan 静态编译堆题的 checker 绕过：单次任意地址写 0 清零 ASan shadow 字节令 UAF/堆溢出检查失效，伪造指针泄露基址后栈溢出 ret one_gadget（追加 0x100 个 0x00 清栈满足约束）](ctf-pwn-asan-shadow-byte-zero-write-bypass-uaf-overflow-onegadget.md) | verified | medium | 2026-12-17 |
| [AWD 批量利用编排：目标扫描 + 并发加载 exp.py + 结果收集](ctf-pwn-awd-batch-scan-concurrent-exp-runner.md) | verified | high | 2026-11-05 |
| [AWD 流量捕获：用 pwn_waf 的 catch 包装替换题目二进制，落盘对手全部 exp 输入](ctf-pwn-awd-pwn-waf-catch-binary-replace-traffic-capture.md) | verified | medium | 2026-11-08 |
| [AWD 轮次循环编排：bash 并发计数打靶 + flags 收集归档 + 批量提交计分接口](ctf-pwn-awd-round-loop-flag-collect-submit.md) | verified | medium | 2026-11-08 |
| [AWDP fix：UAF 释放点的二进制级补丁（原地压缩 / 弹栈 / jmp）](ctf-pwn-awdp-uaf-free-patch.md) | verified | medium | 2026-11-05 |
| [AWDP fix：栈溢出/整数比较/输入长度类漏洞的二进制补丁（push 立即数缩长度、jle→jbe 修符号、.eh_frame 注入 read）](ctf-pwn-awdp-stack-overflow-length-compare-binary-patch.md) | verified | medium | 2026-11-08 |
| [AWDP fix：格式化字符串漏洞的二进制级补丁（IDA/KeyPatch 改 printf 调用）](ctf-pwn-awdp-format-string-patch.md) | verified | high | 2026-11-05 |
| [baby_stack：echo_inner off-by-null 改 rbp 低字节栈迁移 + 格式化字符串泄 libc + ret2libc](ctf-pwn-offbynull-stack-migration-format-leak-ret2libc.md) | verified | medium | 2026-11-08 |
| [Base64 解码功能按「长度/4*3」分配但解码补全可多写 1~3 字节：改下一 chunk size 造 0x80 与 0x40 重叠，unsorted 泄 libc 后打 __free_hook](ctf-pwn-base64-decode-len-rounding-chunk-overlap-freehook.md) | verified | medium | 2026-11-08 |
| [Base64 解码长度错配栈溢出：memcpy 用原始输入长度拷贝解码缓冲，OOB 读污染后接 ret2backdoor](ctf-pwn-base64-decode-length-mismatch-memcpy-overflow.md) | verified | medium | 2026-12-10 |
| [blind pwn：负数长度符号绕过泄露栈/canary + debug 泄露 write 地址后 ret2libc](ctf-pwn-blind-negative-length-stack-leak-debug-write-ret2libc.md) | verified | medium | 2026-11-07 |
| [BOA TimedCache 过期对象 UAF：valueOf 回调中 sleep+GC 造成检查与取值 TOCTOU，ArrayBuffer 重叠伪造任意读写](ctf-pwn-boa-timedcache-valueof-gc-uaf-arraybuffer-fake-header.md) | verified | high | 2026-11-15 |
| [C 程序命令注入文件名过滤绕过：fl''ag 引号拼接绕过 strstr(file,"flag")](ctf-pwn-command-injection-filename-shell-quote-bypass.md) | verified | high | 2026-11-06 |
| [C++ 异常对象指向可控全局缓冲区：catch 把 __cxa_begin_catch 返回值当命令交给 system](ctf-pwn-cpp-exception-payload-src-system-command.md) | verified | medium | 2026-11-08 |
| [classic_httpd：base64 类型化命令协议暴露任意读/写，泄 PIE/libc 后改 GOT 为 system 执行命令](ctf-pwn-httpd-base64-typed-command-arb-rw-got-system.md) | verified | medium | 2026-11-08 |
| [CTF Pwn 数值校验绕过：strtod 十六进制浮点与 strtoull 解析差异](ctf-pwn-hexfloat-strtoull-parser-differential.md) | verified | high | 2026-11-05 |
| [CTF webpwn 双进程架构：proxy 全局溢出改写 RSA n/d 绕过鉴权 + 后端负索引泄露与栈溢出 ORW](ctf-pwn-webpwn-proxy-rsa-auth-bypass-backend-oob-rop.md) | verified | high | 2026-11-06 |
| [Docker 内 pwn 程序无缝调试：--pid=host + SYS_PTRACE 下容器内 gdbserver attach，宿主机 gdb target remote 与 pwntools remote 联动](ctf-pwn-docker-pid-host-gdbserver-attach-host-gdb-debug.md) | verified | high | 2026-12-10 |
| [ELO 积分负分未截断 + 32 位零扩展入库：sqlite3_bind_int64 把 -1 存成 4294967295 登顶排行榜](ctf-pwn-elo-negative-score-zero-extension-leaderboard.md) | verified | high | 2026-11-06 |
| [encrypt 白名单正则 vs run 只校验首命令 + shell=True：用泄露密钥伪造加密命令实现命令注入 RCE](ctf-pwn-encrypted-command-whitelist-bypass-shell-injection.md) | verified | high | 2026-11-08 |
| [factory 分配题：栈缓冲区按 ~4n 字节 alloca 却写入 n 个 8 字节，取整公式少分配约一半导致栈溢出，ROP 泄 puts 后 ret2libc](ctf-pwn-factory-stack-alloc-4n-write-8n-overflow-rop.md) | verified | medium | 2026-12-10 |
| [fastbin dup 重叠分配到 GOT 泄 libc：memo 内容写 aaaaaaaa\x21 伪造 0x21 假 size 让下次分配落到已有块，再写 b*8+0x21*8+atoi@GOT 作 fd，第 4 次 malloc 返回 GOT，/list 读出 atoi](ctf-pwn-heap-fastbin-dup-content-fake-chunk-overlap-got-atoi-leak.md) | verified | medium | 2026-12-20 |
| [fopen/fclose 后 FILE* 未清空的堆 UAF：scanf("%1000s") 大堆缓冲复用 FILE 块伪造 _IO_FILE_plus，vtable 指向堆上 one_gadget 数组，fread 触发](ctf-pwn-fopen-fclose-file-uaf-scanf-reuse-fake-vtable-onegadget.md) | verified | medium | 2026-12-19 |
| [free() 索引未校验：按全局表基址 + index*0x10 算出指针 free 堆上伪造 chunk，fastbin 投毒把 malloc 引到 BSS 表区改表项指向 __free_hook，edit 写 system 后 free('/bin/sh')](ctf-pwn-free-index-unchecked-fake-chunk-fastbin-bss-freehook-system.md) | verified | high | 2026-12-16 |
| [GCC 15 / Ubuntu 26.04 PWN 靶场适配：__libc_csu_init 消失、CET 默认开启、手动注入 pop rdi gadget 与栈对齐](ctf-pwn-gcc15-ubuntu2604-cet-no-libc-csu-adaptation.md) | verified | high | 2026-11-06 |
| [glibc 2.27 tcache double free → 借 bss 中的 _IO_2_1_stdout_ 地址写伪 FILE flags 0xfbad1880 泄 libc → tcache dup 改 __free_hook 为 system](ctf-pwn-glibc227-tcache-dup-stdout-leak-freehook-system.md) | verified | medium | 2026-12-15 |
| [glibc 2.27 堆菜单题：buy 未校验『号』长度溢出铺假 0x90 块头，塞人触发堆块重叠；填满 tcache 后用 check ticket 逐字节爆破 unsorted fd 泄 libc，毒化 tcache fd→__malloc_hook→one_gadget](ctf-pwn-glibc227-buy-name-overflow-chunk-overlap-tcache-brute-mallochook-onegadget.md) | verified | medium | 2026-12-19 |
| [glibc 2.27 重复 free 同一 0x100 块 8 次：前 7 次填满 tcache、第 8 次落 unsorted bin，再从 tcache 弹出该块 show 读 main_arena 泄 libc；随后 0x50 块 double free 毒化 tcache 改 __free_hook=system](ctf-pwn-glibc227-tcache-fill-same-chunk-unsorted-show-leak-freehook.md) | verified | medium | 2026-12-15 |
| [heap 题 edit off-by-one 改 size 造重叠 → largebin/unsortedbin attack 在 __free_hook 前分配 chunk 写 mov rsp,[rdi+0xa0] 栈迁移 → ROP mprotect + shellcode（seccomp 仅 open/read/write）](ctf-pwn-heap-offbyone-largebin-unsortedbin-freehook-stackpivot-seccomp-shellcode.md) | verified | high | 2026-12-16 |
| [HTTP API 堆题：delete 清 size 不清指针 + 申请 >0x400 提前返回造成 UAF；fake chunk 打 free_hook 经 rdx gadget 接 setcontext 栈迁移 ORW](ctf-pwn-http-api-delete-size-uaf-freehook-setcontext-orw.md) | verified | high | 2026-11-18 |
| [HTTP memo 服务倒计时线程 UAF：free 后不清空全局数组内容指针 + /add 按内容匹配重置已有条目 count，strcmp 命中 fastbin fd 字节即可二次 free 造 fastbin dup；/list 回显悬空内容泄堆基址](ctf-pwn-heap-countdown-thread-uaf-content-match-refree-fastbin-dup.md) | verified | medium | 2026-12-20 |
| [HTTP POST memcpy 栈溢出：无 pop rdx 时用 __libc_csu_init 通用 gadget 构造 seccomp 下的 ORW](ctf-pwn-http-post-memcpy-overflow-csu-gadget-orw.md) | verified | high | 2026-11-18 |
| [HTTP 解析 Content-Length 用 size_t 且按 --n 递减：传 0 得到 SIZE_MAX，溢出后可控制 saved EBP 让文件读取函数从 bss 里的 flag 字符串处读文件](ctf-pwn-http-content-length-zero-size-t-underflow-ebp-control-file-read.md) | verified | medium | 2026-11-09 |
| [i386 仅 NX 栈溢出：0x28 偏移覆盖返回地址，先收程序输出泄漏栈上 libc 地址（-0x1b23dc）再填 one_gadget（+0x3ac69）拿 shell](ctf-pwn-i386-stack-overflow-recvu-leak-one-gadget.md) | verified | medium | 2026-12-15 |
| [i386 无 libc 泄露：单字节改 alarm@GOT 最低位指向 sysenter（爆破验 libc），用 read() 返回值把 eax 设为 4 调 sys_write 泄 libc，再把 setvbuf@GOT 改成 system 执行 /bin/sh](ctf-pwn-i386-alarm-got-lowbyte-sysenter-read-eax-syswrite-setvbuf-system.md) | verified | medium | 2026-12-16 |
| [i386 栈溢出覆盖函数实参：量出 gets 缓冲区与 push 立即数实参的栈距，填入 magic 值进入 system 分支](ctf-pwn-i386-stack-overflow-overwrite-function-arg-magic-getshell.md) | verified | high | 2026-12-13 |
| [int16 长度检查符号绕过 + sprintf 格式化字符串泄 canary + 栈溢出 ORW（seccomp 禁 execve）](ctf-pwn-int16-length-sign-bypass-sprintf-format-canary-orw.md) | verified | high | 2026-11-07 |
| [interpreter 序列化解析器重复字段膨胀堆溢出：unsorted bin 泄露 + tcache 毒化 __free_hook](ctf-pwn-interpreter-serialization-expansion-heap-overflow.md) | verified | high | 2026-11-05 |
| [Java 游戏调试命令提供任意读写：`Save` 泄露 Player/boss 栈上对象地址，改写对象字段把两者指针互换，让 boss.toString() 读出 flag](ctf-pwn-java-game-debug-arb-rw-object-pointer-swap-tostring-flag.md) | verified | medium | 2026-12-21 |
| [justledger 多级链：SQLite 扩展自定义 free-list 任意写 + 低字节长度校验绕过 + 格式化字符串密文参数泄露](ctf-pwn-justledger-sqlite-extension-free-list-lowbyte-format-string-chain.md) | verified | high | 2026-11-06 |
| [klang 编译器寄存器分配 spill 只替换 live interval 后半段：带 backedge 时 array/string 类型混淆 → GOT 泄露与 system 劫持](ctf-pwn-compiler-regalloc-spill-live-interval-array-string-confusion.md) | verified | medium | 2026-11-10 |
| [LC-3 风格 VM 逃逸：OP_LDR/OP_STR 用两个 16 位寄存器拼 32 位地址越界读写，malloc(0x20000) 经 mmap 紧贴 libc 固定偏移，读 libc 后 __free_hook=system 或 environ 栈 ROP](ctf-pwn-lc3-vm-escape-register-pair-oob-mmap-libc-adjacent.md) | verified | medium | 2026-12-15 |
| [length 输入溢出把索引数组下标改成负数 → 负偏移写 close@got，堆上 shellcode 拆 13 字节分块并用短 jmp 串联](ctf-pwn-length-overflow-index-negative-got-close-jmp-shellcode.md) | verified | medium | 2026-12-19 |
| [libpng 调色板对象 UAF + 页地址 oracle 绕过 safe-linking，六段中继到账本/议会](ctf-pwn-libpng-palette-uaf-page-oracle-six-stage-relay.md) | verified | high | 2026-11-06 |
| [libxml2 push parser dict 表越界写网关：DTD 错误回调把 dict->size 加 1，hash%129==128 的 entry.valid 落到相邻 s_2+4](ctf-pwn-xmlbridge-libxml2-dict-size-increment-oob-entry-valid.md) | verified | high | 2026-11-06 |
| [Linux 内核模块租约克隆 UAF：对象复用泄露内核基址/通道字段 → 栈枢轴 ROP commit_creds](ctf-pwn-linux-module-lease-clone-uaf-commit-creds-kpti.md) | verified | high | 2026-11-06 |
| [LLVM Pass PWN 通用定位与 C++ 编写 exp：RegisterPass 标识符、.data.rel.ro 虚表末项 runOnFunction、gdb 比对 mangled 函数名](ctf-pwn-llvm-pass-cpp-exp-workflow.md) | verified | high | 2026-12-13 |
| [LLVM Pass PWN：weaponlist 的有符号 char 下标回绕成负索引，改写相邻 score/cmd 全局指针，过 score 检查后 backdoor 执行 system(sh)](ctf-pwn-llvm-pass-signed-char-weaponlist-negative-index-pointer-overwrite.md) | verified | high | 2026-11-15 |
| [LLVM Pass 寄存器 VM 题：save/load 任意读写 + runc 任意调用，非 PIE opt 的 getenv@got 泄漏构造 system 并爆破 ASLR 半字节](ctf-pwn-llvm-pass-register-vm-got-leak-runc-system.md) | verified | high | 2026-12-13 |
| [LuaJIT JIT Spray：Array 索引成为 8 字节立即数，cargo 偏移跳入指令中部执行 shellcode 链](ctf-pwn-luajit-jit-spray-array-index-immediate-mcode-offset.md) | verified | high | 2026-11-15 |
| [many_note 堆溢出利用：反复 malloc 使 top chunk 被 free 且 top 指针前移到 tcache 结构前，改大 top size 后 malloc 进 tcache_bin 区写 __malloc_hook → tcache dup → one_gadget](ctf-pwn-heap-overflow-top-chunk-relocate-tcachebin-malloc-hook-onegadget.md) | verified | medium | 2026-12-16 |
| [MIPS 指令模拟器 pwn：lw/sw 不校验负地址可任意读写，改 __stack_chk_fail GOT 为 ret 跳过 canary，再栈溢出 ret2libc](ctf-pwn-mips-instruction-interpreter-lw-sw-negative-address-got-ret2libc.md) | verified | medium | 2026-12-21 |
| [mjs JS 引擎 foreign 类型下标越界：JSON.parse[idx] 任意相对读 / JSON.parse[idx]=val 字节写（idx 为 int，±2GB），泄漏 PIE/libc 后借 cs_log_file 伪造 FILE 做 FSOP，或 getMJS 取 mjs 对象恢复 mjs->dlsym 重新启用 ffi](ctf-pwn-mjs-foreign-getprop-oob-relative-rw-fsop-ffi-restore.md) | verified | high | 2026-12-15 |
| [mmap 自管理堆 + 无范围校验的任意 free：把带 vtable 指针的状态对象 free 进 fastbin 让 fd 覆盖首字段，vtable 指向预先 free 的伪造块，*(vtable+8) 中的 one_gadget 被菜单循环调用](ctf-pwn-mmap-heap-arbitrary-free-state-vtable-fastbin-onegadget.md) | verified | medium | 2026-12-20 |
| [mmapro：可控六参 mmap 以 MAP_FIXED|ANON|PRIVATE 覆零 libc 代码页，00 滑板落到 ret 后用栈上参数跳 gets 写 shellcode](ctf-pwn-mmapro-controlled-mmap-zero-page-sled-stack-args-rop.md) | verified | high | 2026-12-11 |
| [nginx 模块状态机 UAF → broker/vault 对象图 → 有符号字节码负索引读 → ROP 读 flag](ctf-pwn-nginx-module-state-machine-uaf-signed-bytecode-negative-index.md) | verified | high | 2026-11-06 |
| [note 数组负下标越界：view(-1) 泄露 copy relocation FILE*，create(-5) 覆写 puts@GOT 为 system](ctf-pwn-negative-index-note-array-copy-reloc-leak-got-system.md) | verified | high | 2026-11-06 |
| [Person 链表 null 字节溢出：fgets 多写 1 字节覆盖 next 低字节，重定向链表任意读 flag](ctf-pwn-linked-list-null-byte-next-pointer-lowbyte.md) | verified | high | 2026-11-07 |
| [PHP 扩展 Minclude 无长度限制 memcpy 栈溢出：/proc/self/maps 泄 libc/栈后 ROP 反弹 shell（mixture）](ctf-pwn-php-extension-minclude-stack-overflow-maps-rop.md) | verified | medium | 2026-11-08 |
| [PHP 扩展双堆块间接指针 + off-by-null：edit 任意地址写改 efree GOT 为 system 执行命令（PwnShell）](ctf-pwn-php-extension-heap-offbynull-efree-got-system.md) | verified | medium | 2026-11-08 |
| [PIE 开启但程序打印 main 地址并直接调用用户输入地址：泄露地址 + 偏移计算跳转后门函数读 flag](ctf-pwn-pie-main-leak-arbitrary-call-backdoor.md) | verified | high | 2026-12-11 |
| [protobuf 序列化输入的 PWN：先从二进制描述符还原 .proto 重建客户端，再打消息 size 字段驱动的 memcpy 栈溢出 ret2libc](ctf-pwn-protobuf-stdin-schema-recover-size-memcpy-stack-overflow.md) | verified | medium | 2026-12-13 |
| [pwn 猜数校验绕过：栈溢出覆写 rand 种子为 0/已知值，用同版本 libc 复现随机序列](ctf-pwn-seed-overwrite-rand-sequence-replay.md) | verified | high | 2026-12-13 |
| [PWN 盲外带 DNS 递归查询：溢出后用 libc_csu 型 call(r12,rdi,rsi,rdx) 调用链把 ./flag 字节拼进 hostname 交解析器，查询递归到攻击者权威域名从日志取回](ctf-pwn-dns-recursive-exfil-rop-hostname-authoritative.md) | verified | medium | 2026-12-19 |
| [Pwn 题 JSON 交互逆向：从 null/true/false、引号与 {[ 分支及 ,/} 闭合校验识别 JSON 输入并构造合法请求](ctf-pwn-json-input-parser-reversing.md) | verified | high | 2026-11-11 |
| [read 返回值作下标补 NUL 的 off-by-null：读满 32 字节把相邻认证标志 v5 清零，auth 失败也进 readMeme 读 flag](ctf-pwn-read-return-index-offbynull-auth-flag-bypass.md) | verified | high | 2026-12-17 |
| [Redis 模块多级 UID 隔离链：对象复用泄密、有符号索引写 route 头、负索引读控制块、tcache safe-linking 投毒与六层隧道](ctf-pwn-redis-module-multi-uid-chain-signed-index-tcache-tunnel.md) | verified | high | 2026-11-06 |
| [register_printf_function 虚拟机逃逸：负 eip 执行 vm_data 字节码、负索引越界改结构体指针后栈迁移进沙箱 ORW ROP](ctf-pwn-printf-handler-vm-negative-eip-data-oob-escape-rop.md) | verified | high | 2026-12-13 |
| [RISC-V Pwn 分析与调试环境：Ghidra 反编译 + qemu-riscv64 用户态 -L/-g + gdb-multiarch/gef，兼 jal/ra 调用约定](ctf-pwn-riscv-qemu-user-ghidra-gdb-workflow.md) | verified | high | 2026-11-18 |
| [RISC-V qemu-user 堆溢出 + tcache 投毒 __free_hook：echo 指针累加越写，free 触发堆上 shellcode](ctf-pwn-riscv-qemu-user-echo-heap-overflow-tcache-freehook-shellcode.md) | verified | high | 2026-11-18 |
| [RISC-V qemu-user 栈溢出 + 固定堆地址 ret2shellcode：echo 堆写 RISC-V shellcode，覆盖 ra 跳堆地址执行](ctf-pwn-riscv-qemu-user-echo-stack-overflow-ret2heap-shellcode.md) | verified | high | 2026-11-18 |
| [RLE 解压器信任文件头长度与 ASCII 和校验：伪造 sum 令 decode 越界写覆盖下一 chunk size，encode 当 free 用后 unsorted 泄地址、tcache 投毒 __free_hook](ctf-pwn-rle-decode-forged-length-sum-chunk-size-overlap-freehook.md) | verified | medium | 2026-12-10 |
| [Rust Vec/VecDeque UAF 全链：delete 只 free 不清 len 保留 Vec 元数据，View 复用为任意读 → tcache 投毒到栈改返回地址进后门](ctf-pwn-rust-vec-uaf-leak-environ-tcache-stack-backdoor.md) | verified | high | 2026-11-08 |
| [Rust 菜单题隐藏开关：id 的二进制位选择全局常量异或，等价 32 元 GF(2) 方程组用高斯消元解出开门 id](ctf-pwn-bitmask-xor-global-gate-gf2.md) | verified | high | 2026-11-08 |
| [SATool LLVM Pass PWN：save/takeaway/stealkey/fakekey/run 堆链表操作，tcache 耗尽取 unsortedbin 泄 main_arena，fakekey 偏移把 *heap_ptr 改成 one_gadget](ctf-pwn-llvm-pass-satool-heap-list-stealkey-leak-fakekey-onegadget.md) | verified | high | 2026-11-15 |
| [scanf 有符号整数回绕绕过上下界校验：输入 -2 使 v+16 落到 0..14 的合法区间触发 system("/bin/sh")](ctf-pwn-signed-int-wrap-range-check-system.md) | verified | high | 2026-11-09 |
| [scanf 长度输入溢出覆盖 printf 参数区：格式化字符串泄露堆地址并读取堆上 flag](ctf-pwn-scanf-overflow-printf-args-heap-flag-leak.md) | verified | medium | 2026-11-07 |
| [seccomp BPF 兜底只查 args[0]&0xff：低字节 < 7 就 return ALLOW，任意系统调用只要首参低字节小（rdi=0x605000 → 0x00）即可通过 → open(".")+getdents(0x4e)+write 的 ls shellcode 列出 flag 文件名](ctf-pwn-seccomp-arg0-low-byte-lt7-allow-all-open-getdents-ls-shellcode.md) | verified | medium | 2026-12-20 |
| [servant 菜单堆题 UAF/重叠：name 缓冲与含 print_servant_content 函数指针的结构同堆，delete 后再 add 复用已释放块，先借 unsorted fd/bk 泄 main_arena+48 算 libc，再覆写函数指针为程序内置 secret（system("/bin/bash")）或 system + ";sh;" 触发](ctf-pwn-servant-uaf-funcptr-overwrite-secret-system.md) | verified | medium | 2026-12-20 |
| [Shellcode 白名单检测用 erase 删块却不回退循环索引：同一块连续输入两次即可保留非法字节，再用 openat+mmap+writev 绕过禁 read/write/open 的 seccomp](ctf-pwn-shellcode-whitelist-erase-index-skip-openat-mmap-writev.md) | verified | high | 2026-12-13 |
| [show_crew 负索引兜底分支泄露 libc：index ≤ -3 走 else 分支 printf("handler: %p", g_audit_log)，leak − 0x80e10 得 libc 基址](ctf-pwn-show-crew-negative-index-g-audit-log-libc-leak.md) | draft | high | 2026-12-25 |
| [Signal handler 栈溢出覆盖 rt_sigframe：SROP 两阶段 open/read/write 读 flag](ctf-pwn-signal-handler-rt-sigframe-srop-orw.md) | verified | high | 2026-11-06 |
| [srand(time(0)) 作为 hash 混淆密钥：本地同秒复算 rand 序列 + 指针特征校验（高 4 位/低 12 位）恢复 libc 基址](ctf-pwn-time-seed-hash-replay-partial-leak-libc.md) | verified | high | 2026-11-08 |
| [srand(time(0)) 时间种子伪随机预测：本地同秒复算 rand()%100+1 连过 99 次猜数关卡](ctf-pwn-srand-time-rand-sequence-prediction.md) | verified | high | 2026-11-11 |
| [srand(time(0)+常量) OTP 预测 + printf 格式化字符串写 BSS flag：复算一次性口令后用 %hn 把标志改非 0 读 report](ctf-pwn-srand-time-otp-predict-format-string-bss-flag-write.md) | verified | medium | 2026-12-17 |
| [strcmp 遇 NUL 截断的概率打法：输入以 \x00 开头变成空串，重连直到随机口令首字节恰为 NUL](ctf-pwn-strcmp-null-prefix-random-secret-retry.md) | verified | high | 2026-12-13 |
| [strlen(buf) 后 strncmp(s1,buf,n) 的 NUL 截断前缀 oracle：发送「已猜前缀 + \x00」使比较长度缩到前缀长度，逐字节爆出 secret](ctf-pwn-strlen-strncmp-nul-truncation-prefix-brute.md) | verified | high | 2026-12-17 |
| [strncmp 两个空串比较恒等 + 用户指定超大 n：猜「前 n 字节相等」校验通过后打印 n 字节栈缓冲，泄未初始化栈上的 libc/PIE/栈地址](ctf-pwn-strncmp-empty-string-large-n-stack-disclosure.md) | verified | high | 2026-12-20 |
| [tcache poisoning 改写全局 note 数组元数据：借相邻 size 字段伪造 chunk，把 data 指向 flagbuf 直接打印](ctf-pwn-tcache-poison-global-note-array-flagbuf-print.md) | verified | high | 2026-11-06 |
| [tcache UAF 回收已 free chunk 绕过 strncmp + printf("%s") 越界读 canary + ret2libc](ctf-pwn-tcache-uaf-reclaim-strncmp-bypass-printf-canary-leak-ret2libc.md) | verified | high | 2026-11-07 |
| [TCP 服务型栈溢出：栈迁移到预置 fd 的 gift 全局区，复用套接字描述符泄 libc 后 ORW 读 flag](ctf-pwn-tcp-server-fake-fd-gift-stack-pivot-orw.md) | verified | high | 2026-12-12 |
| [tickets 菜单堆题（glibc 2.23）：change 按可控 length 写 owner name 造成堆溢出；open 越界读泄堆与 puts/libc 地址，再溢出伪造相邻 ticket 结构把 puts 调用换 system 并用 /bin/sh 参数 getshell](ctf-pwn-heap-ticket-name-overflow-overread-puts-leak-owner-ptr-system.md) | verified | medium | 2026-12-16 |
| [typo：用户输入作 snprintf format 时用 %N$c 输出零字节绕过 \x00 截断，配合 tcache/unsorted 叠块 stdout 泄露与 __free_hook 投毒 getshell](ctf-pwn-snprintf-format-nul-bypass-tcache-overlap-freehook.md) | verified | high | 2026-12-10 |
| [UAF 重叠伪造 note 结构实现任意读：safe-linking 恢复堆地址 + 远程 ELF dynsym 解析 environ 扫栈取 flag](ctf-pwn-uaf-overlap-fake-note-aar-safe-linking-dynsym-environ-stack-scan.md) | verified | high | 2026-11-06 |
| [ulimit -s unlimited 触发 legacy 自底向上 mmap 布局：把自定义 mmap 堆的 arena 元数据越界从 guard 页改落到堆上，覆写 chunk 头获得任意地址读写](ctf-pwn-ulimit-stack-unlimited-legacy-mmap-layout-arena-overflow.md) | verified | medium | 2026-12-21 |
| [union 函数指针与加密状态指针共享内存：位掩码类型检查绕过 + 逆 RC4 KSA 在 S-box 缓冲区布置 shellcode](ctf-pwn-union-funcptr-encstate-alias-rc4-ksa-shellcode.md) | verified | high | 2026-12-14 |
| [vaultcache：Redis 模块 RDB 长度 off-by-8 破坏相邻 sds 头得到 64KB OOB，broker tcache 投毒与 jmp_buf 校验绕过转接 ledger](ctf-pwn-vaultcache-redis-module-rdb-off-by-8-sds-oob.md) | verified | high | 2026-11-06 |
| [VFS 模拟 inode 软链接权限漏洞：任意读写 + SROP ORW](ctf-pwn-vfs-inode-link-permission-srop-orw.md) | verified | high | 2026-11-05 |
| [VM pwn 全链：变长 opcode 驱动堆 UAF，largebin 泄 libc → tcache 劫持 environ 泄栈 → 再劫持返回地址写 ROP](ctf-pwn-vm-heap-uaf-largebin-environ-stack-rop.md) | verified | high | 2026-11-08 |
| [VM 只校验寄存器下标、把寄存器值当裸地址：无输出时用 realloc 旧栈残留指针取 libc/heap 基址并任意写 free_hook](ctf-pwn-vm-index-only-check-raw-address-realloc-residue-leak-freehook.md) | verified | medium | 2026-12-13 |
| [VM 合法指令集即攻击面：用 syscall opcode（rax/rdi/rsi/rdx 全可控）配合「取栈地址」opcode 绕过 PIE，纯字节码拼出 open/read/write，61 字节读出 flag](ctf-pwn-vm-syscall-opcode-stack-leak-61byte-orw.md) | verified | medium | 2026-11-09 |
| [VM 套堆题：用 case '3'/'5' 把寄存器映射成 heap(opt,size,ptr,size) 四参，借 data 段中转实现 add/free/edit/show 与 UAF 泄露](ctf-pwn-vm-opcode-heap-primitive-wrapper-uaf-leak.md) | verified | high | 2026-11-08 |
| [VM 操作数栈 push 无上界：越界回读 canary/返回地址并覆写栈帧，seccomp 下构造 ORW ROP](ctf-pwn-vm-operand-stack-index-unbounded-push-canary-leak-orw-rop.md) | verified | high | 2026-11-06 |
| [VM 操作数栈索引有符号下溢：负下标从 .bss 栈反向覆写 puts@GOT 为 system](ctf-pwn-vm-stack-index-signed-underflow-got-system.md) | verified | high | 2026-11-06 |
| [VM 解释器任意写 + 随机跳转：用泄露的 rip 爆破 libc rand 种子预测 V 跳转地址，写入 ORW shellcode 执行](ctf-pwn-vm-arbitrary-write-rand-seed-bruteforce-orw-shellcode.md) | verified | high | 2026-12-13 |
| [VM 越界读 + gdbstub 断点表的 calloc/free：set/del 断点让 8 字节块进入 fastbin，从 fd 泄露出堆指针并回推 code_base](ctf-pwn-vm-gdbstub-breakpoint-fastbin-heap-leak.md) | verified | high | 2026-12-20 |
| [VM 预检(parse)与执行(exec)不一致 + 自修改字节码：执行期改写 LDR/STR 立即数绕过偏移边界检查，得到越界读写](ctf-pwn-vm-self-modifying-bytecode-parse-exec-mismatch-oob-rw.md) | verified | high | 2026-12-20 |
| [VMPwn EasyVm：VM 指令可控索引堆越界写 + double free，借单字节打印/输入拼出 PIE/libc/heap 泄露与 __malloc_hook one_gadget](ctf-pwn-vmpwn-easyvm-oob-write-malloc-hook-onegadget.md) | verified | medium | 2026-12-09 |
| [web pwn httpd：请求路径 /"s"h 经 shell 引号删除拼成 /sh，绕过 "sh"/"bin" 子串黑名单并借 popen 的 sh 执行反弹 shell](ctf-pwn-httpd-shell-quote-splice-sh-bin-filter-popen.md) | verified | medium | 2026-11-08 |
| [XOR 洗过的可控 printf 格式串 + read(512) 栈溢出：按已知文件哈希反算 %195$p 泄 canary，静态链接 ROP system("/bin/sh")](ctf-pwn-xor-hashed-format-string-canary-leak-static-stack-overflow-rop.md) | verified | medium | 2026-12-17 |
| [万花筒：LLVM Kaleidoscope 编译器类 VM 用同名无 body 函数声明把 def 解析到 libc 符号，mmap+read 写 /bin/sh 后调 system](ctf-pwn-compiler-vm-kaleidoscope-bodiless-def-libc-symbol-system.md) | verified | medium | 2026-12-09 |
| [三字节 shellcode 长度限制下的比较 oracle 爆破：mov eax,edx;ret 把 flag 字节送入程序自身比较，逐位置枚举](ctf-pwn-three-byte-shellcode-compare-oracle-bruteforce.md) | verified | medium | 2026-12-14 |
| [三级 pwn 的内核阶段：内核 munmap 逐页 pfree(paddr,0x1000) 但模拟器 pfree(void*) 忽略 len → 跨页 munmap 后用户残留页别名新 mmap 的 MMU 表项 → 伪造 MMU 表把 0x217000 映射到物理 0（内核代码）→ read 覆写内核 → vmmcall 超级调用读 flag 文件](ctf-pwn-kvm-abi-pfree-len-ignored-dangling-mmu-table-forge-kernel-overwrite.md) | verified | medium | 2026-12-20 |
| [三级 pwn 的模拟器逃逸阶段：MMU 表物理记录就是模拟器 mmap 页的偏移、该页紧邻 libc-2.27.so → 伪造表项读写宿主 glibc → 泄 libc 基址与 argv → 栈上 ROP mprotect(stack,0x3000,7) 跳栈 shellcode](ctf-pwn-kvm-mmu-phys-offset-libc-adjacent-leak-argv-rop-mprotect-stack-shellcode.md) | verified | medium | 2026-12-20 |
| [不拼 int 0x80 gadget：溢出返回直接调用二进制自带的 syscall() 包装函数，用栈摆 (nr, a1, a2, a3) 先 read 后 execve](ctf-pwn-call-syscall-wrapper-function-read-then-execve.md) | verified | high | 2026-12-19 |
| [二进制内置 gdbstub：用 QEMU gdbstub.c 字符串指纹识别协议，按 $data#checksum 构造 RSP 包（M/Z0/z0/c）驱动内置 VM，并用断点+continue 模拟单步](ctf-pwn-embedded-gdbstub-rsp-protocol-vm-drive.md) | verified | high | 2026-12-20 |
| [伪堆题 Sequence table：负索引 show 泄 stdout/prctl@GOT，free 推进连续写游标覆盖 exit@GOT 为 what+5 栈迁移 gadget 接 ORW](ctf-pwn-sequence-table-negative-index-exit-got-pivot-orw.md) | verified | medium | 2026-12-12 |
| [保留 Canary 也能打：把 __stack_chk_fail 的 GOT 改成 leave;ret，溢出后用 jmp rsp 落地 shellcode](ctf-pwn-stack-chk-fail-got-leave-ret-jmp-rsp-shellcode.md) | verified | high | 2026-11-08 |
| [入口是 call rdx 且只收可见字符：用 AE64 以 rdx 为基址寄存器编码，openat+sendfile 精简 ORW 读 flag](ctf-pwn-visible-char-ae64-rdx-base-openat-sendfile-orw.md) | verified | medium | 2026-11-09 |
| [全保护 C++ 栈溢出多阶段：printf %s 越界读泄 canary/栈地址，2 字节部分覆盖返回地址重复位（1/16）抬栈，printf(read@got) 泄 libc，leave;ret 把栈迁到 buf 内 ROP 链执行 system](ctf-pwn-allprotect-cpp-multi-stage-leak-leave-ret-stack-raise.md) | verified | medium | 2026-12-15 |
| [全保护堆题组合链：%7$p 泄 canary + UAF show 泄 unsorted bin + 栈溢出 ret2libc](ctf-pwn-format-canary-uaf-unsorted-ret2libc-all-protections.md) | verified | high | 2026-11-06 |
| [全局数组 modify 越界索引（64 位回绕大下标）任意读写：.data 自指针泄 PIE，伪造 currency type 指针指向 malloc@got 泄 libc，再经 type[1]→type[0] 把 GOT 覆写为 one_gadget](ctf-pwn-bss-modify-index-wrap-self-pointer-pie-leak-type-pointer-got-onegadget.md) | verified | high | 2026-12-20 |
| [内容上限 0x50 够不到 __malloc_hook（需 0x70 块）→ 改打 GOT 区错位 0x40 假块（0x60306a，size 取邻近 GOT 字节）覆盖 __isoc99_sscanf@GOT 为 one_gadget；地址含 0x00 用 urllib.quote 百分号编码绕过 memo 禁 00](ctf-pwn-heap-content-size-cap-got-misaligned-0x40-fake-chunk-quote-nul-bypass-sscanf-got-onegadget.md) | verified | medium | 2026-12-20 |
| [内核模块 ioctl 暴露“任意内核地址 + 实参”调用并回显返回值：无 KASLR 下按 vmlinux 符号先调 prepare_kernel_cred(0) 取其返回的 cred 指针，再调 commit_creds(cred) 提权读 flag](ctf-pwn-kernel-module-ioctl-arbitrary-call-arg-return-chain-commit-creds.md) | verified | high | 2026-12-20 |
| [内核竞态 UAF：copy_to_user 缺页中断拉宽窗口泄 slab 地址 → mmap 占满 physmap 用 O_DIRECT 文件映射竞态改写空闲 slab → /dev/ptmx 分配 tty_struct 到可控 physmap（ret2dir）→ set_memory_x 跳内核 shellcode](ctf-pwn-race-copy-to-user-page-fault-slab-leak-physmap-ret2dir-tty.md) | verified | medium | 2026-12-15 |
| [凭据在本地逐字符比较且错在不同位置：用返回文案差异逐个字符爆破出用户名与密码，先进门再打后面的堆](ctf-pwn-login-char-by-char-prefix-brute-local-credential.md) | verified | high | 2026-11-09 |
| [十进制输入解析溢出检查写在乘 10 之前：末位可越界，32 位 long 输入 3294967296 回绕为负数使余额反增](ctf-pwn-getlong-check-before-multiply-overflow.md) | verified | high | 2026-12-20 |
| [协议型寄存器 VM Pwn 全链：11 个栈上寄存器未初始化残留 ELF 指针泄 PIE，calc 运算原语算出 GOT/RWX 段地址写 shellcode 劫持 fprintf GOT 触发，shellcode 循环 write 遍历 fd 规避随机 dup 的连接描述符](ctf-pwn-register-vm-protocol-uninit-stack-leak-rwx-got-fprintf-shellcode-fd-loop.md) | verified | high | 2026-12-20 |
| [单向链表堆题：重复 add 触发 fastbin dup，fd 改写为 BSS 链表头附近 0x4040b0-3，分配回 BSS 伪造节点指向 free@GOT 泄 libc，再写 system 并 free('/bin/sh')](ctf-pwn-singly-linked-list-fastbin-dup-bss-head-arbitrary-rw-freehook-system.md) | verified | medium | 2026-12-16 |
| [单字节 offset 校验 vs int 类型：负数/大偏移绕过 add 边界，libc 堆溢出 + stdin FSOP 栈迁移](ctf-pwn-byte-offset-check-int-heap-overflow-stdin-fsop.md) | verified | medium | 2026-11-06 |
| [单次任意字节写 + .text 段 RWX：把 jnz 的位移字节改成回跳 main 实现循环写入，写 shellcode 后再改位移跳过去](ctf-pwn-rwx-text-single-byte-arbitrary-write-patch-jnz-loop-shellcode.md) | verified | high | 2026-12-19 |
| [双 free 改写 stdin->_fileno 指向 open('/flag') 的 fd 3，栈溢出 partial overwrite 跳 _open 代码块，scanf/printf 回显 flag](ctf-pwn-stdin-fileno-redirect-scanf-open-flag.md) | verified | medium | 2026-12-14 |
| [反向越界写 GOT 但粒度被卡到 16 字节：先把 exit@GOT 改成菜单函数换取无限次写，再泄 libc 把 printf@GOT 改 system](ctf-pwn-got-write-granularity-exit-got-loop-ret2system.md) | verified | medium | 2026-11-09 |
| [只改 kind 不重分配导致类型混淆：chorus 写入越界覆盖相邻 exhibit 的 perform](ctf-pwn-type-confusion-reclassify-adjacent-oob-perform.md) | verified | high | 2026-11-06 |
| [只溢出 2 字节却已泄露栈地址：改 saved ebp 低位 + 后续 leave;ret 把栈迁回缓冲区，再跳后门拿 shell](ctf-pwn-two-byte-overflow-saved-ebp-leave-ret-stack-pivot-backdoor.md) | draft | medium | 2026-11-09 |
| [可见字符 + 每块 8 字节双限制：用 jne rel8 串起受限 shellcode 链，先 read 载入二阶段完整 shellcode](ctf-pwn-visible-char-shellcode-chain-rel8-two-stage-read.md) | verified | medium | 2026-12-14 |
| [可见字符白名单下 32 位 shellcode：push/pop 借现场值构造 execve 参数，xor 自修改把 74 39 写成 int 0x80](ctf-pwn-visible-char-shellcode-self-modify-int80.md) | verified | medium | 2026-12-14 |
| [命令白名单按 16 位 CRC 类哈希比对整条输入：在任意命令后追加 &&echo 三字符垃圾并爆破，使整条命令哈希碰撞进内置 8 个合法哈希值，绕过白名单执行任意命令](ctf-pwn-command-whitelist-16bit-crc-hash-collision-echo-suffix-bruteforce.md) | verified | high | 2026-12-20 |
| [命令过滤器命中黑名单即 goto 提前退出未写 NUL：借未初始化堆块残留拼出 ;sh 命令注入](ctf-pwn-filter-early-exit-no-null-heap-residual-semicolon-sh.md) | verified | medium | 2026-11-13 |
| [命令队列前缀校验 + NUL 截断绕过：比较只取 strlen(期望命令) 字节，槽位被溢写成 ls&sh 后 popen 执行拿 shell](ctf-pwn-command-queue-strlen-prefix-nul-slot-overflow-sh.md) | verified | medium | 2026-12-13 |
| [商店结算 32 位有符号 int 乘法上溢为负：total_cost 回绕成负数，余额扣减变增加后买下高价商品](ctf-pwn-store-price-multiply-int32-overflow-negative-balance.md) | verified | high | 2026-12-20 |
| [堆残留取 flag：启动时 flag 读入堆后 free，按 size class 重新申请并读未初始化内存](ctf-pwn-heap-residual-uninitialized-read-flag.md) | verified | high | 2026-11-06 |
| [多函数接力 fmtstr+栈溢出：%7$p 泄 rand 值算 v4 溢出目标、同栈帧复用把下一函数 v1 写成 0x6666、%11$p 泄 canary 后 ROP 调 system](ctf-pwn-multi-stage-format-string-frame-reuse-canary-rop.md) | verified | medium | 2026-12-17 |
| [字符串输入缓冲区紧贴返回地址：用可打印 ASCII 地址改写 ret，跳转失败时 +1 跳过 push ebp 序言](ctf-pwn-string-overflow-ascii-ret-skip-push-ebp.md) | verified | medium | 2026-12-13 |
| [字节白名单 shellcode：只用 imul/add/xor/xchg 构造 syscall，shmget/shmat 取 RWX 后 readv 二阶段 ORW](ctf-pwn-shellcode-byte-whitelist-imul-add-xor-shmget-orw.md) | verified | medium | 2026-11-06 |
| [字节码 VM 8 位有符号偏移越界写：反向改写相邻全局命令缓冲区触发 system RCE](ctf-pwn-bytecode-vm-signed-offset-oob-write-global-command-system.md) | verified | high | 2026-11-05 |
| [字节码沙箱边界取自输入头部：mem_size 与真实栈缓冲尺寸脱钩导致越界写与无泄漏 ROP](ctf-pwn-bytecode-sandbox-header-memsize-stack-oob-rop.md) | verified | high | 2026-11-06 |
| [寄存器与栈被全清空的极简 execve shellcode：借保留的 rdi 指向输入 buffer，mov al,59; add rdi,8; syscall 直接拿 shell](ctf-pwn-minishell-cleared-registers-rdi-residual-execve.md) | verified | high | 2026-11-08 |
| [已知 libc 基址 + 5 次任意单字节写劫持 exit 的 stdout 刷新：1 字节把 vtable 指针改到 libc 内另一张跳表，3 字节把该表 __overflow 槽里的 libc 指针改成 one_gadget，1 字节把 _IO_write_ptr 置 0xff 过检查](ctf-pwn-stdout-vtable-1byte-redirect-onegadget-writeptr-exit-flush.md) | verified | medium | 2026-12-20 |
| [拟态防御 32/64 双进程同 payload 栈溢出：溢出偏移差 8 字节（0x110/0x118），32 位 add esp,0xc;ret 跳过 64 位返回槽、64 位 add rsp,0xd8;ret 跳过 32 位 ropchain，\x00 填充让 puts 输出一致](ctf-pwn-mimic-dual-arch-single-payload-stack-overflow-rop.md) | verified | medium | 2026-12-15 |
| [按分钟派生 XOR 流 + 栈溢出 ROP：先泄 keystream 再编码 payload](ctf-pwn-time-keyed-xor-stream-stack-overflow.md) | verified | high | 2026-11-06 |
| [数组下标越界单字节任意读写：读保存的返回地址回推 PIE 基址，写 ROP 调 puts(puts@got) 泄 libc 后返回 main，再改写为 one_gadget](ctf-pwn-array-index-oob-byte-arb-rw-stack-rop-onegadget.md) | verified | high | 2026-12-16 |
| [数组尾下标 +1 越界覆盖循环下标：两轮构造越界打印泄 libc 再写返回地址 ROP](ctf-pwn-array-tail-offbyone-overwrite-loop-index-libc-leak-rop.md) | verified | high | 2026-12-12 |
| [无 gadget 栈溢出：fgets 写 rbp-0x80 + leave_ret 多级栈迁移，把 strlen_got 改成 puts_plt 借 strlen 调用泄露 libc 再 ROP](ctf-pwn-no-gadget-stack-pivot-strlen-got-puts-leak.md) | verified | high | 2026-12-12 |
| [无 libc 文件的 libc 版本识别：unsorted bin 泄 main_arena，用 __malloc_hook/__realloc_hook 固定偏移查 libc-database](ctf-pwn-libc-database-main-arena-hook-offset-identification.md) | verified | medium | 2026-11-07 |
| [无 show 堆题：snprintf 参数错位令用户输入作 format，%39$c 补零溢出造 tcache 重合指针，改 size 进 unsorted 后低 2 字节覆写 fd 指到 stdout 泄露，再打 __malloc_hook one_gadget](ctf-pwn-snprintf-format-nul-bypass-tcache-stdout-malloc-hook.md) | verified | medium | 2026-12-10 |
| [无 show 的 off-by-one 堆题：tcache 与 unsorted 叠块改 stdout 泄 libc，再 setcontext 走 mprotect+ORW 绕沙箱](ctf-pwn-offbyone-tcache-stdout-leak-mprotect-orw-sandbox.md) | verified | medium | 2026-11-08 |
| [无泄漏且无 pop rdi gadget 时，用 VM 越界读栈残留 libc 指针并算术自举 ROP](ctf-pwn-vm-arith-bootstrap-rop-residual-libc-pointer.md) | verified | high | 2026-11-08 |
| [无源码 ELF 二进制 patch 三种手法：LIEF 新增 segment、LIEF 覆写 .eh_frame（call hook / jmp hook）、IDA Keypatch Fill Range 写汇编——以给 double free 补丁 free 后 note[idx]=0 为例](ctf-pwn-awdp-patch-lief-ehframe-keypatch.md) | verified | medium | 2026-12-15 |
| [无自定义模块的内核 pwn 题定位考点：commit 定版本、README 提示定漏洞类型、.config 与 defconfig 对比找非默认攻击面](ctf-pwn-kernel-nday-identify-config-diff.md) | verified | high | 2026-12-14 |
| [无输出汇编类 VM 从 mmap 数据区取出栈指针，用加立即数指令把 __libc_start_main 改造成 one_gadget 写回返回地址](ctf-pwn-vmpwn-boom2-no-output-map-stackptr-onegadget-retaddr.md) | verified | medium | 2026-12-09 |
| [无附件远程 pwn：超长密码触发自带 panic 逻辑，fopen(argv[0]) 读出自身 ELF 回显以恢复二进制](ctf-pwn-panic-self-dump-argv0-binary-recovery.md) | verified | high | 2026-11-09 |
| [有符号比较放行负数长度放大 read + 受控 rbp 二次进入 printf：3 字节格式串限制下泄露 libc 再 ROP](ctf-pwn-signed-length-huge-read-rbp-reentry-format-leak-rop.md) | verified | high | 2026-12-12 |
| [有符号长度检查 + 无符号形参放大：负数长度逐字节读溢出栈，写空相邻密码登 root 后 ret2libc](ctf-pwn-signed-length-unsigned-param-amplify-password-blank-ret2libc.md) | verified | medium | 2026-11-08 |
| [未播种 rand 门控的栈数组越界：先改上界再写返回地址 ret2win](ctf-pwn-unseeded-rand-array-oob-bound-overwrite-ret2win.md) | verified | high | 2026-11-06 |
| [本地 glibc 环境修补：从 libc 提取版本、复制 ld/依赖并 patchelf 递归改 NEEDED](ctf-pwn-patchelf-local-glibc-dependency-pool.md) | verified | high | 2026-11-05 |
| [栈上 int 数组下标未校验：越界写覆盖返回地址跳转隐藏 print_flag](ctf-pwn-int-array-oob-index-ret-overwrite.md) | verified | high | 2026-11-06 |
| [栈偏移算不准时用同一个 jmp rsp gadget 铺满整个溢出区：rsp 落到哪一格都会滑到尾部 shellcode，配 openat+sendfile 的 ORW 读文件](ctf-pwn-shellcode-landing-jmp-rsp-repeat-padding-openat-sendfile.md) | draft | high | 2026-11-08 |
| [栈溢出 → 返回到 gets(bss) 写入 shellcode → 再返回 bss 执行（ret2gets + bss shellcode 两段式，绕 NX/短溢出）](ctf-pwn-ret2gets-bss-shellcode-two-stage.md) | verified | high | 2026-12-19 |
| [栈溢出把 double 变量覆盖为 0.1 的 IEEE754 位模式（0x3FB999999999999A）通过 v8 != 0.1 校验，进入 system("/bin/sh")](ctf-pwn-stack-overflow-double-0-1-ieee754-bitpattern-system.md) | verified | high | 2026-12-20 |
| [格式化串在 bss + alloca 随机挪栈：爆破栈布局后用「指针链」三步间接写，%20$hhn/%21$hn 把 printf@got 改成 system](ctf-pwn-fmtstr-bss-alloca-brute-pointer-chain-indirect-write.md) | verified | medium | 2026-12-19 |
| [格式化字符串 %N$s 直接读出栈上随机口令泄 libc：配合「两次输入相同即通过」的自证型认证码校验，进入 shell 溢出打 ret2libc](ctf-pwn-format-string-stack-secret-self-compare-auth-ret2libc.md) | verified | medium | 2026-11-09 |
| [格式化字符串无限 printf 循环链：劫持 dl_fini 回调跳回 main 读入循环 → %hn 任意写 + pop rsp 栈迁移 → adc [rbp+48h],edx 把 stderr 改成 one_gadget → __libc_csu_init 调用拿 shell](ctf-pwn-unprintable-format-string-loop-ret2main-stack-pivot-onegadget.md) | verified | medium | 2026-12-15 |
| [格式化字符串泄漏 + 用回显的「猜中数量」作 oracle 至多 256×3 次爆破 3 字节随机数：%x%x%x%lx 泄 ld.so 地址，任意读泄 canary，栈溢出 one_gadget ROP（AWD 攻击 exp）](ctf-pwn-format-string-correct-count-oracle-brute-random-canary-rop.md) | verified | high | 2026-12-20 |
| [每次只能写 8 字节片段时，用 E9 rel32 把 execve shellcode 拆段串成链，free GOT 劫持后整链执行](ctf-pwn-shellcode-chain-fragment-jmp-rel32-free-got.md) | verified | medium | 2026-12-14 |
| [浮点输入栈 PWN：构造十进制小数使 movss 写入的 float32 位模式等于目标值（如 0x4009f3），负数 size 无符号溢出无限写，覆盖栈底循环下标 i 直改 RIP](ctf-pwn-float-movss-bitpattern-negative-size-unlimited-write.md) | verified | medium | 2026-12-15 |
| [源码 assert 在远端二进制被编译去掉（NDEBUG）：用错误长度写探测是否 abort，依赖断言的校验不构成边界](ctf-pwn-remote-binary-assert-removed-ndebug-check-bypass.md) | verified | medium | 2026-12-20 |
| [漏洞在 fork 出的子进程里、canary 又已白送：把两轮读取数据一次性 send 完，才能覆盖到子进程的返回地址](ctf-pwn-fork-child-hidden-func-single-send-canary-overflow.md) | verified | medium | 2026-11-09 |
| [牌类游戏 throw_id 校验缺下界（且首轮放行 0）：负下标 cards[throw_id-1]=cards[throw_id] 把数组整体前移，将卡片字符推入紧邻其前的 .bss 文件名缓冲区](ctf-pwn-negative-throw-index-shift-overwrite-filename.md) | verified | medium | 2026-12-19 |
| [登录失败分支打印正确随机密码：二次登录绕过并执行命令](ctf-pwn-login-failure-prints-correct-password.md) | verified | high | 2026-11-06 |
| [登录循环下界取自输入缓冲末字节哨兵：name[8]=1 + scanf("%9s") 写满 9 字节把哨兵清零，下标从 0 起匹配 users[0]=admin 并使 user_num=0](ctf-pwn-sentinel-byte-loop-start-scanf-admin-login.md) | verified | medium | 2026-12-19 |
| [盲打格式化字符串：%n$p 定位栈 + %7$s+地址 dump 二进制，定位后门并覆写 printf GOT](ctf-pwn-blind-format-string-dump-binary-got-hijack.md) | verified | high | 2026-11-06 |
| [相邻 talks/gestures 数组 + 16 字节 fgets 溢出覆写函数指针表，借 gift gadget 调 system](ctf-pwn-adjacent-talks-gestures-function-pointer-overflow-gift.md) | verified | high | 2026-11-06 |
| [程序对输入逐字节自增 1 后再 call eax 执行栈上数据：预先减 1 编码 shellcode 即可落地](ctf-pwn-call-eax-stack-shellcode-byte-inc1.md) | draft | high | 2026-11-09 |
| [类 Brainfuck 字节码解释器栈指针无边界检查：任意字节读写 GOT 泄 libc，改 putchar GOT 为 one_gadget 后 putchar(0) 令 eax=0 触发](ctf-pwn-bytecode-interpreter-stackptr-unbounded-got-leak-onegadget-eax0.md) | verified | medium | 2026-12-17 |
| [组合原语绕 canary：任意地址清零 TLS canary + 任意地址加 5 把 alarm GOT 变 syscall，让 read 返回 59 控 rax 后 syscall execve](ctf-pwn-canary-zero-alarm-got-syscall-rax-read-execve.md) | verified | medium | 2026-12-12 |
| [结构体数组导出用固定 0xff memcpy 写 title(31)/description(127) 小字段：溢出覆盖相邻结构 size 字段为 0x300，delete 按该 size 从堆 memcpy 到栈无上限校验 → 栈溢出 ROP](ctf-pwn-struct-array-export-memcpy-title-overflow-size-field-delete-stack-rop.md) | verified | high | 2026-12-20 |
| [编译器类 VM 只允许一次函数调用，用局部变量地址算术定位 __free_hook 并写入 system 后 free("/bin/sh")](ctf-pwn-compiler-vm-boom1-localvar-address-arith-freehook.md) | verified | medium | 2026-12-09 |
| [翻转跳转偏移令控制流落入输入缓冲，仅 7 字节 pop 链（pop rax; pop rdx; pop rax; xor edi,edi; syscall）发起 read 读入二阶段 call-pop execve shellcode](ctf-pwn-jump-offset-flip-7byte-pop-read-bootstrap-execve.md) | verified | medium | 2026-12-20 |
| [自制编译器 struct 返回值用单寄存器传局部变量指针：stack use-after-scope 改写栈上指针变量实现任意写，barrier() 强制回写寄存器后劫持 $ra（SPIM/MIPS）](ctf-pwn-custom-compiler-struct-return-stack-uaf-arbitrary-write-ra-hijack.md) | verified | medium | 2026-12-11 |
| [自定义 32 位定长指令集 VM 的访存指令边界检查位宽不一致导致栈越界读写](ctf-pwn-custom-risc-vm-offset-width-mismatch-oob-rw.md) | verified | high | 2026-11-08 |
| [自定义 Befunge 类 VM 的 g/p 维度边界用 >rows/>cols：越界读写相邻全局变量泄露 flag](ctf-pwn-befunge-vm-gp-dimension-offbyone-global-oob-read.md) | verified | high | 2026-11-07 |
| [自定义 HTTP 服务把请求路径交给 popen：URL 编码空格注入系统命令并读取 flag](ctf-pwn-httpd-path-popen-command-injection.md) | verified | medium | 2026-11-08 |
| [自定义 malloc（类 ptmalloc 无 tcache/fastbin）的 memo 堆题：0x28 无 NUL 数据 strlen 溢出 → 伪造 prev_size/size 触发 unlink 得受限任意写 → 改 top_chunk 指针到 0x604038（借 0x604040 处值过 size 检查）→ 三连 Alloc 拿到 top_chunk 内存再指向栈 → 写返回地址跳堆 shellcode](ctf-pwn-custom-allocator-strlen-overflow-unlink-top-chunk-relocate-stack-shellcode.md) | verified | medium | 2026-12-20 |
| [自定义 VM 指令集 pwn：用 VM 内存读写改 GOT，exit 重启 + malloc one_gadget](ctf-pwn-custom-vm-opcode-native-memory-got-restart-onegadget.md) | verified | medium | 2026-11-06 |
| [自定义 VM 访存指令的有符号 dword 下标：负索引越界读写 bss 中 GOT/全局指针，把堆指针改到 free_hook-8 借 free 触发 system](ctf-pwn-vm-signed-index-negative-oob-freehook.md) | verified | medium | 2026-12-13 |
| [自定义 VM 越界寄存器索引劫持 handle_syscall：R13 写入控制字段后 syscall 变 system](ctf-pwn-custom-vm-oob-register-index-handle-syscall-hijack.md) | verified | high | 2026-11-11 |
| [自定义栈式 VM 解释器 Pwn：输入缓冲与 VM 栈在 mmap 区相邻（相差 0x34=52 字节），超长输入覆盖 VM 栈；用 VM 自带 opcode（base_stack/stack/push/syscall_eip 及 rdi/rsi/rax/rdx/syscall）按 syscall_eip = syscall_eip_start + 4*(imm+3) 的索引算术两段跳转，构造 push /sh、push /bin + rax=0x3b 的 execve](ctf-pwn-custom-vm-stack-overlap-syscall-eip-index-execve.md) | verified | medium | 2026-12-20 |
| [自实现栈上堆 Note 大小 -1 整数溢出：0 字节分配后结构体重叠覆写 Print 函数指针 getshell](ctf-pwn-custom-stack-heap-note-size-minus-one-overlap-funcptr-system.md) | verified | high | 2026-12-11 |
| [自研空闲链表 UAF + 不校验 next：任意地址分配并覆盖后端函数表](ctf-pwn-custom-freelist-uaf-unchecked-next-arbitrary-alloc-function-table.md) | verified | high | 2026-11-06 |
| [菜单堆题 delete 用栈上未初始化的局部指针 free：先 view 目标 chunk 让其指针留在栈上，再以不存在的标题触发 free 残留指针 → UAF → fastbin attack 打 __malloc_hook](ctf-pwn-heap-delete-uninitialized-local-pointer-free-uaf-fastbin-malloc-hook.md) | verified | medium | 2026-12-21 |
| [菜单堆题 double free 复用同一块：把函数指针表覆盖成 {"/bin/sh", system} 后由 show 间接调用拿 shell](ctf-pwn-double-free-funcptr-table-freehook.md) | verified | high | 2026-11-09 |
| [菜单堆题 UAF + 后门只改 next 低 4 字节：伪造 unsorted chunk 泄 libc → overlapping 打 __free_hook](ctf-pwn-uaf-low4byte-next-fake-unsorted-overlap-freehook.md) | verified | medium | 2026-11-07 |
| [菜单堆题 UAF + 堆溢出：unsortedbin 泄 libc 后 tcache 投毒 __free_hook 为 system](ctf-pwn-menu-uaf-heap-overflow-tcache-poison-freehook-system.md) | verified | high | 2026-11-07 |
| [菜单堆题 UAF 全局悬垂指针：delete 只清数组槽不清 g_last_viewed，create_action_template 同尺寸 malloc(0x68) 重占并借 0x48 读越界覆盖 handler → system("/bin/sh")](ctf-pwn-uaf-last-viewed-handler-action-template-reclaim-system.md) | draft | high | 2026-12-25 |
| [菜单堆题两条 libc 泄漏路线：伪造 0x80 chunk 入 unsorted 让 fd 带 libc／scanf 大输入临时 malloc(0x400) 把 fastbin 挤进 smallbin → 改 stdout FILE 泄漏 → fastbin dup 打 __malloc_hook 为 one_gadget](ctf-pwn-weapon-fastbin-unsorted-smallbin-stdout-leak-mallochook-onegadget.md) | verified | medium | 2026-12-15 |
| [菜单式任意 syscall 调用：用程序自带的调用号/参数选择功能直接 execve("/bin/sh",0,0) 拿 shell](ctf-pwn-syscall-menu-arbitrary-syscall-execve.md) | verified | high | 2026-12-13 |
| [菜单题双 case 分工：read 读满不补 NUL 的栈缓冲区经 printf %s 越界打印带出相邻 libc 指针，另一 case 的 memcpy 固定 0x100 覆盖 19 字节栈缓冲区 ret2libc](ctf-pwn-menu-nonul-printf-stack-overread-leak-memcpy-overflow-ret2libc.md) | verified | high | 2026-12-13 |
| [虚拟机解释器 save 偏移未校验：负偏移改写数据段指针指向 GOT，借 VM 内存读写把 puts 换成 system](ctf-pwn-vm-save-negative-offset-data-pointer-got-hijack.md) | verified | medium | 2026-12-14 |
| [记录结构函数指针 UAF + fastbin 复用：新字符串块落回旧 record 内存，「$0」与 system 覆写 print/free 指针，再 delete 触发 system("$0")](ctf-pwn-uaf-fastbin-reuse-record-funcptr-system-dollar0.md) | verified | high | 2026-12-19 |
| [负下标全局指针数组越界：改 stdout 泄 libc + 经 __dso_handle 两跳改写 __free_hook 为 system](ctf-pwn-negative-index-pointer-array-stdout-freehook-system.md) | verified | medium | 2026-11-07 |
| [负下标绕过 v1>256 上限检查 + 64*v1+2 下标 32 位溢出回绕：结构体数组越界定位任意地址；格式化字符串（过滤 n 只能泄）%47$p%26$p 泄 libc/栈后向栈写 system+/bin/sh 指针 ROP](ctf-pwn-negative-index-multiply-overflow-array-oob-format-leak-stack-rop.md) | verified | high | 2026-12-20 |
| [负数下标越界读取隐藏槽位 + cookie 编码函数指针改写](ctf-pwn-negative-index-hidden-slot-encoded-fptr.md) | verified | high | 2026-11-06 |
| [账单数组索引循环写栈：v2 与 v1[11] 重叠导致逐 32 位可控写，32 位 ret2libc](ctf-pwn-bill-array-index-loop-stack-word-write-ret2libc.md) | verified | low | 2026-11-07 |
| [输入 0 触发除零异常，进入 catch 分支里隐藏的 shell() 后门](ctf-pwn-cpp-exception-catch-hidden-shell.md) | verified | high | 2026-11-09 |
| [输入逐字节异或下标 (i+1) 后 call rdx 执行栈上缓冲：发送按 b[i]^(i+1) 预编码的 shellcode 即还原可执行代码](ctf-pwn-xor-index-encoded-shellcode-call-rdx.md) | verified | high | 2026-12-17 |
| [过期回收不清 sessions[] 导致 session/sink 重叠：stale 指针改二级函数指针](ctf-pwn-stale-pool-session-overlap-sink-double-indirect-call.md) | verified | high | 2026-11-06 |
| [配置编辑器双重指针误用：任意地址字符串写 + 对齐零字节写构造栈 ROP](ctf-pwn-double-pointer-arbitrary-write-aligned-zero-rop.md) | verified | medium | 2026-11-06 |
| [随机种子随返回值泄漏：srand(seed) 后把 seed 当初始资金返回，本地 srand(cash) 复算 rand() 序列连胜](ctf-pwn-srand-seed-returned-as-cash-predict-rand.md) | verified | high | 2026-12-20 |
| [随机菜单 note 堆题（glibc 2.23）：srand(time) 预测 rand()%4 规划跨天动作，借 add_note『tomorrow』残留链表节点制造 double free → fastbin dup 劫持 note 指针数组任意读写 → one_gadget](ctf-pwn-heap-srand-rand-predict-action-double-free-fastbin-note-array-onegadget.md) | verified | medium | 2026-12-16 |
| [零截断字符循环双拷贝叠加溢出：KEY/VAL 两段拷贝共用栈上 16 位索引变量，payload 恰好回写索引即可越过 0x200 改返回地址](ctf-pwn-zero-terminated-double-copy-index-overflow.md) | verified | medium | 2026-12-12 |
| [骰子猜数游戏 PRNG 预测：未调用 srand 的 rand() 初始序列固定（等同 srand(0/1)）、srand(time(0)) 用本地 libc 同步复算；自选 4 字节口令被当 TEA 密钥加密 flag，自解可得](ctf-pwn-unseeded-rand-time-seed-dice-predict-tea-chosen-key.md) | verified | high | 2026-12-20 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
