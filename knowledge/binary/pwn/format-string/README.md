# 格式化字符串

## 这层是什么

任意读写、GOT 覆写与利用。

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
| [32 位全 RELRO 格式化字符串且 printf 后立即 exit：用 %hhn 覆盖 __kernel_vsyscall 指针槽（系统调用经 gs:0x10 取它）为 ret 0xb9 抬高栈，ROP 后用 int 0x80 直接 execve 取 shell](binary-pwn-format-string-i386-kernel-vsyscall-pointer-overwrite-exit-rop-int80.md) | verified | high | 2026-12-22 |
| [32 位非栈上格式化字符串：经 ebp 链两级跳板改返回地址、返回 BSS 中 shellcode](binary-pwn-format-string-nonstack-ebp-chain-bss-shellcode.md) | verified | high | 2026-11-14 |
| [4 字节格式化字符串只够 %8$p 泄栈 + 随机数门控的 0x90 读长栈溢出：写 shellcode 后返回到栈上地址](binary-pwn-format-string-4byte-stack-leak-rand-gated-ret2stack-shellcode.md) | verified | medium | 2026-12-13 |
| [64 位格式化字符串任意写 payload 布局：目标地址后置避开 \x00 截断、16 字节对齐后追加、按目标值升序写](binary-pwn-format-string-64bit-address-appended-align-ascending-write.md) | verified | high | 2026-12-14 |
| [aarch64 堆题 show 把堆内容直接当格式串：非栈上格式化字符串用栈上指针槽两级 %hn 把返回地址低 16 位改成后门](binary-pwn-format-string-aarch64-heap-nonstack-argslot-hn-return-low16.md) | verified | medium | 2026-12-13 |
| [DrayTek Vigor user_login.cgi 格式化字符串（CVE-2023-31447）：fid=101 将 src_ip/target_url 直接作 snprintf 格式串](binary-pwn-format-string-draytek-user-login-cgi-cve-2023-31447.md) | verified | medium | 2026-11-07 |
| [exit 利用面：任意写覆盖 libc 的 __libc_atexit 钩子为 one_gadget，程序退出时 RUN_HOOK 直接调用](binary-pwn-format-string-libc-atexit-hook-onegadget.md) | verified | high | 2026-12-14 |
| [exit_hook 劫持：把 _rtld_global 的 rtld lock/unlock 函数指针改成 system、_dl_load_lock 改成 /bin/sh（glibc < 2.34）](binary-pwn-format-string-exit-hook-rtld-global.md) | verified | high | 2026-11-06 |
| [FORTIFY _fprintf_chk 的 %n 可写段检测绕过：UAF 改堆上 seccomp 规则让 open('/proc/self/maps') 返回 ERRNO(0)，fopen 拿到 fd 0(stdin)，__readonly_area 读 stdin 伪造 maps 判格式串只读](binary-pwn-format-string-fortify-readonly-area-fake-maps-seccomp-fd0-bypass.md) | verified | high | 2026-12-19 |
| [glibc 2.29 tcache dup 改 __free_hook 为 printf：free 触发格式化字符串泄露栈地址后二次投毒写栈 ROP](binary-pwn-format-string-freehook-printf-stack-leak.md) | verified | high | 2026-11-07 |
| [i386 栈上格式化字符串缓冲区未 4 字节对齐：格式串尾部补 2 字节到对齐后再追加目标地址；先改 exit@got.plt 回 main 取得循环，用 %2$p 泄 _IO_2_1_stdin_ 得 libc，再把 printf@got.plt 改成 system](binary-pwn-format-string-i386-unaligned-buffer-exit-got-loop-stdin-leak-system.md) | verified | high | 2026-12-17 |
| [power_system 链：SHA256 比较被 0x00 截断绕过登录 + 格式串泄 libc，负索引越界写 _IO_2_1_stderr_ 经 _IO_wfile_seekoff 调 system("/bin/sh")](binary-pwn-format-string-sha256-null-truncate-negative-index-stderr-fsop.md) | verified | medium | 2026-11-09 |
| [printf 前一轮 signal(14, timeout) 在 RSI 残留指向 timeout 的指针，%s 解引用读出指针字节泄露 PIE 基址](binary-pwn-format-string-s-signal-residue-rsi-leak-pie.md) | verified | high | 2026-12-15 |
| [printf 只有可控格式串且无浮点实参时 al=0 跳过 xmm 保存，%a 从栈上未初始化 xmm 槽泄露出 libc 等地址](binary-pwn-format-string-a-uninitialized-xmm-save-leak.md) | verified | high | 2026-12-15 |
| [RC4 加密消息解密后直入 printf：%15$s 读 GOT 泄 PIE/libc，%15$hhn 六字节覆写 __free_hook 为 system](binary-pwn-format-string-rc4-decrypted-message-freehook-system.md) | verified | medium | 2026-11-08 |
| [RWX .text + 格式化字符串单字节代码补丁：init mprotect 代码页后，把 `call bye` 的 rel32 低字节改成 `call win`](binary-pwn-format-string-rwx-text-one-byte-call-instruction-patch.md) | verified | medium | 2026-12-13 |
| [scanf 作为格式化函数：%*s 抑制赋值吞下超长输入、%<idx>$lln 把读入计数写到目标指针（GOT）实现任意写](binary-pwn-format-string-scanf-suppressed-assignment-count-write.md) | verified | medium | 2026-12-13 |
| [scanf 无界写入覆盖相邻 .data 格式化字符串：把静态 printf 变成格式化字符串漏洞读写 flag](binary-pwn-format-string-scanf-overflow-adjacent-format-string.md) | verified | medium | 2026-11-06 |
| [Synology TC500 webd 格式字符串：改 HTTP 版本指针泄露内存 + 持久栈指针链任意读写 + __free_hook 劫持 RCE](binary-pwn-format-string-synology-tc500-webd-http-version-leak-freehook-rce.md) | verified | high | 2026-11-07 |
| [TEEgris STST 可信驱动任意读写到 RCE：ioctl 逐字节改栈上指针链 + %pU/%hn 任意读写 + 注册自定义 printf 格式规范劫持函数指针](binary-pwn-format-string-teegris-stst-driver-arbitrary-rw-custom-printf-rce.md) | verified | high | 2026-11-11 |
| [vsnprintf 格式化字符串无回显利用：%*d 以堆指针参数作宽度撑大 %n 计数、两轮参数槽植入把 puts GOT 写成堆 shellcode 地址](binary-pwn-format-string-vsnprintf-star-width-count-write-puts-got-heap-shellcode.md) | verified | medium | 2026-12-13 |
| [WASM/Emscripten 格式化字符串利用：va_list 指向线性内存可泄栈上/残留数据，fmt 尾部放地址或 2 字节溢出任意读，musl 位置参数约束下 %k$n 任意写](binary-pwn-format-string-wasm-emscripten-valist-arb-rw.md) | verified | medium | 2026-12-15 |
| [Windows 32 位栈上格式串：%x 序列定位自置栈指针，%.Nx 把 %n 计数精确调成栈上 shellcode 地址，%n 写入保存的返回地址 ret 到 shellcode](binary-pwn-format-string-windows-count-as-stack-address-n-write-ret2shellcode.md) | verified | high | 2026-12-21 |
| [一次性栈上格式化字符串：单次 printf 用两段 %n 写栈返回地址直达 one_gadget](binary-pwn-format-string-one-shot-stack-return-address-two-n-writes.md) | verified | medium | 2026-11-06 |
| [一次格式化字符串机会完成两处写入：顺序参数 %hn 建跳板指针后混用 N$ 定位 %hhn，配合 %hhn 只写总字节数尾字节技巧改返回地址为后门](binary-pwn-format-string-single-shot-dual-write-hhn-low-byte-trampoline.md) | verified | high | 2026-11-08 |
| [全保护格式化字符串：泄漏 PIE/libc/栈后用 %hhn 改返回地址重入 run，分轮在栈上布置 ROP 链](binary-pwn-format-string-full-protect-hhn-reenter-rop-staging.md) | verified | medium | 2026-11-13 |
| [单次栈上格式化字符串双目标写：把 .fini_array[0] 改成 main 制造第二次执行窗口，同时将 printf GOT 覆写为 system@plt（无 libc 泄露）](binary-pwn-format-string-single-shot-fini-array-restart-got-system-plt.md) | verified | high | 2026-11-10 |
| [单次非栈上格式化字符串：三级指针链把 printf 返回地址改回 read 造循环，再用 0x10000 高位截断逐字节写 one_gadget](binary-pwn-format-string-nonstack-single-shot-loop-high-byte-truncation.md) | verified | medium | 2026-11-08 |
| [客户端/服务端协议 action 字段作函数指针表索引越界落入 printf 分支：64 位栈上格式串偏移 15，%hhn 逐字节改 printf@got 为 system@plt，再发负载即命令](binary-pwn-format-string-protocol-action-index-oob-fallback-printf-got-system-plt.md) | verified | high | 2026-12-17 |
| [无地址泄露格式化字符串的自解锁：%n 把校验串 secret 首字节写成 0 使 strlen=0，逐字节比较循环 0 步即满足 v3==strlen(secret)，触发打印 /proc/self/maps 的泄露函数拿 PIE/heap/libc](binary-pwn-format-string-secret-null-terminate-bypass-check-unlock-vmmap-leak.md) | verified | high | 2026-12-19 |
| [有限次非栈上格式化：改循环条件扩充写入次数 + 两级指针 %hn/%hhn 逐字节写 ROP（AES 单块输入）](binary-pwn-format-string-limited-nonstack-loop-condition-byte-rop.md) | verified | medium | 2026-11-06 |
| [极短输入格式化字符串：%*s 动态宽度取自残留参数指针撑大输出，后续 %s 泄栈上 libc 指针完成利用](binary-pwn-format-string-star-width-pad-short-input-stack-leak.md) | verified | medium | 2026-12-13 |
| [栈上格式化字符串 0x10 字节限制：%10$p 泄露栈地址、%10$hn 改写指针搭链，%14$hn 覆写返回地址到后门](binary-pwn-format-string-stack-pointer-chain-return-address-backdoor.md) | verified | high | 2026-11-06 |
| [格式化字符串 %hn 向 RWX mmap 逐 2 字节写 shellcode：短跳回读 syscall 续写二阶段](binary-pwn-format-string-hn-rwx-mmap-shellcode-staging.md) | verified | medium | 2026-11-07 |
| [格式化字符串 %n 任意写四连：%n/%hhn 改写全局 magic 或 fmtstr_payload 覆写 GOT 劫持函数调用](binary-pwn-format-string-n-magic-overwrite-got-hijack-fmtstr-payload.md) | verified | high | 2026-12-18 |
| [格式化字符串 %n 覆写 GOT 表项劫持函数调用](binary-pwn-format-string-got-hijack.md) | verified | medium | 2026-11-05 |
| [格式化字符串一次泄露 Canary 与 libc 后带 Canary 栈溢出 ROP 取 shell](binary-pwn-format-string-canary-libc-leak-rop-system.md) | verified | high | 2026-11-05 |
| [格式化字符串一次泄露 Canary 与 PIE 代码指针，二次栈溢出 ret2text 后门](binary-pwn-format-string-canary-pie-leak-ret2text-backdoor.md) | verified | high | 2026-11-13 |
| [格式化字符串两次 `%hn` 改写全局 key 门禁，令程序把后续输入读入固定 RWX mmap 页执行 shellcode](binary-pwn-format-string-global-key-gate-two-hn-rwx-page-shellcode.md) | verified | medium | 2026-12-13 |
| [格式化字符串两级指针改返回地址链：借程序自带 mprotect 助手把固定页变 RWX，再返回到页内 NOP 滑板执行 ORW](binary-pwn-format-string-mprotect-helper-return-chain-orw.md) | verified | medium | 2026-12-13 |
| [格式化字符串分三次 short 写 __malloc_hook 为 one_gadget（glibc 2.31）](binary-pwn-format-string-malloc-hook-one-gadget.md) | verified | medium | 2026-11-06 |
| [格式化字符串定位参数偏移（AAAA.%p）后用 %N$s 读栈上校验值：猜随机数/密码门禁的泄露绕过](binary-pwn-format-string-stack-position-s-leak-random-password.md) | verified | high | 2026-12-18 |
| [格式化字符串泄露 Canary 后栈溢出调用文件复制函数写 authorized_keys](binary-pwn-format-string-canary-leak-ret2copy-authorized-keys.md) | verified | high | 2026-11-05 |
| [格式化字符串绕过前缀 % 过滤并用 %19$n 改栈上 read 长度变量：0xa0 定长读变 0x23a0，0x100 chunk 被堆溢出](binary-pwn-format-string-offset-bypass-n-read-length-var-heap-overflow.md) | verified | medium | 2026-12-18 |
| [格式化字符串黑名单绕过：先过滤后解码，\x25/\x24 还原 %/$ 触发泄漏](binary-pwn-format-string-decode-after-filter-bypass.md) | verified | high | 2026-11-06 |
| [盲打格式化字符串 dump 工程细节：64 位单页限制、printf GOT 不可用改打 strlen、地址后置 payload 覆盖 GOT](binary-pwn-format-string-blind-dump-64bit-page-limit-strlen-got.md) | verified | high | 2026-12-14 |
| [盲打格式化字符串不走 dump：%N$p 爆破找 libc 指针（低 3 位匹配 libc 偏移）、%p 泄栈定位返回地址槽，fmtstr_payload 字节写把返回地址改成 system 并在栈上放 /bin/sh](binary-pwn-format-string-blind-brute-np-libc-low12-stack-leak-ret-system.md) | verified | medium | 2026-12-18 |
| [盲打格式化字符串免 dump：%n$s 构造 leak(addr) 喂给 DynELF 动态解析 libc 与 system](binary-pwn-format-string-blind-dynelf-no-dump-libc-resolve.md) | verified | high | 2026-12-14 |
| [禁用 $ 的顺序格式化字符串泄漏：%p 走栈定位后把目标地址追加到格式串尾部成为第 15 个参数，%s 读出远端 flag](binary-pwn-format-string-sequential-leak-appended-target-address.md) | verified | high | 2026-11-09 |
| [菜单程序控制台输入直接作格式串：%p 一次泄 libc 与栈，第二轮 %hhn 逐字节把返回地址改成 one_gadget](binary-pwn-format-string-stack-leak-hhn-return-onegadget.md) | verified | high | 2026-12-14 |
| [过滤 p/s 的格式化字符串：%c/%hhn 改栈上 rbp 链低字节，%n 覆写返回地址到后门（1/16 爆破）](binary-pwn-format-string-filtered-p-s-hhn-rbp-chain-backdoor.md) | verified | high | 2026-11-11 |
| [非栈上格式化字符串小输入约束：借栈指针链两级 %hn 中转，覆写 printf GOT 为 system](binary-pwn-format-string-nonstack-pointer-chain-got-overwrite.md) | verified | medium | 2026-11-06 |
| [非栈上格式化字符串通解：借 .fini_array 重启与参数链循环 %hn 写返回地址](binary-pwn-format-string-non-stack-fini-array-loop-write.md) | verified | medium | 2026-11-05 |
| [非栈上格式化字符串：改写返回地址参数槽为 __free_hook，再经该槽多轮写入 one_gadget](binary-pwn-format-string-nonstack-argslot-freehook-one-gadget.md) | verified | high | 2026-11-14 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
