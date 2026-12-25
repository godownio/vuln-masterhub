# Pwn

## 这层是什么

二进制漏洞利用与缓解绕过。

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

- [栈利用](stack/README.md) —— 栈溢出、ROP、ret2libc、SROP。
- [堆利用](heap/README.md) —— glibc 堆、UAF、double free、House of 系列。
- [格式化字符串](format-string/README.md) —— 任意读写、GOT 覆写与利用。
- [ROP](rop/README.md) —— ROP/JOP/COP、gadget 与链构造。
- [内核利用](kernel/README.md) —— 内核漏洞、提权、KASLR/SMEP/SMAP 绕过。
- [浏览器利用](browser/README.md) —— JIT、渲染引擎、沙箱与逃逸。
- [沙箱逃逸](sandbox-escape/README.md) —— 容器/浏览器/语言沙箱逃逸。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [32 位 setcontext gadget 利用：__free_hook 写 setcontext+39，[esp+4] 取 ucontext 指针，[eax+0x30] 恢复 esp 完成栈迁移，伪栈放 mprotect ROP + shellcode](binary-pwn-i386-setcontext-freehook-pivot-mprotect-shellcode.md) | verified | medium | 2026-12-15 |
| [32 位有符号整数加法溢出：两个正数相加回绕为负数绕过“正数且和负”校验拿 shell](binary-pwn-signed-int-add-overflow-negative-check-bypass.md) | verified | high | 2026-11-09 |
| [angr 符号执行自动生成缓冲区溢出 exploit：unconstrained 状态 PC 全符号化 + shellcode 入缓冲区/PC 指向缓冲区双约束求解 stdin](binary-pwn-angr-symbolic-aeg-buffer-overflow-constraint-solve.md) | verified | high | 2026-12-14 |
| [ARM32 无空字节 shellcode 手写：R7 放系统调用号 + SVC 调用约定 + Thumb 化 + sub/eor 归零 + strb 补空字节（execve 起 /bin/sh）](binary-pwn-arm32-thumb-execve-shellcode-null-free.md) | verified | high | 2026-12-17 |
| [ARM64 PAC 函数指针签名预言机：可写 BUILTINS + help 的 paciza 重签任意指针](binary-pwn-arm64-pac-function-pointer-signing-oracle.md) | verified | medium | 2026-11-06 |
| [AWDP UAF 二进制补丁：free 后清零全局指针槽，压缩代码区注入汇编修复](binary-pwn-awdp-uaf-patch-clear-pointer-slot.md) | verified | high | 2026-11-06 |
| [ELF COPY 重定位把共享库安全状态复制进主程序 .bss：越界写可翻转授权判定](binary-pwn-elf-copy-relocation-writable-security-state.md) | verified | high | 2026-11-05 |
| [fini_array 劫持执行 BSS shellcode：XOR 字节任意写 + 整数溢出维持循环，程序退出时夺取控制流](binary-pwn-fini-array-hijack-bss-shellcode.md) | verified | high | 2026-11-12 |
| [FortiOS SSL-VPN 堆溢出未认证 RCE（特大 Content-Length 触发）](fortios-sslvpn-heap-overflow-preauth-rce.md) | verified | high | 2026-11-08 |
| [Full RELRO 绕过：改写 libc 自身 .got.plt 的 strlen 槽为 one_gadget](binary-pwn-libc-got-plt-hijack-full-relro-bypass.md) | verified | medium | 2026-11-06 |
| [LearnX 控件 CMPGetWordScore 无界索引读：return this[index + 1141] 按页面输入索引读 this 对象内的数据/指针，造成信息泄露](binary-pwn-learnx-cmpgetwordscore-index-oob-read-leak.md) | verified | medium | 2026-12-18 |
| [libc GOT 信息泄露：getenv/putenv 内部依赖 strncmp，把 strncmp.got 改成 printf 打印环境变量/flag](binary-pwn-libc-strncmp-got-printf-env-leak.md) | verified | medium | 2026-12-13 |
| [libc GOT 进阶：strchrnul.got 填 plt0，改 GOT[1]/GOT[2] 跳 setcontext+32 并在 GOT 区伪造 ucontext 执行 execve](binary-pwn-libc-got-plt0-setcontext-ucontext-rce.md) | verified | high | 2026-12-13 |
| [libevent 服务全局 conn_state 溢出：伪造 bufferevent/evbuffer/reference chain，借 cleanup 回调链 open/read/write](binary-pwn-libevent-evbuffer-global-overflow-fake-chain-orw.md) | verified | medium | 2026-11-06 |
| [Linux i386 无空字节 execve("/bin/sh") shellcode 手写：xor 自归零 + mov al 写系统调用号去空字节、反向压栈 //bin/sh，int 0x80 得 25 字节](binary-pwn-i386-execve-shellcode-null-free.md) | verified | high | 2026-12-21 |
| [llama.cpp ggml-rpc-server F32 零步幅张量 + RMS_NORM 目标 nb[0] 不被内核读取：rpc_tensor_nbytes 只算 4 字节放行 rpc_in_buffer，memcpy 1024 字节写穿 16KB 堆缓冲区（CVE-2026-155920，PR #34105 未覆盖）](binary-pwn-ggml-rpc-f32-zero-stride-rms-norm-dst-nb-unchecked-heap-overflow.md) | verified | high | 2026-12-25 |
| [llama.cpp ggml-rpc-server 未认证 GRAPH_COMPUTE 零步幅 Q8_0 张量：nb[0]=0 令 rpc_tensor_nbytes 算得 0 跳过 rpc_in_buffer，DUP 按 34 字节 type_size 越界读写进程堆（CVE-2026-155920）](binary-pwn-ggml-rpc-zero-stride-tensor-nbytes-bypass-dup-oob-rw.md) | verified | high | 2026-12-25 |
| [MIPS(Lexra) 无空字节 connect-back shellcode：nor/slti/addi 构造 0x05/0x02/0 参数、syscall 0x40404 编码为 0x0101010c，socket→connect→dup2→execve("//bin/sh")](binary-pwn-mips-lexra-null-free-connectback-shellcode.md) | verified | high | 2026-12-18 |
| [PHP 5.2 hash_update_file UAF（MOPs-2010-001）：php_hash_register+0x2bf 的 call [edx+4] 被 pack('L',0x55555555) 控制 edx，配 addcslashes 信息泄露定位 shellcode](binary-pwn-php-hash-update-file-uaf-addcslashes-leak-edx-shellcode.md) | verified | medium | 2026-12-21 |
| [PHP 7.x json_encode/jsonSerialize 回调中 unset 同引用数组触发对象 UAF：$this 仍指向已释放 zend_object，转 zend_string 扩 len 得越界读写](binary-pwn-php-jsonserialize-dateinterval-object-uaf-zend-string-arbitrary-rw.md) | verified | medium | 2026-12-16 |
| [PHP VM 数组赋值副作用 UAF：error_handler 在 undefined notice 中 resize/reassign 数组，借 fakeZval 与 fake zend_string 构造任意读写](binary-pwn-php-zend-assign-dim-side-effect-uaf-arbitrary-rw.md) | verified | medium | 2026-11-10 |
| [PHP 扩展 numberGame：数组长度项设 0x80000000 越界读写，/proc/self/maps 泄模块/libc 基址后把 strlen GOT 低 4 字节改为 system](binary-pwn-php-extension-array-length-oob-strlen-got-system.md) | verified | medium | 2026-11-09 |
| [setuid 程序 GOT/PLT 惰性绑定劫持：任意 8 字节写覆写 puts@got.plt 为 system@plt（shell 可能降权）](binary-pwn-setuid-got-plt-lazy-binding-hijack.md) | verified | high | 2026-11-05 |
| [SNMP 自定义 MIB 标量 handler 数组下标只查上界（vla_str <= 29）不查下界：snmpset Index OID 写入负数索引后，snmpget/snmpset Device OID 即得 4 字节任意地址读/写](binary-pwn-snmp-mib-scalar-negative-index-arbitrary-rw.md) | verified | medium | 2026-12-17 |
| [TCP 发送缓冲区阻塞放大服务端 TOCTOU 竞态窗口：从概率竞争到接近 100% 命中](binary-pwn-tcp-send-buffer-block-toctou-race-window.md) | verified | high | 2026-11-06 |
| [Windows 插件认证的 SHA256 校验与 LoadLibrary 之间 TOCTOU：先让合法插件路径通过哈希校验，加载前把同一路径覆盖为恶意 DLL（Code Replacement Attack）](binary-pwn-windows-plugin-sha256-check-loadlibrary-toctou-replace.md) | verified | medium | 2026-12-21 |
| [WRT54G httpd 按 Content-Length 读入 .data 全局缓冲区：溢出覆盖连续可写段劫持 .extern strlen，MIPS ret2shellcode 反弹 shell](binary-pwn-httpd-data-segment-overflow-extern-strlen-hijack-ret2shellcode.md) | verified | low | 2026-11-17 |
| [仅一次任意写：改 libc GOT 中 _dl_runtime_resolve_xsavec 槽为 one_gadget，借 dlopen 惰性绑定触发](binary-pwn-libc-got-dl-runtime-resolve-onegadget-dlopen.md) | verified | medium | 2026-12-14 |
| [单字节任意写只覆盖 GOT 条目低 2 字节、直接指向程序内现成代码片段：memset@got→`call you_play` 变无限循环写，open@got→printf("flag: %s", buf) 片段泄 libc，exit@got→one_gadget，再改 check 变量在输/赢分支间切换取 shell](binary-pwn-stack-byte-write-got-code-snippet-loop-libc-leak-onegadget.md) | verified | medium | 2026-12-18 |
| [单字节任意写放大器：改 link_map->l_addr 让 write 永不绑定形成可重复一字节写，再经 DT_DEBUG 伪造符号解析泄 libc 并 FSOP 拿 shell](binary-pwn-single-byte-arbitrary-write-lazy-binding-dt-debug-fsop.md) | verified | medium | 2026-12-10 |
| [受限单字节代码写：把 leave 改成 push rcx; ret 形成循环 patch 并写入 shellcode](binary-pwn-single-byte-code-patch-leave-to-push-rcx-loop.md) | verified | high | 2026-11-06 |
| [多线程条件竞争绕过文件名校验：file_read 线程 strstr 检查后 sleep 5 秒再 open，主循环重入改写全局 buf 读 flag](binary-pwn-multithread-check-sleep-use-race-flag-read.md) | verified | high | 2026-12-13 |
| [整数输入被当指针解引用写 1 字节：把相邻缓冲区 NUL 终止符改成非零，printf %s 越界带出 bss 秘密](binary-pwn-int-as-pointer-byte-write-terminator-leak.md) | verified | high | 2026-12-14 |
| [无界 index 读取 BSS 指针数组越过数组尾：users[12] 取相邻可控 name 缓冲前 8 字节当 obj 指针，read(0, obj, strlen(obj)) 得到任意地址写，strlen 限长恰好可做 libc 指针 6 字节部分覆写](binary-pwn-bss-pointer-array-oob-index-adjacent-name-fake-ptr-read-strlen-arbitrary-write.md) | verified | high | 2026-12-21 |
| [符号检查遗漏 + 索引缩放回绕越界：uint64 0x800000000000000a 命中结构体相邻 dbus fd](binary-pwn-signed-index-scale-wrap-adjacent-fd.md) | verified | high | 2026-11-06 |
| [静态链接 ELF 的缓解缺口：无动态链接器使 GNU_RELRO 不生效、ET_EXEC 无 ASLR，.got.plt 仍可写可劫持（checksec 误报 Partial RELRO）](binary-pwn-static-elf-relro-aslr-missing-got-plt-writable.md) | verified | high | 2026-12-18 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
