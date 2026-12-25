# 调试

## 这层是什么

断点、单步、内存与寄存器分析。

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
| [CDP 读取 JS 调用栈局部变量：Debugger.paused 的 callFrames/scopeChain + Runtime.getProperties(objectId)](code-analysis-dynamic-debugging-cdp-callframe-scope-local-variables.md) | verified | high | 2026-11-09 |
| [Delphi 注册对话框输入定位：DialogBoxParamW 回调 + GetDlgItem 条件断点 + GetWindowTextA](code-analysis-dynamic-debugging-delphi-dialog-getdlgitem-windowtext-locate.md) | verified | high | 2026-11-07 |
| [fork 型服务的 pwn 动态调试：ps 定位子进程 PID 后 gdb attach](code-analysis-dynamic-debugging-fork-service-ps-attach-child.md) | verified | high | 2026-12-12 |
| [GDB 强制驱动无法运行的样本：改 EIP 跳过 fork/pcap 初始化失败并手工构造数据包喂入核心处理函数](code-analysis-dynamic-debugging-gdb-eip-skip-init-fake-packet-drive-sample.md) | verified | high | 2026-11-13 |
| [IE ActiveX 控件方法定位：在 OLEAUT32!DispCallFunc 下断，单步 call ecx 进入控件方法实现](code-analysis-dynamic-debugging-activex-oleaut32-dispcallfunc.md) | verified | high | 2026-11-14 |
| [JDI 附加 JDWP 后按框架路由类取存活实例枚举 API 入口：classesByName + instances 给半自动代码审计收敛可达面](code-analysis-dynamic-debugging-jdi-route-instance-enumeration.md) | verified | high | 2026-11-13 |
| [OllyDbg 内存断点还原注册算法并写注册机：GetDlgItemTextA 定位输入缓冲，Name 大写 ASCII 累加 ^0x5678 与 Serial 十进制转整数 ^0x1234 比对](code-analysis-dynamic-debugging-ollydbg-memory-breakpoint-registration-keygen.md) | verified | high | 2026-11-09 |
| [OllyDbg 消息断点 + 代码段内存访问断点定位按钮序列号校验并写 keygen：GetWindowTextA 取 Name/Serial，((name[i]%10)^i+2)%10 与 serial[i]%10 逐位比较](code-analysis-dynamic-debugging-messagebreakpoint-code-section-memorybreakpoint-keygen.md) | verified | high | 2026-12-15 |
| [OllyDbg 爆破注册框：MessageBoxA 断点取栈返回地址定位关键跳转，je 改 jmp 后复制所有修改保存补丁](code-analysis-dynamic-debugging-ollydbg-messagebox-return-address-jcc-patch.md) | verified | high | 2026-11-09 |
| [OllyDbg 逆转注册表型注册验证：RegOpenKeyExA 断点定位注册表键，找出 f1(申请号)=f2(注册码) 两条加密对比函数并用逆函数写注册机](code-analysis-dynamic-debugging-ollydbg-regopenkeyexa-registry-registration-keygen-inverse.md) | verified | medium | 2026-12-21 |
| [PHP 扩展 pwn 远程调试：gdbserver 附加 Apache mod_php 进程，等 vuln.so 加载后按 zif_ 符号下断](code-analysis-dynamic-debugging-php-extension-apache-gdbserver-zif-symbols.md) | verified | medium | 2026-11-08 |
| [PIE+ASLR 下 gdb 按偏移下断：读 /proc/<pid>/maps 取映像首址、/proc/<pid>/mem 验 \x7fELF 得 ELF 基址，再 b *base+offset](code-analysis-dynamic-debugging-pie-proc-maps-mem-elf-base-gdb-breakpoint.md) | verified | medium | 2026-12-22 |
| [ptrace 多线程调试与代码注入要点：逐线程 attach、SIGSTOP 前信号回送、共享断点同步、借 libc 函数在目标栈上执行代码](code-analysis-dynamic-debugging-ptrace-multithread-attach-code-inject.md) | verified | high | 2026-11-17 |
| [QEMU 四种远程调试组合：user-mode/system-mode 分别接 IDA Remote GDB 与 gdb-multiarch](code-analysis-dynamic-debugging-qemu-user-system-ida-gdb-remote.md) | verified | medium | 2026-11-17 |
| [Qt+线程池定时器免杀样本动态调试：VirtualAlloc 断点抓内存 PE/shellcode，DeleteFileW 断点回溯 DllMain 线程](code-analysis-dynamic-debugging-qt-threadpool-timer-virtualalloc-deletefile-backtrack.md) | verified | medium | 2026-12-10 |
| [VBScript 引擎调试定位：VARIANT/SAFEARRAY 内存布局 + IsEmpty/IsObject/VarType/LenB 内建函数代理断点观察任意脚本变量](code-analysis-dynamic-debugging-vbscript-engine-variant-safearray-internal-breakpoint.md) | verified | high | 2026-11-18 |
| [VEH 隐形断点与动态补丁：AddVectoredExceptionHandler 捕获异常后改 CONTEXT 控制程序流程](code-analysis-dynamic-debugging-veh-invisible-breakpoint-dynamic-patch.md) | verified | high | 2026-11-07 |
| [VirtualProtect 运行时解密代码的 IDA 动态还原：断点执行解密后 U/C/P 重建函数](code-analysis-dynamic-debugging-virtualprotect-runtime-decrypt-ida.md) | verified | high | 2026-11-05 |
| [Vulhub Java 漏洞环境 JDWP 远程调试：Dockerfile 追加 -agentlib:jdwp 暴露 5005，IDEA Remote JVM Debug 断点跟踪漏洞链](code-analysis-dynamic-debugging-java-jdwp-vulhub-docker-remote.md) | verified | high | 2026-11-13 |
| [Win32 Crackme 启动动画绕过：CreateWindowExA 断点回溯主模块，GetTickCount + 0x7D0(2000ms) 计时循环 jbe 改 jnb 首次比较即退出](code-analysis-dynamic-debugging-crackme-splash-tickcount-jcc-bypass.md) | verified | high | 2026-12-15 |
| [WinDbg Preview 时空旅行调试（TTD）回退定位崩溃根因：录制 TTD 跟踪后用 dx @$cursession.TTD.Calls("模块!函数") 列调用、SeekTo()/p-/g- 回退到调用前，dds esp/dc 转储参数与结构体](code-analysis-dynamic-debugging-windbg-preview-ttd-replay-call-args-root-cause.md) | verified | high | 2026-12-20 |
| [WinDbg 崩溃栈回溯定位动态加载 DLL 内的溢出函数：dps 找栈上模块返回地址 + ub 反汇编 + sxe ld 模块加载断点 + 回溯函数开头](code-analysis-dynamic-debugging-windbg-crash-stack-backtrace-dynamic-dll-overflow-locate.md) | verified | high | 2026-12-14 |
| [Windows 消息断点：在 WndProc 分发处按 [ESP+8] 消息号拦截，定位按钮点击处理代码](code-analysis-dynamic-debugging-windows-message-breakpoint-wndproc-locate.md) | verified | high | 2026-11-09 |
| [Windows 用户态 dump + PDB 符号静态逆向：WinDbg 取模块基址与 main 符号地址，IDA 按相同地址反编译](code-analysis-dynamic-debugging-windbg-dmp-pdb-ida-address.md) | verified | medium | 2026-12-13 |
| [x64dbg 动态提取纤程 Loader 解密后的 shellcode：断点 ConvertThreadToFiber/VirtualAlloc/memcpy](code-analysis-dynamic-debugging-x64dbg-fiber-loader-shellcode-dump.md) | verified | high | 2026-11-05 |
| [x64dbg 动态调试破解密码校验：改寄存器/ZF 与二进制补丁绕过本地及服务端验证](code-analysis-dynamic-debugging-crackme-password-check-patch.md) | verified | medium | 2026-11-07 |
| [x64dbg 窗体 API 断点 + 调用堆栈回溯定位广告窗体创建调用点并 NOP 掉 call 指令去广告：导入表排除 MFC/QT 后对 CreateWindowExW 下断，CPU 视图 FF15 call 填充 NOP 后修补文件 dump，另用 Resource Hacker 改字符串](code-analysis-dynamic-debugging-x64dbg-createwindowexw-breakpoint-callstack-nop-call-ad-remove.md) | verified | high | 2026-12-15 |
| [内存断点：VirtualProtectEx 改页保护（PAGE_NOACCESS/PAGE_EXECUTE_READ）实现页级读写执行监视](code-analysis-dynamic-debugging-memory-breakpoint-virtualprotectex-page-protection.md) | verified | high | 2026-11-09 |
| [分片 shellcode 加载器：data_1..9.db 拼接 + 16 字节块 XOR 解密 + error.log 明文回退](code-analysis-dynamic-debugging-split-shellcode-file-loader-xor.md) | verified | high | 2026-11-05 |
| [多层编码 shellcode 还原：hex→RC4→ASCII85 解码链与 VirtualAlloc 断点转储](code-analysis-dynamic-debugging-multi-layer-shellcode-decrypt-dump.md) | verified | high | 2026-11-05 |
| [宏下载器三阶段动态分析：VBA 断点单步 + Process Hacker 抓短命 powershell.exe 命令行还原隐藏脚本 + ISE 执行解密函数 dump .NET 源码](code-analysis-dynamic-debugging-macro-loader-shortlived-powershell-commandline-capture.md) | verified | high | 2026-11-17 |
| [客户端软件加密配置还原：CreateFileA/ReadFile API 断点锁定密文缓冲区，内存访问断点定位逐字节 xor/add 解密循环（xor 0xBD + add 0x69）提取服务器地址](code-analysis-dynamic-debugging-ini-config-xor-add-decrypt-api-breakpoint.md) | verified | high | 2026-11-08 |
| [序列号数据约束性搜索：在假注册码 ±0x90 内存范围用 WinHex/OllyDbg 找真序列号（TraceMe 12121212→2470）](code-analysis-dynamic-debugging-serial-data-constraint-memory-proximity.md) | verified | high | 2026-11-08 |
| [异构架构二进制（PowerPC/ARM/AArch64/MIPS）的 QEMU user-mode 运行与 gdb-multiarch 远程调试环境搭建](code-analysis-dynamic-debugging-heterogeneous-arch-qemu-gdb-multiarch.md) | verified | medium | 2026-11-09 |
| [成功弹 Shell 的 Office 溢出样本动态回溯：bp WinExec 命中后看返回地址落在栈上（kb），对栈上 shellcode 下内存写断点（ba w4 需 4 字节对齐，地址 -1 修正）+ 动态模块加载断点断到拷贝点，回 IDA 确认 >=8 的判断失误](code-analysis-dynamic-debugging-winexec-bp-stack-return-memory-write-bp-overflow-locate.md) | verified | high | 2026-12-22 |
| [抓包 DevTools 自身 WebSocket 反推 Chrome DevTools Protocol 调用：id/method/params 与 result 逐条复现 UI 操作](code-analysis-dynamic-debugging-devtools-websocket-cdp-traffic-reverse.md) | verified | high | 2026-11-09 |
| [挖矿木马矿池地址提取：静态 IDA 字符串找 xmrig JSON 配置（algo/url 字段）+ 动态 x64dbg 对 ws2_32 网络 API 下断读 RCX](code-analysis-dynamic-debugging-miner-pool-address-extraction-static-xmrig-config-dynamic-getaddrinfow-breakpoint.md) | verified | high | 2026-11-08 |
| [无源码调试 Docker 中 Spring Boot fat jar：解压 BOOT-INF 依赖 + IDEA Remote JVM Debug](code-analysis-dynamic-debugging-springboot-fatjar-docker-remote-debug-no-source.md) | verified | high | 2026-11-13 |
| [未知 Office 溢出样本按行为动态定位：对执行释放 PE 的 API 下断见返回地址落在栈上，栈上找返回地址断回 mso，再对返回地址下内存写断点定位拷贝指令与 ecx 文档长度（栈帧 14h + jmp esp 7ffa4512）](code-analysis-dynamic-debugging-office-overflow-behavior-api-bp-return-addr-memory-write-bp.md) | verified | medium | 2026-12-22 |
| [未知 TCP 协议处理代码定位：IDA 沿 recv 交叉引用追到 recv_until 封装与唯一调用者，或调试器 bp recv 后对栈上接收缓冲区设 4 字节硬件断点断回数据消费函数](code-analysis-dynamic-debugging-recv-buffer-hardware-breakpoint-protocol-handler-locate.md) | verified | high | 2026-12-17 |
| [油猴脚本 @run-at document-start 提前 hook alert/console：动态生成型 XSS 无节点特征时靠调用栈定位真实生成函数](code-analysis-dynamic-debugging-userscript-document-start-hook-xss-sink-locate.md) | verified | high | 2026-11-20 |
| [硬件断点命中判别：DR6 的 B0–B3 区分硬件断点单步异常与 EFLAGS.TF 单步](code-analysis-dynamic-debugging-hardware-breakpoint-dr6-single-step-source.md) | verified | high | 2026-11-09 |
| [自解密 shellcode stub 逆向：lea 定位密钥与 payload、魔数取模循环就地 XOR、jmp 前 dump 并复刻生成](code-analysis-dynamic-debugging-self-decrypting-shellcode-stub.md) | verified | high | 2026-11-14 |
| [调试器里用 GetProcAddress 断点捕获动态解析的隐藏 API：读栈上函数名、Ctrl+F9 取 EAX 返回地址后下断](code-analysis-dynamic-debugging-getprocaddress-breakpoint-hidden-api.md) | verified | high | 2026-11-09 |
| [调试法 API 钩取：自写调试器在 API 入口写 INT3，断点处读改栈参数并回拨 EIP 重新执行（WriteFile 篡改案例）](code-analysis-dynamic-debugging-api-hook-int3-argument-rewrite.md) | verified | high | 2026-11-15 |
| [软件断点（CC/INT3）实现：首字节改写 0xCC、命中后恢复单步再回写，API/条件/消息断点皆同源](code-analysis-dynamic-debugging-software-breakpoint-int3-byte-patch.md) | verified | high | 2026-11-09 |
| [重建后门控制端时非阻塞 socket 第二次 recv 立即失败：两次 send 间加延时或配合调试器步过](code-analysis-dynamic-debugging-nonblocking-socket-second-recv-pacing.md) | verified | high | 2026-11-12 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
