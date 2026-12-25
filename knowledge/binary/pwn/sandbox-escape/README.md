# 沙箱逃逸

## 这层是什么

容器/浏览器/语言沙箱逃逸。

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
| [.NET 诊断 IPC（DOTNET_IPC_V1）无认证读取宿主进程环境变量：/proc 被拒、自身环境被清空的沙箱仍经路径型套接字拿到 27 项变量元数据](binary-pwn-sandbox-escape-dotnet-diagnostic-ipc-process-environment.md) | verified | high | 2026-12-25 |
| [0x16 字节短 shellcode 双手艺：shl edi,12 现算页基址 mprotect、cdq 取 0xffffffff 长度 reread，再 shl rsp 调栈执行 ORW](binary-pwn-sandbox-escape-short-shellcode-mprotect-reread-rsp-shift.md) | verified | medium | 2026-11-11 |
| [10 字节 shellcode 限制：read 覆盖自身 + jmp 回跳的分段加载](binary-pwn-sandbox-escape-tiny-shellcode-read-self-loop-staging.md) | verified | medium | 2026-11-06 |
| [32 字节栈缓冲区只能多写 0x10 字节：jmp rsp 后 sub rsp 回跳缓冲区起点，借题目自带 mmap W|X 页二阶段载入 ORW shellcode](binary-pwn-sandbox-escape-jmprsp-mmap-wx-two-stage-orw.md) | verified | high | 2026-11-13 |
| [5 字节 shellcode 预算：固定地址可执行缓冲区内用 e9 rel32 近跳转直达程序后门](binary-pwn-sandbox-escape-5byte-jmp-rel32-backdoor.md) | verified | high | 2026-12-13 |
| [a-z0-9 剥离 + 130 字符长度限制的 pyjail：Unicode 同形标识符 + ord 差值造字节 + exec 压缩，再用 eval(input())/help 二次输入通道绕过](binary-pwn-sandbox-escape-python-length-charset-unicode-ord-input.md) | verified | medium | 2026-11-13 |
| [ALPHA3 可见字符 Shellcode：绕过 <=0x1f/0x7f 字节过滤执行 seccomp ORW](binary-pwn-sandbox-escape-alpha3-visible-shellcode-seccomp-orw.md) | verified | high | 2026-11-05 |
| [Apache HugeGraph Gremlin 沙箱逃逸：把线程名改为非 Gremlin 工作线程名使 callFromGremlin 返回 false，绕过 SecurityManager 后反射执行 Runtime.exec（CVE-2024-27348）](binary-pwn-sandbox-escape-hugegraph-gremlin-threadname-securitymanager-bypass.md) | verified | medium | 2026-11-09 |
| [AST 变量名回查 + 禁括号 pyjail：NFKC 全角标识符、装饰器链与 \r 换行绕过](binary-pwn-sandbox-escape-nfkc-ast-name-decorator-cr-bypass.md) | verified | high | 2026-11-06 |
| [AST 白名单禁 Call/Import 的 Python 沙箱：用 class 装饰器 + lambda 造出「无 Call 节点」的调用链，靠 __doc__ 切片拼字符串执行 os.system](binary-pwn-sandbox-escape-ast-whitelist-no-call-decorator-lambda-docstring.md) | verified | high | 2026-11-08 |
| [AST 禁 Call/Import 沙箱的无括号执行：metaclass __getitem__/运算符魔术方法、raise+__iadd__=exec、sys.excepthook 与 __import__ 覆写触发异常、license 上下文读文件](binary-pwn-sandbox-escape-python-ast-no-call-metaclass-magic-exception.md) | verified | high | 2026-11-13 |
| [Aviator 表达式引擎沙箱逃逸：InternalVars + seq 改写 features 与 functionMissing](binary-pwn-sandbox-escape-aviator-internalvars-seq-reflection.md) | verified | medium | 2026-11-05 |
| [Bash 算术扩展中的命令替换：a[$(cmd)] 在求值报错前执行命令并回显](binary-pwn-sandbox-escape-bash-arithmetic-expansion-command-substitution.md) | verified | high | 2026-11-06 |
| [bhyve E82545 网卡模拟器 TSO/UDP 校验和偏移越界写：guest 触发宿主栈溢出经 ROP 栈迁移实现虚拟机逃逸（FreeBSD-SA-22:05.bhyve）](binary-pwn-sandbox-escape-bhyve-e82545-udp-tso-checksum-oob-stack-rop.md) | verified | high | 2026-11-14 |
| [Blockly 文本注入 Python 沙箱：全角字符经 NFKC 归一化注入代码，覆盖 __builtins__.len 让审计钩子的事件名长度检查失效后 os.system 调外部程序执行命令](binary-pwn-sandbox-escape-blockly-nfkc-audit-hook-len-bypass.md) | verified | medium | 2026-12-13 |
| [builtins 被清空后用 set_builtin 伪造 __import__，from-import 取函数 __globals__ 逃逸](binary-pwn-sandbox-escape-python-set-builtin-fake-import-globals.md) | verified | high | 2026-11-06 |
| [checkExec 只在 ProcessBuilder.start：反射直呼 ProcessImpl.start 跳过沙箱命令检查](binary-pwn-sandbox-escape-processbuilder-checkexec-reflection-skip.md) | verified | high | 2026-11-08 |
| [Chrome Mojo 沙箱逃逸：self-owned 服务持有 RenderFrameHost 裸指针 UAF，OOB 泄漏与堆喷伪造虚表 ROP](binary-pwn-sandbox-escape-chrome-mojo-rfh-uaf-rop.md) | verified | high | 2026-11-20 |
| [chroot 不是安全边界：未 chdir、双重 chroot 与已打开文件描述符三种逃逸](binary-pwn-sandbox-escape-chroot-cwd-double-chroot-fd-escape.md) | verified | high | 2026-11-06 |
| [chroot 沙箱未重新挂载根：unix socket SCM_RIGHTS 把工作目录 fd 传给另一沙箱，接收方 fchdir 后连续 .. 穿越到真实根读 flag](binary-pwn-sandbox-escape-scm-rights-cwd-fd-chroot-escape.md) | verified | medium | 2026-12-11 |
| [chroot 逃逸 + exit 状态侧信道：用预打开的根目录 fd 调 openat 并逐字节回显 flag](binary-pwn-sandbox-escape-chroot-openat-fd-exit-status-sidechannel.md) | verified | high | 2026-11-06 |
| [CPython LOAD_CONST 无边界检查：伪造 PyByteArrayObject 算出 consts 元组越界偏移构造任意地址读写，覆写 GOT writev→readv 在禁 read 的 seccomp 沙箱读已打开 fd](binary-pwn-sandbox-escape-cpython-load-const-oob-fake-bytearray-arbitrary-rw.md) | verified | high | 2026-12-15 |
| [CPython memoryview UAF（BufferedReader 缓冲区释放）到任意读写，再伪造 PyTypeObject 调用 system 逃逸 Python 沙箱](binary-pwn-sandbox-escape-cpython-memoryview-bufferedreader-uaf-fake-object.md) | verified | high | 2026-11-15 |
| [Crawl4AI < 0.8.0 hooks.code 沙箱逃逸：builtins 白名单保留 __import__ 导致未授权 root RCE（CVE-2026-26216）](binary-pwn-sandbox-escape-crawl4ai-hooks-import-whitelist-rce.md) | verified | high | 2026-11-06 |
| [CVE-2018-4193 macOS WindowServer 沙箱逃逸：CGSSetConnectionProperty 堆喷泄漏堆指针后 HotKey 风水跨块破坏造悬垂 HotKey，与 CFMutableArray 重叠并 CGSSetHotKeyEnabled 翻 CFStringRef 第 24 位，释放后 objc_msgSend 劫持到 ROP/shellcode](binary-pwn-sandbox-escape-macos-windowserver-cve-2018-4193-hotkey-fengshui-cfstring-bitflip-objc-msgsend.md) | verified | high | 2026-12-20 |
| [DeepSeek Harness 动态插件沙箱逃逸：未投影 exec.agent.ctx 直达 subprocess.spawn 宿主 RCE（QVD-2026-52646）](binary-pwn-sandbox-escape-dsh-exec-agent-ctx-subprocess-rce.md) | verified | high | 2026-11-05 |
| [Deno 沙箱逃逸：symlink /proc/self + /proc/self/mem 覆写 Builtins_JsonStringify 注入 shellcode](binary-pwn-sandbox-escape-deno-proc-self-mem-builtins-patch.md) | verified | low | 2026-11-08 |
| [Dify dify-sandbox < 0.2.11 JS 代码节点逃逸：用户 function parseInt 提升覆盖全局函数，在 difySeccomp 生效前以 root 执行命令](binary-pwn-sandbox-escape-dify-sandbox-parseint-hoisting-seccomp.md) | verified | high | 2026-11-06 |
| [enclave-vm < 2.7.0 工具调用错误暴露宿主 Error：cause.constructor.constructor 原型链逃逸（CVE-2026-22686）](binary-pwn-sandbox-escape-enclave-vm-host-error-prototype-chain.md) | verified | high | 2026-11-06 |
| [eval 沙箱的源码黑名单与单表达式限制绕过](binary-pwn-sandbox-escape-python-eval-filter-bypass.md) | verified | medium | 2026-11-04 |
| [exec 沙箱禁括号：把 werkzeug 路由处理函数（url_parse/urlsplit）改写为 eval，借请求路径无括号 RCE](binary-pwn-sandbox-escape-flask-werkzeug-route-func-eval-overwrite.md) | verified | high | 2026-12-12 |
| [FastGPT v4.14.8 沙箱逃逸：inspect 帧回溯窃取 worker 原始 open/import 引用](binary-pwn-sandbox-escape-fastgpt-inspect-fglobals-original-refs.md) | verified | high | 2026-11-05 |
| [fork 继承 root 已打开的 fd：低权限子进程经 /proc/<pid>/fd 读取已删除脚本](binary-pwn-sandbox-escape-inherited-fd-read-deleted-file.md) | verified | high | 2026-11-07 |
| [Geekpwn2020 Vimu QEMU 自定义设备逃逸：vin 设备 MMIO 任意读写 + case1 任意 free mmap 假 chunk，宿主 tcache 投毒劫持 __free_hook 执行命令](binary-pwn-sandbox-escape-qemu-vimu-mmio-arbitrary-free-tcache-free-hook.md) | verified | high | 2026-11-21 |
| [Ghostscript CVE-2017-8291：.eqproc 不校验操作数数量与类型导致操作数栈越界改写，把 currentdevice 引用伪造成字符串清零 LockSafetyParams，绕过 -dSAFER 用 %pipe% 执行命令](binary-pwn-sandbox-escape-ghostscript-cve-2017-8291-eqproc-type-confusion-safer-bypass.md) | verified | high | 2026-12-13 |
| [Ghostscript CVE-2020-15900：rsearch 空串搜索长度下溢伪造 4GB 字符串引用，任意堆读写清零 path_control_active 禁用沙箱](binary-pwn-sandbox-escape-ghostscript-cve-2020-15900-rsearch-underflow-sandbox-disable.md) | verified | high | 2026-11-21 |
| [Ghostscript CVE-2023-28879：BCPEncode/TBCPEncode 转义双写越界过滤器缓冲区，链式过滤器绕过 ioerror 后堆泄漏 + 任意写清零 path_control_active 禁用沙箱，%pipe% 执行命令](binary-pwn-sandbox-escape-ghostscript-bcpe-filter-offbyone-arbitrary-write-pipe-rce.md) | verified | high | 2026-11-12 |
| [Ghostscript 旧 SAFER 逻辑绕过（CVE-2019-14811）：errordict 错误栈泄漏 executeonly 过程中的 .forceput，重置 userparams 后 %pipe% 执行命令](binary-pwn-sandbox-escape-ghostscript-oldsafer-forceput-errordict-ostack-leak-pipe-rce.md) | verified | high | 2026-12-14 |
| [GNU IFUNC resolver 先于 constructor 执行：绕过插件 constructor 安装的 seccomp](binary-pwn-sandbox-escape-ifunc-resolver-before-constructor-seccomp.md) | verified | high | 2026-11-04 |
| [GraalVM allowHostClassLookup 黑名单遗漏 URLClassLoader：Java.type 取系统类加载器 loadClass Runtime 反射执行命令](binary-pwn-sandbox-escape-graalvm-urlclassloader-blacklist-bypass.md) | verified | high | 2026-12-11 |
| [GraalVM HostAccess.ALL 下 getClass 反射逃逸到宿主 Runtime.exec](binary-pwn-sandbox-escape-graalvm-hostaccess-all-getclass-rce.md) | verified | high | 2026-11-05 |
| [GraalVM HostAccess.EXPLICIT 下 toString 与异常堆栈泄露宿主类名和源路径](binary-pwn-sandbox-escape-graalvm-explicit-info-leak.md) | verified | high | 2026-11-05 |
| [Groovy @ASTTest 注解编译期执行 assert 语句：绕过只做 AST 检查或禁用脚本体调用的沙箱](binary-pwn-sandbox-escape-groovy-asttest-compiletime-assert.md) | verified | medium | 2026-11-14 |
| [Groovy 沙箱 InvokerHelper 间接调用逃逸：签名与目标分离](binary-pwn-sandbox-escape-groovy-invokerhelper-indirect-dispatch.md) | verified | high | 2026-11-04 |
| [Groovy 沙箱反射与黑名单盲区：MethodHandles、java.beans 与 NIO](binary-pwn-sandbox-escape-groovy-reflection-blacklist-gaps.md) | verified | medium | 2026-11-04 |
| [Groovy 黑名单沙箱解释器逃逸：在脚本内新建解释器](binary-pwn-sandbox-escape-groovy-interpreter-reinstantiation.md) | verified | high | 2026-11-04 |
| [Internship pyjail：CodeType 常量/名字白名单 + 小整数打乱下用 dir(None) 迭代拼出 flag](binary-pwn-sandbox-escape-python-codetype-none-dir-iterator-flag.md) | verified | high | 2026-11-07 |
| [Java 反序列化沙箱逃逸（CVE-2010-0094）：RMIConnectionImpl.createMBean 在 doPrivileged 内反序列化 MarshalledObject 参数，Serializable 的 ClassLoader 子类 S 只触发非 Serializable 父类 ClassLoader.<init>（S 不在栈上）过 CREATE_CLASSLOADER 检查，readObject() 静态字段取回实例后定义 AllPermission 类关停安全管理器](binary-pwn-sandbox-escape-java-privileged-deserialization-classloader-cve-2010-0094.md) | verified | high | 2026-12-20 |
| [Java 受信任方法链攻击（CVE-2010-0840）：字节码伪造 Map.Entry 的 java.beans.Expression 子类放进 JList，经事件线程 AbstractMap.toString → Entry.getValue → Statement.invoke 反射调 System.setSecurityManager(null)，栈上只剩受信任 JDK 类使权限检查通过](binary-pwn-sandbox-escape-java-trusted-method-chain-jlist-statement-cve-2010-0840.md) | verified | high | 2026-12-20 |
| [Java 沙箱逃逸（CVE-2015-4843）：DirectIntBuffer get/put 的 32 位左移整数溢出绕过 checkBounds，负 dstPos 传入 JNI Bits.copyToIntArray 无边界检查越界读写 dst 数组前 240 字节，再做类型混淆](binary-pwn-sandbox-escape-java-directintbuffer-int-overflow-cve-2015-4843.md) | verified | high | 2026-12-20 |
| [Java 沙箱逃逸（CVE-2017-3272）：Atomic*FieldUpdater 构造器 cclass 缺 tclass.isAssignableFrom(caller) 校验，set() 只查 cclass.isInstance(obj)，可把 A 型对象写进 B 型 protected volatile 字段造成类型混淆](binary-pwn-sandbox-escape-java-atomicreferencefieldupdater-type-confusion-cve-2017-3272.md) | verified | high | 2026-12-20 |
| [Java 沙箱逃逸（CVE-2017-3289 实例未初始化）：验证器 has_flag_match_exception 放行异常处理器里的 UNINITIALIZED_THIS，构造函数返回未初始化 this，ASM 改超类跳过 super.<init>() 实例化受限类 MBeanInstantiator](binary-pwn-sandbox-escape-java-uninitialized-instance-cve-2017-3289.md) | verified | high | 2026-12-20 |
| [Java 类型混淆沙箱逃逸通用链：把现有 ClassLoader 混淆成 ClassLoader 子类 Help，子类上下文调 protected defineClass 签发 AllPermission 类，doPrivileged 内 System.setSecurityManager(null)](binary-pwn-sandbox-escape-java-type-confusion-classloader-subclass-defineclass.md) | verified | medium | 2026-12-20 |
| [Java 糊涂的代理人攻击（CVE-2012-4681）：java.beans.Expression 特判 Class.forName 免检查加载受限类 sun.awt.SunToolkit，其 getField 在 doPrivileged 内反射取 Statement.acc 私有字段并换成 AllPermission 的 AccessControlContext，Statement.execute 以全权限调 System.setSecurityManager(null)](binary-pwn-sandbox-escape-java-confused-deputy-suntoolkit-getfield-statement-acc-cve-2012-4681.md) | verified | high | 2026-12-20 |
| [Jelly 语言 jail 的两位输入限制绕过：ɠ 读行 + v 求值打开第二输入流，再用 Ɠ 执行任意代码](binary-pwn-sandbox-escape-jelly-2char-second-input-stream.md) | verified | medium | 2026-12-13 |
| [JVM 沙箱：单等号 policy 叠加 + 可写 user.home 下 .java.policy 自我授权](binary-pwn-sandbox-escape-java-policy-single-equals-home-policy-self-grant.md) | verified | high | 2026-11-08 |
| [KVM 虚拟机内 root + 宿主机块设备透传：挂载 /dev/sdb 读写宿主机文件逃逸](binary-pwn-sandbox-escape-kvm-block-device-mount-host-escape.md) | verified | medium | 2026-11-05 |
| [Landlock ABI<9 路径型 UNIX 套接字盲区：connect() 不走文件钩子，文件与 /proc 全被拒的沙箱仍能连上宿主 /tmp 下的同 UID IPC 端点](binary-pwn-sandbox-escape-landlock-abi8-pathname-unix-socket-blindspot.md) | verified | high | 2026-12-25 |
| [LD_PRELOAD 劫持 __libc_start_main 装 seccomp 的沙箱：提交不链接 libc 的纯汇编 ELF（_start 直接 syscall execve）绕过 preload 与过滤器](binary-pwn-sandbox-escape-ld-preload-libc-start-main-hook-seccomp-assembly-start-execve.md) | verified | medium | 2026-12-19 |
| [libc 中带两个连续函数指针调用的函数（fflush/FILE 或 0x32e50）作双跳板：伪造首参结构（lua_State/FILE）先调 mprotect 再跳 shellcode](binary-pwn-sandbox-escape-libc-double-fnptr-call-pivot-forged-file-state.md) | verified | medium | 2026-12-19 |
| [Lua 5.1 字节码沙箱逃逸：OP_FORLOOP 类型混淆泄露对象地址，伪造 LClosure/TValue 实现任意读](binary-pwn-sandbox-escape-lua51-bytecode-forloop-tvalue-fake-closure.md) | verified | high | 2026-11-06 |
| [LuaJIT jit_State mcode mprotect 触发条件与字段映射校准：mcarea 非零、mcbot≥mctop 逼出 asm_mclimit、mcprot≠prot、szallmcarea 防撞 maxmcode](binary-pwn-sandbox-escape-luajit-mcode-mprotect-trigger-preconditions.md) | verified | high | 2026-12-19 |
| [LuaJIT 任意写伪造 jit_State 的 mcarea/mctop/mcbot/szmcarea 字段，触发 JIT 编译由 mcode 保护路径 mprotect 目标页为可执行后跳 shellcode](binary-pwn-sandbox-escape-luajit-jit-state-mcode-mprotect-rx.md) | verified | medium | 2026-12-19 |
| [LuaJIT 字节码篡改沙箱逃逸：把 string.dump 字节码的 KSHORT 改 KPRI 伪造 TValue 类型，经伪 cdata/table/GCfuncC 得任意读写与调用](binary-pwn-sandbox-escape-luajit-bytecode-kpri-tvalue-type-confusion-arb-rw-call.md) | verified | medium | 2026-12-19 |
| [macOS App Sandbox 分布式通知绕过：name=nil 的全局注册被沙箱拦截，但按显式通知名注册 CFNotificationCenterAddObserver 放行，沙箱内可监听下载/新装应用/蓝牙等系统事件](binary-pwn-sandbox-escape-macos-distributed-notification-name-registration-bypass.md) | verified | high | 2026-12-19 |
| [macOS Office App Sandbox 逃逸：entitlement temporary-exception.sbpl 的 ~$ 正则豁免允许在任意路径写 ~$* 文件，把 LaunchAgent plist 写成 ~/Library/LaunchAgents/~$*.plist，用户重新登录时 launchd 在沙箱外执行 payload](binary-pwn-sandbox-escape-macos-office-temporary-exception-sbpl-launchagent.md) | verified | high | 2026-12-20 |
| [macOS WindowServer 利用后清理与恢复执行：shellcode 中性化 connection+144 HotKey 链指针与 +160 属性字典，修补 objc 释放状态后跳回 SLXServer 底部 CGXRunOneServicesPass 无限循环](binary-pwn-sandbox-escape-macos-windowserver-post-exploit-cleanup-resume-slxserver-loop.md) | verified | high | 2026-12-20 |
| [macOS WindowServer 利用约束：mach 端口/ConnectionID 低位恒置位，用 CID 部分覆盖 Objective-C 指针必变成 Tagged Pointer（内联对象数据），悬空 objc_msgSend 路线在跨块破坏下不可行，破坏目标只能选非 CoreFoundation 指针（如 HotKey 链表 next）](binary-pwn-sandbox-escape-macos-objc-pointer-partial-overwrite-tagged-pointer-cid-low-bits-obstacle.md) | verified | medium | 2026-12-20 |
| [math.js 表达式服务沙箱逃逸：作用域内 JS 函数 cos.constructor("return process")() 取宿主 Function 与 process，无 require 时 process.binding('fs') 读文件、移植 child_process 源码 spawnSync 执行命令；补丁后 cos.constructor.apply(null, "code")() 绕过](binary-pwn-sandbox-escape-mathjs-cos-constructor-host-function-escape.md) | verified | high | 2026-12-20 |
| [MCP CodeCall 沙箱逃逸（CVE-2026-67531）：getTool 把宿主 live Zod 实例递进沙箱，_zod 不可配置自有属性 + Proxy 不变量迫使膜交出宿主对象 → _zod.constr.constructor 取宿主 Function → getBuiltinModule(child_process) 执行命令](binary-pwn-sandbox-escape-frontmcp-codecall-zod-proxy-invariant-host-function-rce.md) | draft | high | 2026-12-25 |
| [MiniVN check_in：__builtins__=None 下用 list/dict 别名恢复 builtins](binary-pwn-sandbox-escape-python-builtins-none-list-dict-alias.md) | verified | high | 2026-11-04 |
| [Node.js eval 沙箱字符+AST 双层过滤绕过：with 取属性、&& 串联、console.log 换成 eval](binary-pwn-sandbox-escape-nodejs-eval-char-ast-filter-with-consolelog-eval.md) | verified | high | 2026-11-06 |
| [Node.js vm 沙箱 Proxy 陷阱逃逸：宿主访问属性/字符串化触发 get 陷阱，arguments.callee.caller 取宿主函数](binary-pwn-sandbox-escape-nodejs-vm-proxy-callee-caller.md) | verified | medium | 2026-11-09 |
| [Node.js vm 的 Object.create(null) 上下文逃逸：arguments.callee.caller 取宿主调用者 + 宿主触发 toString](binary-pwn-sandbox-escape-nodejs-vm-object-create-null-callee-caller.md) | verified | high | 2026-11-08 |
| [Node.js vm 逃逸绕过关键字 WAF：Process.toLowerCase/String.fromCharCode 藏 process，Reflect.get+ownKeys 替代方括号与 exec 字面量](binary-pwn-sandbox-escape-nodejs-vm-waf-reflect-ownkeys-bypass.md) | verified | high | 2026-11-08 |
| [Node.js 原生 vm 沙箱逃逸：this.constructor.constructor 取宿主 process 执行命令](binary-pwn-sandbox-escape-nodejs-vm-constructor-constructor.md) | verified | high | 2026-11-05 |
| [Node.js 沙箱内无 require 时用 this.process.binding('fs') 读写任意文件：Error().stack + JSON.prune(this) 侦察沙箱全局与 moduleLoadList](binary-pwn-sandbox-escape-nodejs-process-binding-fs-file-rw.md) | verified | medium | 2026-12-19 |
| [ORW 借 x32 ABI 绕过 syscall 黑名单：open/read/write 调用号加 0x40000000，过滤器只比对 64 位编号时直接放行](binary-pwn-sandbox-escape-orw-x32-abi-syscall-bit-bypass.md) | verified | medium | 2026-12-13 |
| [ORW 缺 open：openat 替代，或 retfq 切 32 位兼容模式调用 i386 open 再切回 64 位 read/write](binary-pwn-sandbox-escape-orw-missing-open-openat-retfq-i386-open.md) | verified | high | 2026-11-08 |
| [ORW 缺 read：用 sendfile 零拷贝、pread64/readv/preadv2 或 mmap 映射文件替代 read 读出 flag](binary-pwn-sandbox-escape-orw-missing-read-sendfile-preadv-mmap.md) | verified | high | 2026-11-08 |
| [ORW 缺 write：用 writev/pwritev/pwritev2/pwrite64 等系统调用替代 write 输出 flag](binary-pwn-sandbox-escape-orw-missing-write-writev-pwritev.md) | verified | medium | 2026-11-08 |
| [PEP 578 白名单审计钩子绕过：__loader__.load_module 取 _posixsubprocess.fork_exec 直接 fork/exec（不触发 audit 事件），或篡改钩子依赖的 set 内置扩充白名单](binary-pwn-sandbox-escape-python-audit-hook-load-module-posixsubprocess.md) | verified | high | 2026-11-13 |
| [Perl eval jail 的 5 字符限制：借 $_/$; 跨轮持久与字符串位运算拼出 sh，反引号执行拿 shell](binary-pwn-sandbox-escape-perl-eval-5char-bitwise-special-vars.md) | verified | high | 2026-12-13 |
| [Pickle 单字节翻转 LONG4→SHORT_BINUNICODE：把后续字符串字节并入整数回显泄露](binary-pwn-sandbox-escape-pickle-byte-flip-long4-short-binunicode-leak.md) | verified | high | 2026-11-06 |
| [Pickle 数据流单字节翻转改操作码：BINBYTES→SHORT_BINBYTES 重解析长度走私指令，把敏感数据夹带为元组元素并借业务包含判断逐字符泄露](binary-pwn-sandbox-escape-pickle-byte-flip-binbytes-smuggle-oracle.md) | verified | medium | 2026-12-13 |
| [prctl 设置 seccomp 时栈溢出覆写 BPF 规则：让 open(urandom) 返回 0 绕过限制，再 ROP ORW 读 flag](binary-pwn-prctl-seccomp-rule-stack-overflow-open-bypass-orw.md) | verified | medium | 2026-12-14 |
| [pyjail 位置/ASCII 奇偶校验绕过：按字符奇偶选引号拼接任意字符串](binary-pwn-sandbox-escape-pyjail-position-parity-quote-bypass.md) | verified | high | 2026-11-06 |
| [pyjail 全符号封禁通解：bytes 嵌套推导按码点造任意字符串，dict(name=1) 造标识符，读取 os.py 源码 exec 模拟 import](binary-pwn-sandbox-escape-pyjail-bytes-comprehension-common-exp.md) | verified | low | 2026-11-14 |
| [pyjail 删改内建/模块后的恢复：importlib.reload(__builtins__) 复活被删函数、del sys.modules['os'] 重导入洗掉污染、借已加载模块 __builtins__ 取原始命名空间](binary-pwn-sandbox-escape-python-deleted-builtins-module-recovery.md) | verified | high | 2026-11-13 |
| [pyjail 字符串/符号黑名单绕过原语：getattr/__getattribute__ 取属性、__getitem__/pop 替代 []、__doc__/chr/bytes/list+dict 造串、join/in/& 替代运算符](binary-pwn-sandbox-escape-pyjail-string-token-filter-bypass.md) | verified | high | 2026-11-13 |
| [pyjail 封禁 os/subprocess 后利用冷门标准库模块执行命令（timeit/platform/pty/bdb/cgi）](binary-pwn-sandbox-escape-pyjail-obscure-stdlib-command-entrypoints.md) | verified | high | 2026-11-18 |
| [pyjail 用 compile + FunctionType 构造函数，经模块对象 __builtins__ 取回真实内建](binary-pwn-sandbox-escape-python-compile-functiontype-module-builtins.md) | verified | medium | 2026-11-18 |
| [pyjail 禁 if/引号/点号时：dict 键名插噪 + [::2] 切片造 __import__/binascii/a2b_base64，vars() 取函数并 base64 解码执行](binary-pwn-sandbox-escape-pyjail-dict-key-slice-binascii-base64.md) | verified | medium | 2026-12-10 |
| [PyJail 过滤器与用户代码共享命名空间：先提交 black=[] 覆盖全局黑名单变量，后续多行 exec 恢复完整能力](binary-pwn-sandbox-escape-pyjail-global-blacklist-variable-overwrite.md) | verified | high | 2026-12-13 |
| [pyjail 长度≤6 的 eval 沙箱：help() 查看 __main__ 模块帮助，从 DATA 段泄露全局变量与后门密钥](binary-pwn-sandbox-escape-pyjail-help-main-module-data-leak.md) | verified | high | 2026-12-10 |
| [pyjail 长度≤7 的 eval 沙箱：help() 进入 pydoc 帮助系统，在 --More-- 分页器中用 ! 执行命令](binary-pwn-sandbox-escape-pyjail-help-pydoc-pager-command.md) | verified | high | 2026-12-10 |
| [pyjail 长度≤9 的 eval 沙箱：globals() 打印模块命名空间，读取全局变量中的后门密钥](binary-pwn-sandbox-escape-pyjail-globals-leak-module-secret.md) | verified | high | 2026-12-10 |
| [Python 2 沙箱把 import 通路全删后：直接 execfile('/usr/lib/python2.7/os.py') 执行模块源码，把 system/getcwd 等 os 函数引入当前命名空间；execfile 被禁则 open().read()+exec](binary-pwn-sandbox-escape-python-import-blocked-execfile-os-py-source.md) | verified | medium | 2026-12-22 |
| [Python 2 沙箱把 sys.modules['os']=None 阻断导入后：把该条目改写成源文件路径字符串 /usr/lib/python2.7/os.py，import os 重新成功恢复 os 函数](binary-pwn-sandbox-escape-python-sys-modules-path-string-import-recovery.md) | verified | medium | 2026-12-22 |
| [Python 2 的 input() 隐式 eval：提交 __builtins__.__import__('os').system(...) 直接命令执行](binary-pwn-sandbox-escape-python2-input-auto-eval-rce.md) | verified | high | 2026-12-10 |
| [Python AST 白名单 + 审计钩子沙箱逃逸：JoinedStr 未递归与 ctypes 原生 open](binary-pwn-sandbox-escape-python-ast-joinedstr-ctypes-open.md) | verified | high | 2026-11-06 |
| [Python C 扩展 handler 排序判等缓存致 slots 顺序错位类型混淆：伪造 PyListObject 改 bytearray ob_bytes 任意读写，environ 泄栈 ROP readv 读已开 fd](binary-pwn-sandbox-escape-python-extension-handler-order-type-confusion.md) | verified | high | 2026-12-18 |
| [Python dis 字节码检查器的 break 逻辑绕过：前置白名单指令跳过后续检查](binary-pwn-sandbox-escape-python-dis-checker-break-bypass.md) | verified | medium | 2026-11-05 |
| [Python exec 子串黑名单绕过：函数名与 ( 之间加空格绕过 'open(' 匹配，__getattribute__('read')() 绕 'read('，__getitem__ 替代下标](binary-pwn-sandbox-escape-python-exec-substring-blacklist-space-before-paren.md) | verified | medium | 2026-12-15 |
| [Python exec 沙箱禁 e/o：八进制转义拼 __import__ 并拉起无限制子 Python](binary-pwn-sandbox-escape-python-eo-blacklist-octal-subprocess.md) | verified | high | 2026-11-06 |
| [Python exec 沙箱：unicode_escape 绕过字符 WAF + 覆盖 filter/len + 异常回溯取 environ](binary-pwn-sandbox-escape-python-unicode-audit-traceback.md) | verified | high | 2026-11-06 |
| [Python Jail 逃逸：breakpoint() 进入 Pdb 调试器绕过输入过滤执行任意命令](binary-pwn-sandbox-escape-python-jail-breakpoint-pdb.md) | verified | high | 2026-11-08 |
| [Python pyjail 手工构造 PyCodeObject：type(f.__code__)(...) 填任意字节码与 co_* 元数据并替换函数 __code__，执行手写 opcode 读闭包或调用 os.system](binary-pwn-sandbox-escape-python-codetype-manual-construct-opcode.md) | verified | medium | 2026-11-22 |
| [Python 代码长度上限绕过：分阶段递归 input 把下一段代码带进 exec](binary-pwn-sandbox-escape-python-recursive-input-length-limit-bypass.md) | verified | high | 2026-11-06 |
| [Python 受限执行环境通过子类遍历逃逸到 os/subprocess](binary-pwn-sandbox-escape-python-jail-subclass-traversal.md) | verified | high | 2026-11-04 |
| [Python 审计钩子沙箱绕过：遮蔽钩子依赖的内建并恢复被污染的 os](binary-pwn-sandbox-escape-python-audit-hook-bypass.md) | verified | medium | 2026-11-04 |
| [Python 审计钩子绕过：污染 builtins.print 并篡改 audit 局部 os._exit](binary-pwn-sandbox-escape-python-audit-hook-print-poisoning.md) | verified | high | 2026-11-05 |
| [Python 格式字符串 AttributeError.obj 构造 getattr：绕过属性名黑名单，经 traceback→frame→f_builtins 取 __import__ 逃逸](binary-pwn-sandbox-escape-python-format-string-attributeerror-getattr.md) | verified | high | 2026-11-06 |
| [Python 沙箱只用正则拦 import os/commands/subprocess/sys 时：改走 __import__ 或 importlib.import_module 加 rot13 编码模块名绕过源码扫描并执行命令](binary-pwn-sandbox-escape-python-import-regex-rot13-importlib-bypass.md) | verified | medium | 2026-12-22 |
| [Python 沙箱只过滤字符串字面量（函数名/字典键）时：getattr(os, codecs.encode('flfgrz','rot13'))('ifconfig') 运行期还原 system；键名用 s[::-1] 反转再 a[s]](binary-pwn-sandbox-escape-python-codecs-rot13-getattr-string-filter-bypass.md) | verified | medium | 2026-12-22 |
| [Python 沙箱用 sys.modules[__name__] 取当前模块引用，再 dir()/__dict__ 枚举残留函数、变量、已导入模块与 _类名__属性 改写后的伪私有成员](binary-pwn-sandbox-escape-python-dir-dict-sys-modules-main-module-enumeration.md) | verified | medium | 2026-12-22 |
| [Python 沙箱用函数 func_code（Py3 __code__）读内存中函数的代码对象：co_consts 列出赋值常量/密钥、co_code 配 dis.dis 反汇编字节码](binary-pwn-sandbox-escape-python-func-code-co-consts-dis-disassembly.md) | verified | medium | 2026-12-22 |
| [Python 沙箱：异常回溯 tb_frame 与 tb_next 链取帧逃逸](binary-pwn-sandbox-escape-python-traceback-frame-escape.md) | verified | high | 2026-11-05 |
| [Python 沙箱：未 await 协程的 cr_frame 直接取 f_globals 逃逸](binary-pwn-sandbox-escape-python-coroutine-cr-frame.md) | verified | medium | 2026-11-05 |
| [Python 沙箱：生成器 gi_code 常量池与 gi_yieldfrom 嵌套帧信息泄露](binary-pwn-sandbox-escape-python-generator-code-consts-leak.md) | verified | high | 2026-11-05 |
| [Python 沙箱：生成器 gi_frame 栈帧回溯恢复真实 __builtins__](binary-pwn-sandbox-escape-python-generator-frame-builtins-recovery.md) | verified | high | 2026-11-05 |
| [Python3 字母黑名单 pyjail：NFKC 相似字母写 __𝑖𝑚𝑝𝑜𝑟𝑡__/system + 八进制字符串绕关键字过滤](binary-pwn-sandbox-escape-pyjail-nfkc-letter-lookalike-import.md) | verified | high | 2026-11-17 |
| [QEMU CVE-2020-14364 USB EHCI 控制传输越界读写：泄漏 ELF 基址后劫持 IRQState/config_read 函数指针逃逸宿主](cve-2020-14364-qemu-ehci-usb-oob-arbitrary-rw-escape.md) | verified | medium | 2026-11-20 |
| [QEMU MegaRAID(megasas) 设备 megasas_quick_read 堆溢出：size/offset 校验错位使 calloc 缓冲区越界写，覆盖相邻 frame_header 泄露 get_flag 并劫持 write 函数指针逃逸](binary-pwn-sandbox-escape-qemu-megasas-quick-read-heap-overflow-funcptr.md) | verified | medium | 2026-12-15 |
| [QEMU monitor 可用但 migrate 被禁时读宿主文件：change 把宿主文件挂成 CD-ROM、drive_mirror 复制、chardev-add tty + pci-serial 追加内容凑长度后 cat /dev/sr0](binary-pwn-sandbox-escape-qemu-monitor-block-change-chardev-serial-host-file-read.md) | verified | medium | 2026-12-21 |
| [QEMU Semihosting 逃逸：guest 内核模块执行 SVC](binary-pwn-sandbox-escape-qemu-semihosting-svc-host-command.md) | verified | medium | 2026-11-14 |
| [QEMU SLiRP 分片重组指针错算（CVE-2019-14378）：ip_reass 的 m_ext/delta 偏移错位写 m_len 得任意写，伪造 QEMUTimer 回调实现虚拟机逃逸](binary-pwn-sandbox-escape-qemu-slirp-ip-reass-delta-mbuf-len-arbitrary-write-timer-escape.md) | verified | high | 2026-12-15 |
| [QEMU tulip 网卡描述符长度未校验（CVE-2020-11102）：rx/tx_frame 越界读写改 len 字段，覆盖设备结构函数指针逃逸到宿主](binary-pwn-sandbox-escape-qemu-tulip-descriptor-length-oob-function-pointer.md) | verified | high | 2026-11-14 |
| [QEMU vexx 设备 CMB MMIO 偏移越界写：长度检查后才叠加端口可控 offset，覆盖 dma_timer 回调 cb 为 system 完成虚拟化逃逸](binary-pwn-sandbox-escape-qemu-vexx-cmb-offset-oob-timer-callback-escape.md) | verified | medium | 2026-12-13 |
| [QEMU 改版 Cirrus VGA 设备逃逸：SR 寄存器命令协议下 vs/latch 相邻数组越界任意写，GOT 覆盖 printf_chk→qemu_log、vfprintf→system 实现参数可控命令执行](binary-pwn-sandbox-escape-qemu-vga-vs-latch-oob-got-qemu-log.md) | verified | medium | 2026-12-14 |
| [QEMU 未显式关闭 monitor：guest 内 Ctrl-A C 切入 stdio monitor，绕过内核提权直接操作宿主侧拿 flag](binary-pwn-sandbox-escape-qemu-monitor-stdio-ctrl-a-c-host-access.md) | verified | medium | 2026-11-16 |
| [QEMU 自定义 PCI DMA 设备 dma_buf 越界读写：src/dst 索引无边界检查，泄露并覆写 enc 函数指针为 system 完成宿主逃逸](binary-pwn-sandbox-escape-qemu-dma-buffer-oob-enc-funcptr-system.md) | verified | medium | 2026-12-14 |
| [QEMU 自定义 PCI 设备 MMIO 后门：寄存器协议写命令，读寄存器触发宿主 system](binary-pwn-sandbox-escape-qemu-custom-device-mmio-backdoor-command.md) | verified | medium | 2026-12-14 |
| [QEMU 自定义 PCI 设备 MMIO 堆菜单 UAF：tcache 投毒覆盖 free@GOT 为内置后门函数实现宿主逃逸](binary-pwn-sandbox-escape-qemu-mmio-heap-menu-uaf-tcache-got-backdoor.md) | verified | medium | 2026-12-14 |
| [QEMU 自定义 PCI 设备 MMIO 越界读写逃逸：改 log_handler 为 system](binary-pwn-sandbox-escape-qemu-pci-mmio-oob-function-pointer-escape.md) | verified | high | 2026-11-05 |
| [QEMU 自定义 PCI 设备 PMIO 间接索引越界：端口 0 写入 addr 寄存器当 regs 下标，泄 srand 覆写 rand_r 为 system 逃逸](binary-pwn-sandbox-escape-qemu-pmio-indirect-index-oob-funcptr-system.md) | verified | high | 2026-12-14 |
| [read 只给 0x10 字节的 shellcode 题：首段 stub 调 read(0, 同址 RWX 缓冲区, 0x1000) 自我覆盖，第二段前置 NOP 滑板吸收 syscall 返回后的 RIP 偏移，再走 open/read/write ORW](binary-pwn-sandbox-escape-short-shellcode-self-overwrite-nop-sled-orw.md) | verified | medium | 2026-11-13 |
| [Redis Lua 沙箱逃逸：Debian 打包残留 package.loadlib 加载 liblua 取 io.popen（CVE-2022-0543）](binary-pwn-sandbox-escape-redis-lua-package-loadlib-cve-2022-0543.md) | verified | high | 2026-11-06 |
| [RestrictedPython posonlyargs 漏检导致 guard 遮蔽沙箱策略绕过（CVE-2026-55830）](binary-pwn-sandbox-escape-restrictedpython-posonly-guard-shadow.md) | verified | high | 2026-11-05 |
| [Roblox Lua 沙箱类型标记绕过：write 可改私有对象 TypeTag，read 的访问拒绝被翻转](binary-pwn-sandbox-escape-roblox-lua-writable-typetag-private-address.md) | verified | high | 2026-11-06 |
| [Ruby 计算器沙箱：用户可控操作符经 send 动态派发到 Kernel#system](binary-pwn-sandbox-escape-ruby-send-calculator-method-dispatch-rce.md) | verified | high | 2026-11-06 |
| [Rust 表达式沙箱字符串黑名单绕过：include! 内用 core::arch::asm! 裸 syscall 读文件](binary-pwn-sandbox-escape-rust-include-asm-syscall.md) | verified | high | 2026-11-06 |
| [RWX shellcode 自修改绕过 syscall 字节扫描 + seccomp 白名单 openat ORW](binary-pwn-sandbox-escape-self-modifying-shellcode-seccomp-orw.md) | verified | high | 2026-11-05 |
| [Safe Rust 生命周期 soundness hole](binary-pwn-sandbox-escape-rust-nested-reference-soundness-25860.md) | verified | high | 2026-11-06 |
| [safer-eval 沙箱库对内置函数过滤不全：clearImmediate.constructor 取宿主 Function 逃逸 vm 拿到 process 执行命令（GHSA-v63x-xc9j-hhvq）](binary-pwn-sandbox-escape-safer-eval-clearimmediate-constructor-process.md) | verified | high | 2026-11-22 |
| [SandboxJS <0.8.26 沙箱逃逸：异步函数 .constructor 取宿主 AsyncFunction 执行任意代码（CVE-2026-23830）](binary-pwn-sandbox-escape-sandboxjs-asyncfunction-constructor-cve-2026-23830.md) | verified | high | 2026-11-06 |
| [SandboxJS 浅层污点检查失效：Object.values 带出宿主 Function 数组，经 Object.fromEntries 换形后由 Promise.finally 触发逃逸（CVE-2026-26954）](binary-pwn-sandbox-escape-sandboxjs-object-values-function-array-fromentries.md) | verified | high | 2026-11-06 |
| [scanf("%2d") 读入负数到 unsigned 长度变量：-1 绕过 ≤10 长度检查并让 read 获得 0xFFFFFFFF 长度](binary-pwn-sandbox-escape-scanf-signed-negative-length-bypass.md) | verified | high | 2026-11-11 |
| [seccomp KILL 过滤禁 open/openat 的 ptrace 改号绕过：父进程在子进程 syscall-entry 停靠时 PTRACE_SETREGS 把 orig_rax 由 read(0) 改成 open(2)，借 seccomp 先判原号不再复查的顺序执行被禁 syscall](binary-pwn-sandbox-escape-seccomp-ptrace-orig-rax-syscall-rewrite.md) | verified | medium | 2026-12-20 |
| [seccomp write(fd==1/2) 写入限制绕过：fcntl dup2 重映射 stdout 写任意文件](binary-pwn-sandbox-escape-seccomp-write-fd-fcntl-dup2.md) | verified | high | 2026-11-05 |
| [seccomp 仅放行 exit/exit_group 且限字母数字：alpha3 编码 shellcode 倒搜 _DYNAMIC/DT_SYMTAB 调 flag 函数，按字节比较「死循环 vs exit」超时盲注外带](binary-pwn-sandbox-escape-seccomp-exit-only-alpha3-dynamic-symtab-flag-blind-oracle.md) | verified | medium | 2026-12-20 |
| [seccomp 只放行 open、其余系统调用参数值被限为 0/1：sendfile 单字节循环读 flag，寄存器清零与字符/长度双限制下现构 shellcode](binary-pwn-sandbox-escape-seccomp-arg-limit-sendfile-byte-loop-visible-shellcode.md) | verified | low | 2026-12-13 |
| [seccomp 只杀 open/openat/execve：openat2 + pipe/splice 读 flag](binary-pwn-sandbox-escape-seccomp-openat2-pipe-splice.md) | verified | high | 2026-11-06 |
| [seccomp 封死 read/write/open/openat/execve 时用 io_uring：手工 mmap SQ/CQ 环提交 IORING_OP_OPENAT/READ/WRITE，绕过 syscall 号黑名单 ORW](binary-pwn-sandbox-escape-seccomp-io-uring-sqe-openat-read-write.md) | verified | medium | 2026-11-09 |
| [seccomp 按 instruction_pointer 高位过滤（只放行 IP≥4GB 的 syscall）：32 位兼容 shellcode 用 push 0x33+far retf 切回 64 位，跳高地址 libc one_gadget 让 execve 从高 IP 发出](binary-pwn-sandbox-escape-seccomp-instruction-pointer-high32-retf-32to64-libc-onegadget.md) | verified | high | 2026-12-20 |
| [seccomp 白名单只剩 read/mmap/fstat 的“无 open 无 write”题：fstat(5) 即 i386 open(5)，retf 打包 CS 切 32 位开文件 + cmp 自环爆破 flag](binary-pwn-sandbox-escape-read-mmap-fstat-retf-i386-open-bruteforce.md) | verified | high | 2026-11-13 |
| [seccomp 禁 execve 的 32 位 open/read/write shellcode：push 1 + dec byte ptr [esp] 现造 0 值](binary-pwn-sandbox-escape-seccomp-i386-open-read-write-shellcode-push-dec-zero.md) | verified | high | 2026-12-18 |
| [seccomp 过滤器写成黑名单：只 kill open/read/write/execve，换 openat+sendfile 读 flag](binary-pwn-sandbox-escape-seccomp-inverted-blocklist-openat-sendfile.md) | verified | medium | 2026-11-09 |
| [seccomp 返回 SECCOMP_RET_TRACE 的沙箱绕过：shellcode 内 fork 子进程、父进程自建 ptrace tracer 设 PTRACE_O_TRACESECCOMP，wait4 循环直接放行被禁的 open/openat/execve](binary-pwn-sandbox-escape-seccomp-ret-trace-ptrace-tracer-allow.md) | verified | high | 2026-12-10 |
| [seccomp 黑名单未校验 arch：retf 切 32 位兼容模式用 int 0x80 execve 绕过，再用 shell 内建读 flag](binary-pwn-sandbox-escape-seccomp-no-arch-check-i386-compat-execve.md) | verified | high | 2026-11-06 |
| [seccomp 黑名单漏掉 execveat：execveat(AT_FDCWD, /bin/sh) 绕过 execve 禁用，再用 shell 内建读未知文件名 flag](binary-pwn-sandbox-escape-seccomp-execveat-shell-builtin-read.md) | verified | high | 2026-11-07 |
| [SGX 远程证明漏检 ATTRIBUTES.DEBUG：把 DisableDebug 改为 0 后重签名 enclave，debug 模式下 gdb 读取 KMS 注入的密钥](binary-pwn-sandbox-escape-sgx-attestation-missing-debug-attribute-resign.md) | verified | medium | 2026-11-14 |
| [shutil.copytree 目录权限后置导致的跨 challenge 读取竞态](binary-pwn-sandbox-escape-shutil-copytree-permission-race.md) | verified | high | 2026-11-06 |
| [SPIM 模拟器 read syscall 类型混淆写 instruction* 数组：伪造指令指针任意读、任意 free 后 unsafe unlink 改 k_data_seg，GOT 劫持 mprotect 执行 shellcode](binary-pwn-sandbox-escape-spim-instruction-pointer-type-confusion-unlink-got-mprotect.md) | verified | medium | 2026-12-11 |
| [static-eval 沙箱逃逸：函数参数用解构对象模式 ObjectPattern 绕过“参数同名变量置 null”检查，借已定义变量（book）拿 constructor → Function 构造器执行任意 JS](binary-pwn-sandbox-escape-static-eval-destructuring-param-constructor.md) | verified | high | 2026-12-17 |
| [strlen 前导 00 截断绕过确定性 shuffle + seccomp 禁 read/write/open：shellcode 用 openat/preadv2/writev 读 flag](binary-pwn-sandbox-escape-strlen-null-truncate-shuffle-seccomp-orw.md) | verified | high | 2026-11-08 |
| [VirtualBox 3D 加速 crServerDispatchDeleteProgramsARB 整数溢出（CVE-2018-2687）：guest 可控 n 使 n*sizeof(GLUint) 溢出，crAlloc 小分配后按 n 循环写 pLocalProgs 堆溢出](binary-pwn-sandbox-escape-virtualbox-sharedopengl-deleteprogramsarb-n-int-overflow.md) | verified | medium | 2026-12-19 |
| [VirtualBox 3D 加速 crStatePixelMapuiv 栈缓冲区溢出（CVE-2018-2686）：mapsize 未做上界检查，按 mapsize 循环把 values[] 写入栈上 GLfloat fvalues[CR_MAX_PIXEL_MAP_TABLE] 造成溢出](binary-pwn-sandbox-escape-virtualbox-sharedopengl-pixelmapuiv-mapsize-stack-overflow.md) | verified | medium | 2026-12-19 |
| [VirtualBox 3D 加速 crStateTrackMatrixNV 越界写（CVE-2018-2835）：address 只做 4 字节对齐检查无上界，以 address/4 为下标把 matrix/transform 写到 TrackMatrix 数组之外](binary-pwn-sandbox-escape-virtualbox-sharedopengl-trackmatrix-address-oob-write.md) | verified | medium | 2026-12-19 |
| [VirtualBox 3D 加速 crUnpackExtendProgramParameters4fvNV 整数溢出（CVE-2018-2830）：guest 可控 num 令 num*4*sizeof(GLfloat) 溢出，crAlloc 只分到小块后 4*num 次循环写 params 堆溢出](binary-pwn-sandbox-escape-virtualbox-sharedopengl-unpack-programparameters4fv-num-int-overflow.md) | verified | medium | 2026-12-19 |
| [VirtualBox LsiLogic SCSI 模拟器 vboxscsi 字符串 I/O 漏检剩余长度：cbBufLeft 无符号下溢获得越界读写，HGCM 堆喷泄露 VBoxC.so 与堆地址后劫持 HGCMMsgCall 的 pHGCMPort 接口表经 ROP 逃逸到宿主执行命令](binary-pwn-sandbox-escape-virtualbox-lsilogic-vboxscsi-hgcm-phgcmport-rop.md) | verified | high | 2026-11-17 |
| [VirtualBox NAT DHCP 服务器 dhcp_find_option() 越界读（CVE-2016-5611）：伪造 DHCPDECLINE 把 bp_vend 填满 PAD，越界指针被当 req_ip 经 ARP 请求广播泄漏主机进程字节](binary-pwn-sandbox-escape-virtualbox-nat-dhcp-decline-dhcp-find-option-oob-read-arp-leak.md) | verified | high | 2026-12-15 |
| [VirtualBox NAT DHCPREQUEST 未校验 bp_hlen 致 BOOTPClient 数组堆溢出（CVE-2016-5610）：填满 16 个 client 项后溢出相邻 uma_zone 函数指针表，NAT/EMT 线程取 RIP 虚拟机逃逸](binary-pwn-sandbox-escape-virtualbox-nat-dhcp-request-bphlen-heap-overflow-uma-zone-funcptr-escape.md) | verified | high | 2026-12-15 |
| [VirtualBox NAT TFTP Server 目录遍历（CVE-2019-2553）：../ 校验假设 POSIX 路径，Windows 宿主机被反斜杠绕过，Guest 读宿主机文件](binary-pwn-sandbox-escape-virtualbox-nat-tftp-backslash-dir-traversal.md) | verified | medium | 2026-12-15 |
| [VirtualBox SharedOpenGL 3D 加速 crUnpackExtendShaderSource 漏检末个 pLocalLength：\0→\n 堆溢出改 CRVBOXSVCBUFFER_t，经 CRConnection 任意读并把 Free 指针换成 system 逃逸](binary-pwn-sandbox-escape-virtualbox-sharedopengl-shadersource-heap-overflow-crconnection-system.md) | verified | medium | 2026-12-16 |
| [VirtualBox SharedOpenGL HGCM svcGetBuffer 未清零消息缓冲：未初始化堆残留泄露 CRConnection 等宿主堆指针（CVE-2019-2446）](binary-pwn-sandbox-escape-virtualbox-sharedopengl-svcgetbuffer-uninitialized-heap-leak-cve-2019-2446.md) | verified | medium | 2026-12-16 |
| [VirtualBox VBVA/VDMA 共享 VRAM Double Fetch（CVE-2018-2844）：vboxVDMACmdExec 的 switch 被编译器优化成跳转表，非 volatile 的 enmType 二次读取，guest 多 vCPU 竞态改值致跳转表越界，相对偏移直接跳到客户机可控 RWX VRAM 的 shellcode](binary-pwn-sandbox-escape-virtualbox-vbva-vdma-switch-jump-table-double-fetch-rwx-vram.md) | verified | high | 2026-12-20 |
| [vm2 CVE-2021-23449：动态 import() 不经沙箱代理，module 对象 toString.constructor 取宿主 global/process 执行命令](binary-pwn-sandbox-escape-vm2-2021-23449-dynamic-import-host-module.md) | verified | high | 2026-11-08 |
| [vm2 globalPromise.then/catch 回调未清洗逃逸（CVE-2026-22709）](binary-pwn-sandbox-escape-vm2-global-promise-callback-cve-2026-22709.md) | verified | high | 2026-11-06 |
| [vm2 v3.6.9/v3.8.3 Proxy 异常对象逃逸：Object.defineProperty+getPrototypeOf 抛 Buffer.from 或 getOwnPropertyDescriptor 抛箭头函数，catch 到宿主函数后取 process 执行命令](binary-pwn-sandbox-escape-vm2-proxy-error-object-breakout.md) | verified | high | 2026-11-18 |
| [vm2 ≤3.6.10 CVE-2019-10761：Buffer.prototype.write 在伪造 this 上触发宿主异常 + 递归栈耗尽取出未隔离的宿主错误对象](binary-pwn-sandbox-escape-vm2-2019-10761-buffer-write-recursion-error.md) | verified | medium | 2026-11-08 |
| [vm2 跨 Realm 隐式调用逃逸：Error.stack、Proxy、util.inspect 与 Promise 链](binary-pwn-sandbox-escape-vm2-cross-realm-implicit-call.md) | verified | medium | 2026-11-05 |
| [vm2 逃逸：伪造 nodejs.util.inspect.custom 让宿主 inspect 走到 guest 函数，再用 WebAssembly.compileStreaming 触发 getter 取回 host process](binary-pwn-sandbox-escape-vm2-custominspect-symbol-wasm-compilestreaming.md) | verified | medium | 2026-11-09 |
| [vm2@3.9.19 Promise[Symbol.species] 沙箱逃逸：FakePromise 构造器劫持宿主错误对象执行命令（CVE-2023-37466）](binary-pwn-sandbox-escape-vm2-promise-species-cve-2023-37466.md) | verified | high | 2026-11-12 |
| [VMware UHCI 传输描述符 MaxLen 越界写逃逸：guest 发单个 OUT TD 用超长 MaxLen 撑破 0x58 URB 缓冲区，借 SVGA3D 着色器/资源容器堆布局半暴力泄 vmware-vmx 与 kernel32 基址并覆盖资源容器函数指针调 WinExec（ZDI-19-421）](binary-pwn-sandbox-escape-vmware-uhci-td-maxlen-oob-svga3d-heap-host-rce.md) | verified | high | 2026-12-14 |
| [VMware Workstation GuestRPC 后门通道：从 guest 经 backdoor 端口驱动 vmware-vmx 执行宿主命令](binary-pwn-sandbox-escape-vmware-guestrpc-backdoor-channel-command.md) | verified | medium | 2026-12-14 |
| [xmm7 残留 libc 指针的 24 字节受限 shellcode：绕 0x0f/0xcd/0x2f/0x50-0x57 过滤执行 execve](binary-pwn-sandbox-escape-xmm7-residual-libc-24byte-shellcode.md) | verified | high | 2026-11-05 |
| [代码生成器先按原始文本过滤再 unidecode 归一化：全角标点通过 ASCII 黑名单后被转回半角，闭合字符串注入任意 Python 语句](binary-pwn-sandbox-escape-unidecode-check-before-normalize-fullwidth-codegen-injection.md) | verified | high | 2026-12-13 |
| [借 .NET 诊断口 AttachProfiler（0x03/0x01）让无沙箱宿主进程 dlopen 沙箱可写目录的 .so：Landlock 沙箱内编译 profiler 实现跨沙箱代码执行](binary-pwn-sandbox-escape-dotnet-attachprofiler-native-so-injection.md) | verified | high | 2026-12-25 |
| [反射改 ProtectionDomain.hasAllPerm：让当前栈帧越过 SecurityManager 权限检查](binary-pwn-sandbox-escape-protectiondomain-hasallperm-reflection.md) | verified | medium | 2026-11-08 |
| [受限 syscall 挑战用 prctl(PR_SET_MDWE) 让自身 mmap(PROT_EXEC) 失败跳过战斗获得无限 syscall，再 shmget/shmat 写 /bin/bash 后 execve](binary-pwn-sandbox-escape-prctl-mdwe-refuse-exec-mmap-fail-shm-execve.md) | verified | medium | 2026-12-11 |
| [只暴露 getattr 与零参调用的 Python 对象 jail：取 _distutils_hack.shim 的模块 globals 调到 sys.breakpointhook 进 Pdb](binary-pwn-sandbox-escape-getattr-call-noarg-distutils-shim-breakpointhook.md) | verified | high | 2026-12-13 |
| [只限制「0f 05 连续出现次数」的 shellcode 沙箱：open+mmap+write 压到两次 syscall，第三次拆 0f/05 运行时拼接](binary-pwn-sandbox-escape-syscall-count-limit-split-byte-selfmodify-open-mmap-write.md) | draft | low | 2026-11-07 |
| [在线 Python 执行器固定 run.py 文件名 + 先写后执行：多请求竞态用 open 覆盖待执行脚本，让子进程执行无审计钩子的任意代码](binary-pwn-sandbox-escape-python-runner-fixed-script-race-overwrite.md) | verified | medium | 2026-12-13 |
| [字符白名单 + 内建名≤4 的 eval pyjail：用 ~([]<[]) 与 abs 造整数、chr 拼串，单点号完成 open('flag').read()](binary-pwn-sandbox-escape-pyjail-short-builtins-chr-open-whitelist.md) | verified | high | 2026-11-08 |
| [字节受限 shellcode（每字节 ≤0x0F）：只用 add 类指令自修改，运行时合成 execve /bin/sh 第二阶段](binary-pwn-sandbox-escape-high-nibble-zero-add-selfmodify-shellcode.md) | verified | high | 2026-11-16 |
| [无 require 的 Node.js 沙箱里起子进程：process.binding('spawn_sync') 重实现 spawnSync，spawn python 反弹 shell](binary-pwn-sandbox-escape-nodejs-process-binding-spawn-sync.md) | verified | medium | 2026-12-19 |
| [无输出 shellcode 逐字符侧信道：cmp 猜测字节 + je 自循环制造超时](binary-pwn-sandbox-escape-shellcode-cmp-timeout-oracle.md) | verified | medium | 2026-11-06 |
| [正则+AST 双层黑名单沙箱绕过：别名调用、字符串拼接与动态属性访问](binary-pwn-sandbox-escape-python-regex-ast-alias-concat.md) | verified | high | 2026-11-05 |
| [汇编即服务：GNU as 的 .incbin 指令把任意文件嵌入机器码回显](binary-pwn-sandbox-escape-gnu-as-incbin-arbitrary-file-read.md) | verified | high | 2026-11-06 |
| [沙箱共享 mailbox TOCTOU：command 二次读取跳转表越界 → 无 seccomp 父进程 ROP](binary-pwn-sandbox-mailbox-toctou-jump-table-parent-rop.md) | verified | high | 2026-11-06 |
| [沙箱禁写下的 ORW flag 逐字节爆破：cmp+je 自环挂起，用 clean 耗时差做 oracle 并二分收敛](binary-pwn-sandbox-escape-orw-flag-byte-bruteforce-time-clean-oracle.md) | verified | medium | 2026-11-08 |
| [短 shellcode 复用入口寄存器构造 reread：0xb 字节 read(0, RWX, len) 载入二阶段 shellcode](binary-pwn-sandbox-escape-register-reuse-reread-staging.md) | verified | high | 2026-11-11 |
| [禁括号 + 空 builtins 的 Python 沙箱逃逸：劫持 __build_class__，用装饰器链与 NFKC 全角标识符执行 os.system](binary-pwn-sandbox-escape-buildclass-hijack-decorator-nfkc.md) | verified | high | 2026-11-07 |
| [策略授予 setSecurityManager 时一行 System.setSecurityManager(null) 关停沙箱](binary-pwn-sandbox-escape-java-setsecuritymanager-null-disable.md) | verified | high | 2026-11-08 |
| [纯可见字符 shellcode 手工构造技巧：NULL 默认指令倍数、地址低字节不变 xor、xor+add 组合与 push+ret 循环](binary-pwn-sandbox-escape-visible-shellcode-manual-construction-tricks.md) | verified | medium | 2026-11-11 |
| [自定义 ClassLoader 造 AllPermission 的 ProtectionDomain + doPrivileged 越过策略](binary-pwn-sandbox-escape-classloader-allpermission-doprivileged.md) | verified | medium | 2026-11-08 |
| [输入被长度/字节集双重限制时的最小 shellcode 预算表：21/22 字节 execve、43/56 字节 ORW、无 NULL 与 scanf 可读变体、前导 \x00 骗过 strlen、xor 现算 syscall 绕过 0f05 静态扫描](binary-pwn-sandbox-escape-minimal-shellcode-byte-budget-nul-free-scanf-badchar.md) | verified | high | 2026-11-09 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
