# 模糊测试

## 这层是什么

覆盖率引导、语料、变异与崩溃分析。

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
| [AFL LLVM 插桩运行时：shmat 覆盖率共享内存 + forkserver 管道协议 + persistent/deferred 模式 + SanitizerCoverage trace-pc-guard](code-analysis-dynamic-fuzzing-afl-llvm-runtime-forkserver-persistent-deferred.md) | verified | medium | 2026-11-07 |
| [AFL persistent 模式改造网络服务：stdin→socket 注入与 SIGSTOP 同步的三段 shim](code-analysis-dynamic-fuzzing-afl-network-server-persistent-shim.md) | verified | high | 2026-11-17 |
| [AFL QEMU fuzz 产物的 crash 分流与定位：按调用栈去重 + Valgrind 只留 Invalid write + 关 ASLR（kernel.randomize_va_space=0）按库基址算偏移再用泄露源码符号化](code-analysis-dynamic-fuzzing-afl-qemu-crash-triage-valgrind-invalid-write-aslr-off.md) | verified | medium | 2026-12-20 |
| [AFL QEMU 模式 fuzz CS:GO 地图解析：自写 wrapper 链 engine.so 调 DedicatedMain 初始化后 patch NET_CloseAllSockets 重入 + forkserver，AFL_ENTRY_POINT/AFL_INST_LIBS 覆盖共享库，输入须 .bsp 结尾、BSP 裁到 16K 提速 5 倍](code-analysis-dynamic-fuzzing-afl-qemu-wrapper-source-bsp-map-loader-forkserver-entrypoint.md) | verified | medium | 2026-12-20 |
| [AFL 二次开发扩展：POST_LIBRARY 后处理钩子、自定义 havoc 算子与 virgin_bits 可视化](code-analysis-dynamic-fuzzing-afl-post-library-havoc-virgin-map-extension.md) | verified | high | 2026-11-07 |
| [AFL 首次上手：afl-gcc 插桩跑 stdin 目标、无源码用 -Q，并用面板的 stability/map density/uniq crashes 判断这轮 fuzz 是否有效](code-analysis-dynamic-fuzzing-afl-stdin-qemu-modes-ui-metrics.md) | verified | high | 2026-11-08 |
| [AFL 驱动辅助代理程序 fuzz 常驻网络服务：继承 __AFL_SHM_ID 共享覆盖率、不改目标源码](code-analysis-dynamic-fuzzing-afl-network-helper-proxy-shm.md) | verified | high | 2026-11-18 |
| [AFL++ Frida 模式 Android 原生库灰盒 fuzz：NDK 构建、afl.js 持久化入口与 aarch64 参数注入](code-analysis-dynamic-fuzzing-afl-frida-android-native-persistent-hook.md) | verified | high | 2026-11-11 |
| [AFL++ Unicorn 模式仿真 Titan M 固件任务：place_input_callback 内存注入 + libprotobuf-mutator 结构化变异，命中 Keymaster ImportKey 越界写](code-analysis-dynamic-fuzzing-titan-m-unicorn-aflpp-protobuf-task-harness.md) | verified | medium | 2026-11-14 |
| [AFL++ 命令行参数模糊测试：argv-fuzz-inl.h 覆盖 argv、NUL 分隔种子与 afl-clang-fast 静态插桩](code-analysis-dynamic-fuzzing-afl-argv-fuzz-inl-argv-override.md) | verified | high | 2026-11-07 |
| [afl-unicorn 仿真 fuzz 无法直接运行的内层函数：gdb dump 进程上下文 + harness hook 跳过前置校验与外部调用，把变异数据直接注入参数寄存器](code-analysis-dynamic-fuzzing-afl-unicorn-context-dump-hook-bypass-inner-parser.md) | verified | medium | 2026-12-13 |
| [AFLGo 定向模糊测试的编译包装与距离生成链：aflgo-clang(-mllvm/-Xclang -load) + gold/LTO .bc + opt -dot-callgraph + distance.py](code-analysis-dynamic-fuzzing-aflgo-clang-wrapper-distance-build-pipeline.md) | verified | medium | 2026-11-07 |
| [AFLGo 定向模糊测试距离插桩：targets/BBnames 预处理 + CG/CFG Dijkstra 距离 + shm[MAP_SIZE] 累加](code-analysis-dynamic-fuzzing-aflgo-directed-distance-instrumentation.md) | verified | high | 2026-11-07 |
| [Android JNI 函数真机灰盒 fuzz：native harness 经 libandroid_runtime 初始化真实 ART JVM，jbyteArray 包装输入](code-analysis-dynamic-fuzzing-android-jni-real-art-harness-afl-frida.md) | verified | high | 2026-11-11 |
| [Android JNI 原生库内存安全模糊测试：调用序列捕获 + 自动 C harness + JNIEnv 模拟 + AFL++](code-analysis-dynamic-fuzzing-android-jni-env-emulation-harness.md) | verified | medium | 2026-11-07 |
| [boofuzz 内置原语的生成策略集合：特殊值表、长串边界扩展、group 组合与 s_update 运行时改字段](code-analysis-dynamic-fuzzing-boofuzz-primitive-generation-strategy-library.md) | verified | medium | 2026-11-09 |
| [boofuzz 变异粒度：默认一次只变异一个原语，靠 group 与组合变异（max_depth）把覆盖扩展到多字段组合](code-analysis-dynamic-fuzzing-boofuzz-mutation-single-primitive-maxdepth-group.md) | verified | high | 2026-11-09 |
| [boofuzz 有状态序列模糊测试：用 connect 的 callback 与 session_variables 把上一个请求的响应喂进下一个请求](code-analysis-dynamic-fuzzing-boofuzz-stateful-path-callback-session-variables.md) | verified | high | 2026-11-09 |
| [C/C++ libFuzzer 实战：LLVMFuzzerTestOneInput harness、Sanitizer 编译、语料字典与 crash 复现最小化](code-analysis-dynamic-fuzzing-libfuzzer-cpp-harness-crash-repro.md) | verified | high | 2026-11-07 |
| [Dharma 语法模糊器 fuzz PDF 阅读器 JS API：%section% 三段式模板 + 把 getter 重入崩溃模式写成 free 变量，生成 try/catch JS 嵌入 PDF 喂 Foxit Reader](code-analysis-dynamic-fuzzing-dharma-grammar-pdf-js-api-foxit.md) | verified | medium | 2026-12-17 |
| [EPF 网络协议模糊测试：Scapy 协议建模 + 状态图遍历 + 遗传种群与模拟退火预算调度](code-analysis-dynamic-fuzzing-epf-protocol-aware-stateful-simulated-annealing.md) | verified | high | 2026-11-16 |
| [Frida 进程内堆破坏模糊测试（WindowServer 跨块破坏目标搜索）：hook malloc/realloc/free 记录分配地址/大小/调用栈，约每 10 秒随机把 1/25 活动分配的首 DWORD 改为 0x4141414F，崩溃时带被破坏分配 hexdump 与调用栈，倒推可用破坏目标（指针开头对象/HotKey）](code-analysis-dynamic-fuzzing-frida-windowserver-heap-track-random-first-dword-corruption.md) | verified | medium | 2026-12-20 |
| [Go 原生 fuzz 语料工程与根因定位：file2fuzz 把 go-fuzz-corpus 转成 testdata/fuzz，panic 栈回溯源码](code-analysis-dynamic-fuzzing-go-native-file2fuzz-corpus-source-localization.md) | verified | high | 2026-11-14 |
| [Go 原生 go test -fuzz 复现 CVE：脆弱 commit 回退、超时隔离无限循环与崩溃输入最小化](code-analysis-dynamic-fuzzing-go-native-fuzz-cve-repro.md) | verified | high | 2026-11-07 |
| [go-fuzz 覆盖率引导模糊测试工作流：go-fuzz-build 插桩、Fuzz(data []byte) int 接口与 crasher 复现](code-analysis-dynamic-fuzzing-go-fuzz-instrumentation-crasher-workflow.md) | verified | high | 2026-11-07 |
| [Jackalope + TinyInst 黑盒覆盖率引导 fuzz Windows 闭源模块：调试器式动态插桩、shmem 交付与 gdiplus harness](code-analysis-dynamic-fuzzing-jackalope-tinyinst-windows-coverage-fuzz.md) | verified | medium | 2026-11-11 |
| [Java AFL 模糊测试用 Java SecurityManager 策略文件当消毒器：白名单外的文件/套接字访问抛出未捕获 SecurityException 记为 AFL crash，TMSJSPGE 回放语料自动补全策略](code-analysis-dynamic-fuzzing-java-afl-securitymanager-policy-sanitizer.md) | verified | medium | 2026-12-20 |
| [libFuzzer 大规模工程化调优：语料合并/断点续传、jobs/fork 分层并行、分层字典与覆盖率热点分析](code-analysis-dynamic-fuzzing-libfuzzer-engineering-corpus-parallel-dict-coverage.md) | verified | high | 2026-11-07 |
| [macOS WindowServer 沙箱逃逸面模糊测试：Frida hook mach 消息调度例程，对正常应用的 mach 消息做记录/比特翻转/重放，24 小时内打出浅层越界读（_CGXRegisterForKey 有符号整数索引比较被负索引绕过，CVE-2018-4193）](code-analysis-dynamic-fuzzing-frida-windowserver-dispatch-hook-mach-message-bitflip-replay.md) | verified | medium | 2026-12-21 |
| [MALintent：闭源 Android 应用 Intent 灰盒模糊测试——jadx 静态规范 + JVMTI 覆盖率插桩 + LibAFL 变异](code-analysis-dynamic-fuzzing-malintent-jvmti-intent-greybox.md) | verified | medium | 2026-11-07 |
| [Mutiny + Radamsa 网络服务黑盒变种模糊测试流程：抓正常 PCAP 作模板 → mutiny_prep 生成 .fuzzer → 重放变异 → backtrace.log 与末包定位崩溃 → 单包 Python 复现](code-analysis-dynamic-fuzzing-mutiny-radamsa-network-pcap-mutation-workflow.md) | verified | high | 2026-12-17 |
| [Peach/GitLab Protocol Fuzzer 协议建模：DNS pit 用 Number/Flags 描述头部、Choice 组合普通与压缩 label、Relation 自动维护 size/count，UDP Publisher + 健康检查 Monitor 跑协议 fuzz](code-analysis-dynamic-fuzzing-peach-dns-protocol-pit-modeling.md) | verified | high | 2026-11-16 |
| [Rust 模糊测试实战：cargo-fuzz、afl.rs 与 honggfuzz 的 harness、语料、sanitizer 与 crash 复现](code-analysis-dynamic-fuzzing-rust-cargo-fuzz-afl-honggfuzz.md) | verified | high | 2026-11-07 |
| [SPIKE 多命令网络服务自动化 fuzz：按命令连续编号生成 .spk 脚本 + Perl wrapper 顺序调 generic_send_tcp（连接失败即停）并用 SKIPFILE 续跑；崩溃后靠 Wireshark 从后往前找最后一条欢迎横幅 / Follow TCP Stream 定位输入，再用 socket 脚本重放确认 EIP 被覆盖](code-analysis-dynamic-fuzzing-spike-multi-command-wrapper-banner-crash-replay.md) | verified | high | 2026-12-20 |
| [Sulley crashbin 崩溃初筛：crashbin_explorer 按异常地址分组（[INVALID]:41414141 即 EIP 被 A 覆盖），-t 用例号 dump CONTEXT 看栈溢出类型（UNICODE 扩展名串覆盖栈），-g 生成崩溃路径图，pcap_cleaner 只留崩溃用例 PCAP](code-analysis-dynamic-fuzzing-sulley-crashbin-explorer-triage-pcap-cleaner.md) | verified | high | 2026-12-20 |
| [Sulley 对 DCE/RPC 端点做协议 fuzz：IDL stub 剔掉不上线参数，按上下半字分发字段的 6 组跳表值域用 s_group+s_static 枚举子例程，s_size/s_block 手工拼 NDR 长度前缀与参数，自定义 encoder 包 utils.dcerpc.request(0,data)，pre_send 用 utils.dcerpc.bind 建连](code-analysis-dynamic-fuzzing-sulley-dcerpc-ndr-request-dispatch-group.md) | verified | high | 2026-12-20 |
| [syzkaller syz-manager 架构与 crash 复现流水线：VM 池/RPC/语料库阶段状态机与 extractProg 逆序+二分、minimize、C repro](code-analysis-dynamic-fuzzing-syzkaller-manager-architecture-repro-pipeline.md) | verified | high | 2026-11-14 |
| [Syzkaller 定向 fuzz 自定义内核驱动：syzlang 描述 + KCOV/KASAN + syz-repro 最小化](code-analysis-dynamic-fuzzing-syzkaller-custom-proc-driver-syzlang.md) | verified | high | 2026-11-06 |
| [WinAFL 版 afl-tmin 最小化 Windows 崩溃样本：-D 指定 DynamoRIO、-- 后接 -covtype edge -coverage_module GDI32.dll -target_method fuzzit -nargs 2 -- harness.exe @@，508 字节压到 338 字节只留关键字节](code-analysis-dynamic-fuzzing-winafl-afl-tmin-windows-crasher-minimize.md) | verified | high | 2026-12-20 |
| [Windows 快照 fuzzer：内核崩溃转储快照、bochscpu/WHV/KVM 后端与脏页恢复](code-analysis-dynamic-fuzzing-windows-snapshot-fuzzer-crashdump-backends.md) | verified | high | 2026-11-13 |
| [Windows 驱动自动化漏洞挖掘流水线：攻击面三元组枚举 + IDA 批量提取 ControlCode + kAFL Special Pool 模糊测试与崩溃复现](code-analysis-dynamic-fuzzing-windows-driver-attacksurface-triplet-kafl-pipeline.md) | verified | medium | 2026-11-10 |
| [基于 QEMU 全系统模拟的通用化 fuzzing：Lua 插桩统计覆盖率、guest 内选点 fork、PGD 区分进程、Lua 覆盖内存注入输入](code-analysis-dynamic-fuzzing-qemu-fullsystem-lua-instrument-forkserver.md) | verified | medium | 2026-11-12 |
| [基于语法的 Fuzzing：对 JavaScript 等高度结构化输入，用文法规则（digit/operator/expr）合成语法正确且语义合理的测试用例，按语言规范扩到 JS 后产出 try/catch 包裹的随机内建调用](code-analysis-dynamic-fuzzing-grammar-based-js-fuzzer-structured-input.md) | verified | medium | 2026-12-20 |
| [对 sudo/sudoedit 做命令行参数 fuzz：patch 密码验证与 progname 后用 AFL++ argv_fuzz 挖提权漏洞](code-analysis-dynamic-fuzzing-sudoedit-argv-auth-progname-patch.md) | verified | high | 2026-12-10 |
| [强加固 Android 应用的 Intent-aware 灰盒 fuzzer：eBPF 对象布局恢复 + Key-Value 反馈 + 选择性覆盖](code-analysis-dynamic-fuzzing-android-ebpf-intent-aware.md) | verified | medium | 2026-11-06 |
| [快照 fuzzer 的 WHV/KVM 后端：EPT 脏页追踪、userfaultfd 按需分页与 PMU 指令计数超时](code-analysis-dynamic-fuzzing-whv-kvm-snapshot-backend-ept-userfaultfd-pmu.md) | verified | high | 2026-11-13 |
| [快照 fuzzing IDA 加载器：无盘文件 I/O 内存重定向与 headless 快照 harness](code-analysis-dynamic-fuzzing-ida-loader-no-disk-file-io-harness.md) | verified | high | 2026-11-13 |
| [自制断点覆盖率引导 fuzzer：IDA 导出基本块偏移作断点图、调试器逐块命中统计、crash_ip-base 去重与变异池/轮盘赌选种](code-analysis-dynamic-fuzzing-homebrew-breakpoint-coverage-fuzzer.md) | verified | high | 2026-11-13 |
| [闭源 GUI 查看器 fuzz 的退出检测：DynamoRIO drcov 轨迹找最后公共基本块，LIEF 新增 PE 节放退出桩并用 push SectionAddress;ret 改原块（或 9 字节内联补丁 / 断点），让解析完自然退出](code-analysis-dynamic-fuzzing-viewer-exit-instrumentation-last-basic-block-patch.md) | verified | high | 2026-12-15 |
| [闭源 GUI 目标语料库蒸馏的覆盖率测量：静态给磁盘二进制所有基本块打 0xcc，自定义调试器收 int3 记录命中并同时还原内存与磁盘原字节（首轮 16s/48323 断点 → 之后 ~1.5s），8 万 PDF 蒸馏成 220 个](code-analysis-dynamic-fuzzing-corpus-distillation-static-int3-debugger-amortized-coverage.md) | verified | high | 2026-12-15 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
