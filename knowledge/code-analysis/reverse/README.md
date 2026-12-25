# 逆向工程

## 这层是什么

二进制/应用逆向、脱壳、反调试、混淆与虚拟机保护。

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

- [脱壳](unpacking/README.md) —— 壳识别、手动/自动脱壳、内存 dump 与重建。
- [反调试](anti-debug/README.md) —— 反调试检测与绕过、反反调试。
- [混淆](obfuscation/README.md) —— 控制流平坦化、字符串加密、指令替换与还原。
- [虚拟机保护](vm/README.md) —— VMProtect/Themida 等 VM 保护的分析与还原。
- [固件逆向](firmware/README.md) —— 固件提取、文件系统、启动链、模拟/仿真与漏洞分析（含 IoT 固件）。
- [Windows 逆向](windows/README.md) —— PE、驱动、系统机制与调试。
- [Linux 逆向](linux/README.md) —— ELF、内核模块、系统调用与调试。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Cython pyd 双层交叉引用定位：对 "<模块>.<函数>" 取 xref 得两处，第二处 __pyx_pf_* 才是实现体](code-analysis-reverse-cython-pyd-wrapper-vs-impl-xref.md) | verified | high | 2026-11-07 |
| [Cython pyd 字面量与容器构造识别：int/float/大整数/字符串/bool 的装箱 API 与 PyList_New/PyTuple_Pack/PyDict_SetItem 还原](code-analysis-reverse-cython-pyd-literal-type-container-construction.md) | verified | high | 2026-12-13 |
| [Cython pyd 无符号逆向的符号恢复：自编译同版本带符号对照模块 + BinDiff 迁移 __Pyx_* 与 __pyx_pf_* 名称](code-analysis-reverse-cython-pyd-bindiff-symbol-transfer.md) | verified | medium | 2026-12-13 |
| [Cython pyd 条件表达式识别：PyObject_RichCompare 比较枚举、PySequence_Contains 的 in/not in 分支与 and/or/not/is 的 IDA 形态](code-analysis-reverse-cython-pyd-condition-richcompare-logic-forms.md) | verified | high | 2026-12-13 |
| [Cython pyd 校验函数静态还原链：实现体定位 → PyObject 布局 → 常量槽回溯 → PyNumber 翻译 → 差分验证](code-analysis-reverse-cython-pyd-check-function-recovery-chain.md) | verified | high | 2026-11-07 |
| [Cython pyd 的 PyNumber_* 调用序列翻译：按实参顺序还原运算符，识别移位辅助函数、in-place 末参与 32 位收窄](code-analysis-reverse-cython-pyd-py-number-api-translation.md) | draft | high | 2026-11-08 |
| [DES/3DES 逆向识别与解密：8 个 S 盒/IP/PC 表与 OpenSSL DES_* API 指纹、key 派生陷阱、ECB/CBC 试解与 3DES EDE 组合](code-analysis-reverse-des-3des-identification-decrypt.md) | verified | high | 2026-11-13 |
| [frida-il2cpp-bridge 动态取参：hook AESEncrypt 读 password/iv、hook System.String.Equals 取密文、再 invoke AESDecrypt 还原明文](code-analysis-reverse-unity-il2cpp-frida-bridge-hook-args.md) | verified | medium | 2026-12-10 |
| [Go 二进制逆向基础：string/slice/map 内存布局、调用约定与 stripped 符号恢复](code-analysis-reverse-go-binary-layout-symbol-recovery.md) | verified | high | 2026-11-06 |
| [Go 恶意样本逆向：UPX 脱壳后 IDA + IDAGolangHelper 恢复 Go 1.2 符号，看 main_init 静态库与 main_main 主逻辑，按 offset/len 从字符串块取常量](code-analysis-reverse-go-malware-upx-idagolanghelper-analysis.md) | verified | medium | 2026-12-18 |
| [Go 接口与 SwissMap 反汇编识别：eface/iface/itab、slice interface 与 runtime.mapassign/mapaccess](code-analysis-reverse-go-interface-swissmap-disassembly.md) | verified | medium | 2026-11-06 |
| [Go 数组对象的三种存储形态识别：栈上直接初始化、静态数据段拷贝与 runtime.newobject 堆分配](code-analysis-reverse-go-array-storage-escape-newobject.md) | verified | high | 2026-11-18 |
| [Go 类型元数据与接口方法表逆向：rtype/structType/structField、uncommonType 方法表与 itab 偏移定位](code-analysis-reverse-go-rtype-struct-itab-method-table.md) | verified | high | 2026-11-18 |
| [Go 远控样本配置快取：在二进制中搜 -ldflags= 直接还原 -X 注入的 C2 地址、PSK、UA、sleep 等编译期配置](code-analysis-reverse-go-ldflags-build-config-extraction.md) | verified | high | 2026-12-12 |
| [Go 逆向进阶：变参 slice、闭包引用传递、函数反射签名与 cgo 桩的汇编识别](code-analysis-reverse-go-variadic-closure-reflect-cgo-disassembly.md) | verified | high | 2026-11-18 |
| [Java 字节码补丁去除商业 C2 工具试用版的 EICAR 注入：JD-GUI 定位 License.isTrial → JAD 反编译 → 改 return true → javac 重编译 → 替换 jar 内 class](code-analysis-reverse-java-class-recompile-patch-trial-license.md) | verified | medium | 2026-12-21 |
| [macOS Movist Pro（Paddle SDK）试用期/授权校验的多面绕过：本地立即数、服务端 duration、activated 分支、弹窗 NOP 与客户端缓存](code-analysis-reverse-macos-movist-paddle-trial-bypass-surfaces.md) | verified | high | 2026-11-08 |
| [macOS 内核双机实时调试：KDK kernel.development + NVRAM boot-args（debug=0x8146 kdp_match_name=firewire）+ fwkdp 代理 + LLDB kdp-remote，print &(version) 符号寻址后 memory write 改 uname](code-analysis-reverse-macos-kernel-debugging-kdk-firewire-lldb-kdp.md) | verified | high | 2026-12-18 |
| [macOS 应用签名与 Entitlements 审计：codesign 标志位/授权映射到 Dylib 注入、调试附加与内存破坏攻击面](code-analysis-reverse-macos-codesign-entitlements-attack-surface-audit.md) | verified | high | 2026-11-13 |
| [PHP 字节码反编译：VLD 导出 OPCode 后交给 LLM 还原源码结构](code-analysis-reverse-php-vld-opcode-llm-decompile.md) | verified | medium | 2026-11-09 |
| [pyd 内 CPython 对象布局识别：按 dq 标志/类型/长度/数据 展开，用 PyLong_Type 区分小整数快速路径](code-analysis-reverse-cython-pyd-pyobject-layout-dq.md) | draft | high | 2026-11-08 |
| [pyd 常量槽回溯：对 off_XXX[k] 取 xref 回到初始化函数的 PyLong_FromLongLong/FromString 实参](code-analysis-reverse-cython-pyd-constant-slot-xref.md) | draft | high | 2026-11-08 |
| [Unity IL2CPP CTF 链：CE 改内存触发内嵌资源释放 + 十六进制 PE 还原与凯撒/XOR 逆推](code-analysis-reverse-unity-il2cpp-ce-trigger-embedded-pe.md) | verified | high | 2026-11-06 |
| [Unity IL2CPP 元数据被加密或改结构致 Il2CppDumper 失效时：Frida hook Class::SetupMethodsLocked 运行时还原类名/方法名/方法指针](code-analysis-reverse-unity-il2cpp-frida-setupmethods-symbol-recovery.md) | verified | high | 2026-11-18 |
| [Unity IL2CPP 加密 global-metadata.dat 还原：对照 il2cpp 源码定位 LoadMetadataFile 解密函数，复刻 key[(i+i/0x84)%0x84] 异或并修复文件头后交给 Il2CppDumper](code-analysis-reverse-unity-il2cpp-encrypted-metadata-decrypt.md) | verified | medium | 2026-12-10 |
| [Unity IL2CPP 逆向：GameAssembly/libil2cpp + global-metadata 经 Il2CppDumper 恢复符号并导入 IDA/Ghidra](code-analysis-reverse-unity-il2cpp-dumper-symbol-recovery.md) | verified | high | 2026-11-06 |
| [Wasm 静态分析：wasm2c 转 C + gcc -c 不链接 → IDA 反编译，配合数据段 0x400 数值偏移定位字符串/常量、识别 scanf/printf 与 success/fail 串](code-analysis-reverse-wasm-static-offset-constants-scanf-printf.md) | verified | high | 2026-12-16 |
| [WebAssembly 逆向双路径：wabt/IDA/JEB 静态反编译 + 浏览器 devtools 调 wat 并注入内存辅助函数](code-analysis-reverse-wasm-browser-debug-memory-helpers.md) | verified | high | 2026-11-11 |
| [Zig ELF 逆向快速识别与取舍：clang/LLD 构建、符号清晰、comptime 导致 main 膨胀且 SIMD 展开时优先黑盒/动态](code-analysis-reverse-zig-elf-identification-analysis-triage.md) | verified | medium | 2026-11-12 |
| [二进制中识别 ChaCha20：魔数常量、状态布局与 32 次 ARX 特征](code-analysis-reverse-chacha20-binary-identification-features.md) | verified | high | 2026-11-07 |
| [二进制层面代码复用：把目标函数机器码字节编译成共享库，用 ctypes 跨位数调用](code-analysis-reverse-machine-code-so-reuse-cross-bitness.md) | verified | medium | 2026-11-08 |
| [从 OPcache 缓存 .bin 还原 PHP 源码：补 00 修复后 opcache_disassembler 粗反汇编，再把 system_id/timestamp 改成本地值让同版本 PHP 载入并用 VLD 导出精确 opcode](code-analysis-reverse-opcache-bin-disassemble-vld-opcode-restore.md) | verified | medium | 2026-12-21 |
| [仓颉(Cangjie)编译二进制入口链定位：CRT→CJ_MRT_CjRuntimeStart→cj_entry_→user_main 追踪与 BinDiff 去符号恢复](code-analysis-reverse-cangjie-binary-entry-runtime-recovery.md) | verified | medium | 2026-12-13 |
| [复用 16 位 DLL 导出函数解压私有图像：Open Watcom 16 位程序构造参数块调 GETCOMPRESSEDIMAGE 得 HBITMAP，GetDIBits+halloc+_dos_write 分块存 BMP](code-analysis-reverse-windows-16bit-watcom-reuse-getcompressedimage-hbitmap-bmp.md) | verified | high | 2026-12-19 |
| [样本通信算法对比识别改版 RC6：key schedule 常量/算子差异 + GDB 提取 rk 重构 Go 解密器](code-analysis-reverse-modified-rc6-key-schedule-gdb-rk-decrypt.md) | verified | high | 2026-11-13 |
| [桌面客户端本地 WebSocket 私有协议逆向：密文跨重启跨系统不变推出硬编码密钥，KANAL 定位服务 DLL 中 AES，IDA 找请求/响应两把十六进制密钥（CBC）并改造 wsdump 加解密](code-analysis-reverse-websocket-aes-cbc-hardcoded-key-wsdump.md) | verified | high | 2026-12-21 |
| [用 angr 符号执行反推恶意软件 C2 通信协议：把响应缓冲区符号化为 160-bit BVS，blank_state 从命令分发函数入口 explore(find=各功能分支地址, avoid=默认分支)，由约束解还原触发每个功能的响应字节](code-analysis-reverse-angr-symbolic-exec-c2-protocol-buffer-constraint-recovery.md) | verified | medium | 2026-12-21 |
| [记录型私有数据文件格式逆向：按语义重复模式间距定记录大小 → Kaitai Struct/ksv 描述 → 按字符串边界切字段 → 用值域与跨字段引用反推字段语义](code-analysis-reverse-record-file-pattern-interval-kaitai-struct-field-inference.md) | verified | high | 2026-12-19 |
| [逆向 Python C 扩展的类型恢复：CFLAGS=-g3 自编译 CPython 源码，IDA 导出 C header 后导入目标 so 还原 PyObject 结构体](code-analysis-reverse-python-extension-g3-selfcompile-header-type-recovery.md) | verified | high | 2026-12-18 |
| [逆向 Python 扩展（Cython pyd）校验函数：把运算符重载的 Symbol/AList 注入函数调用，动态记录 PyNumber 运算序列还原算法](code-analysis-reverse-python-extension-operator-overload-symbolic-trace.md) | verified | high | 2026-12-13 |
| [逆向中加密算法与编码识别：从常量/S 盒/轮数/密钥索引特征定位算法并提取密钥解密](code-analysis-reverse-crypto-encoding-identification-decrypt.md) | verified | medium | 2026-11-07 |
| [逆向中复用目标程序汇编代码：给纯寄存器算法补函数包装（参数/初始化/返回值），nasm 编译 .o 后 gcc -m32 链接进 C 注册机](code-analysis-reverse-assembly-function-reuse-nasm-object-gcc-link-keygen.md) | verified | high | 2026-11-08 |
| [逆向卷积型线性加密：把 des[i+j]+=flag[i]*key[j] 建模为 Toeplitz 方程组用最小二乘还原输入](code-analysis-reverse-convolution-linear-cipher-least-squares.md) | draft | high | 2026-11-08 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
