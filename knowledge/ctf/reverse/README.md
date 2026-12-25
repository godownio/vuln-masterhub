# CTF Reverse

## 这层是什么

Reverse 题型技巧。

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
| [.eh_frame 藏可执行代码 + AES-NI 轮函数：追踪发现逻辑落在 .eh_frame，逆向 aesenc 8 轮（无末轮特例）用 InvSubBytes/InvShiftRows/InvMixColumns 逆序 AddRoundKey 还原 flag](ctf-reverse-eh-frame-hidden-aes-ni-aesenc-inverse-flag.md) | verified | medium | 2026-12-19 |
| [1264 个 Java class 各自解密小段字节：批量反编译拼接 PNG](ctf-reverse-batch-java-class-constants-decrypt-image.md) | verified | high | 2026-11-06 |
| [20 轮自定义 Feistel 逆推：key 指针按 4 字节取模 12 循环取 dword，正向两分支交换、逆向只需把 prev/next 角色对调](ctf-reverse-custom-feistel-20round-dword-key-rotation-inverse.md) | verified | high | 2026-11-08 |
| [2x3 六比特块转可打印字符：图像编码器逆推](ctf-reverse-six-bit-block-printable-image-encoder.md) | verified | medium | 2026-11-06 |
| [32 位 PE 四段递进校验（8+5+9+6+末位 }）：在 XOR/CMP 指令下 OllyDbg 断点逐次取 EBX/EBP/EDX 寄存器常量，Python 按 XOR 110、减 2、Base64 逐段反推](ctf-reverse-pe-staged-xor-base64-plus2-ollydbg-register-dump.md) | verified | high | 2026-12-18 |
| [4 位半字节进位链加密逆向：低 4 位传给下一字符高 4 位，解必须按正序一边解 LCG 密钥一边推进](ctf-reverse-nibble-carry-chain-lcg-xor-inverse.md) | verified | high | 2026-11-08 |
| [5×26 位图目标表逐位置反解：130 项 bitmask 相等校验直接还原 5 行输入](ctf-reverse-bitmask-target-table-position-recovery.md) | verified | high | 2026-11-06 |
| [5×5 步长 6 固定矩阵把字符编码为「行+65、列+49」双字符，再按位异或 n%4：逆异或后查矩阵还原 14 字节输入](ctf-reverse-fixed-matrix-coordinate-pair-xor-index-encoding.md) | verified | medium | 2026-12-17 |
| [6502 超长可逆指令流：模式匹配高层操作后反向执行恢复输入](ctf-reverse-6502-reversible-op-stream-inversion.md) | verified | high | 2026-11-06 |
| [a = 1337·a mod 133713371337 的 64 位乘法取模 keystream 异或输入：z3 BitVec 逐字节约束求初值](ctf-reverse-64bit-mul-mod-recurrence-xor-z3-bitvec.md) | verified | medium | 2026-12-17 |
| [addtion plus：48 字节输入按 8 字节加密/16 字节比较，patch 比较与循环次数后用 Ponce 分块符号求解](ctf-reverse-addtion-plus-blockwise-symbolic-execution.md) | verified | medium | 2026-11-11 |
| [ADFGVX 6×6 坐标点击矩阵 + 行列和/MD5 约束爆破还原点击路径](ctf-reverse-adfgvx-click-matrix-md5-constraint-brute-force.md) | verified | high | 2026-11-06 |
| [AES 密钥取自程序自身代码：memmove(main, 0x7D0) 后 MD5 作 AES-128-CBC 密钥、零 IV 解密](ctf-reverse-aes-key-md5-main-code-bytes-zero-iv.md) | verified | high | 2026-12-13 |
| [AES-128 辅助表泄露 RK9/RK10：逐字节枚举恢复轮密钥并反推主密钥](ctf-reverse-aes128-aux-table-roundkey-recovery.md) | verified | high | 2026-11-06 |
| [AES-256-CBC 密钥扩展 Rcon 魔改：自定义轮常量表重建轮密钥并解密](ctf-reverse-aes256-custom-rcon-key-schedule-decrypt.md) | verified | high | 2026-11-06 |
| [AES-CBC 轮密钥逐块交换魔改：按 j%11 交换第 0 轮与第 n 轮后解密](ctf-reverse-aes-cbc-roundkey-swap-per-block.md) | verified | high | 2026-11-06 |
| [Android APK 三段校验链：手势 SHA-256 爆破 + JNI 可逆字节变换 + SQLite IV 的 AES-CBC 解密](ctf-reverse-android-pattern-sha256-jni-arx-aes-cbc-chain.md) | verified | high | 2026-11-06 |
| [Android JNI 登录校验逆向：用户名派生 XTEA key + hex 编码 + SSE 常量比较（getFlag 直读捷径）](ctf-reverse-apk-jni-username-xtea-hex-sse-compare.md) | verified | high | 2026-11-06 |
| [Android native RC4 密文比对绕过：Frida hook 比对函数取 correctCiphertext，已知明文构造恢复 RC4 密钥流](ctf-reverse-android-frida-keystream-recovery-bypass-rc4-compare.md) | verified | high | 2026-11-08 |
| [Android native 自定义字节码 VM 反推：以 out16(ticket)==field 建约束 + ticket 结构（10 格手势/时长分桶/4 个 LE16 校验和/CRC16）→ Z3 位向量求解 32 字节 ticket，再按 SHA-256/HMAC/HKDF 派生 key 做 AES-256-GCM 解密](ctf-reverse-android-native-vm-z3-ticket-hkdf-aes-gcm-vault.md) | draft | high | 2026-12-25 |
| [Android so 层 RC4 解出 XTEA key/iv 后按魔改 XTEA-CBC 轮逆推解密](ctf-reverse-android-so-rc4-derived-xtea-cbc-decrypt.md) | verified | high | 2026-11-08 |
| [Android so 移植到 Linux dlopen 做差分探测：Bionic 版本化符号置 0 + patchelf 去 DT_VERNEED/libandroid/liblog + Bionic 符号 shim + RegisterNatives 桩类，还原 native 算子后逐关求逆 12 关拼账单](ctf-reverse-android-so-linux-dlopen-differential-probe-operator-inverse.md) | draft | high | 2026-12-25 |
| [Android UE 游戏逆向：UE pak 内 XTEA-CBC 加密 WASM + 原生 VM/WASM 协同模拟，四轮可逆变换解 3941 次点击并派生 AES key/iv](ctf-reverse-android-ue-pak-encrypted-wasm-native-vm-co-simulation.md) | verified | high | 2026-11-06 |
| [Android 内嵌 CPython 的加密 sitecustomize.py：从 .so 静态提取 AES-ECB 脚本并还原运算符重载 RC4 校验](ctf-reverse-android-embedded-python-sitecustomize-aes-rc4.md) | verified | high | 2026-11-06 |
| [Android 多组件分段校验题：ContentProvider/广播/Deep Link 三通道取片段 + 自定义 Base64 + native 链式收口](ctf-reverse-android-multicomponent-fragment-chain-native-verify.md) | verified | high | 2026-11-06 |
| [Android 木马 so 字符串表分块 XOR 批量还原出 AES key/类名与签名，再对 Base64 密文做 AES 解密得 flag](ctf-reverse-android-native-string-table-xor-recover-aes-key.md) | verified | medium | 2026-12-10 |
| [angr entry_state 符号 stdin：explore 停在比较循环前，按 rbp 偏移 load 栈上整块密文缓冲并加等值约束](ctf-reverse-angr-entry-state-stack-ciphertext-constraint.md) | verified | high | 2026-12-11 |
| [angr 符号化 Windows 程序的 API 之后检查函数：blank_state 跳过 Windows API，按 32 位调用约定用 s.mem[esp+偏移].dword 手工补栈参数并符号化全局缓冲区](ctf-reverse-angr-windows-check-func-blank-state-manual-stack-args.md) | verified | high | 2026-12-17 |
| [angr 符号化全局 .bss 变量输入：entry_state 开 SYMBOLIC_WRITE_ADDRESSES 后 state.memory.store 固定地址写入 claripy.BVS](ctf-reverse-angr-symbolic-global-bss-memory-store-direct-address.md) | verified | high | 2026-12-17 |
| [angr 符号化动态内存输入：blank_state 后把 malloc 指针改成伪地址再写入符号向量](ctf-reverse-angr-symbolic-dynamic-memory-fake-pointer.md) | verified | high | 2026-11-13 |
| [angr 符号化命令行 argv 输入：entry_state(args) 传 claripy.BVS，调大 libc.buf_symbolic_bytes（默认 60 字节）并 argv.chop(8) 逐字节加可打印约束](ctf-reverse-angr-symbolic-argv-buf-symbolic-bytes-printable.md) | verified | high | 2026-12-17 |
| [angr 符号化文件输入：SimFile 模拟文件内容并把符号向量插入 state.fs](ctf-reverse-angr-simfile-symbolic-file-input.md) | verified | high | 2026-11-13 |
| [angr 符号执行基础 find/avoid：IDA 反汇编定位成功路径 0x400A84 与失败路径 0x400A90，full_init_state + simgr.explore(find, avoid)，found[0].posix.dumps(0) 直接取出通过校验的 stdin 输入](ctf-reverse-angr-simple-find-avoid-full-init-stdin.md) | verified | high | 2026-12-20 |
| [angr 约束表达式替代逐字符比较：explore 到比较点后 add_constraints 防路径爆炸](ctf-reverse-angr-constraints-avoid-path-explosion.md) | verified | high | 2026-11-13 |
| [angr 绕过入口反调试：blank_state 从反调试代码之后的地址起跑，手工设 rbp=rsp 并按 rbp 负偏移补齐 fgets 长度与函数表指针栈槽](ctf-reverse-angr-antidebug-blank-state-post-check-stack-layout.md) | verified | medium | 2026-12-17 |
| [angr 输入建模：blank_state 跳过输入函数后把 claripy 符号向量注入寄存器与手工布置栈](ctf-reverse-angr-symbolic-registers-manual-stack-input.md) | verified | high | 2026-11-13 |
| [APK Java 层 mod 26 密钥位移校验逆推：跳过 _{} 原样保留，密钥下标仍按整串位置取模](ctf-reverse-apk-java-mod26-vigenere-punct-skip-key-index.md) | verified | high | 2026-12-13 |
| [APK Java 层魔改 XTEA：每轮额外异或 (sum+轮号)，解密按 31→0 倒序还原](ctf-reverse-apk-java-modified-xtea-round-counter-xor-decrypt.md) | verified | high | 2026-12-13 |
| [APK native NEON 校验逆向：vqtbl1q_s8 查表重排 + veorq_s8 异或 + 3 字节分组 ROR 与换表 Base64](ctf-reverse-apk-native-neon-vqtbl-shuffle-xor-ror-custom-base64.md) | verified | high | 2026-11-07 |
| [APK native 三段校验逆解：TEA 16 轮 + GF(2^8) 矩阵求逆 + LCG 异或流](ctf-reverse-apk-native-tea-gf256-matrix-lcg.md) | verified | high | 2026-11-06 |
| [APK native 密钥数组的 DCD 常量经 hide_key 运行时异或还原后做周期 XOR：静态套用同一异或链恢复 key 解出 flag](ctf-reverse-apk-native-key-hide-dcd-xor-periodic.md) | verified | high | 2026-12-10 |
| [APK native 自定义 RC4：S 盒初始化为 [1..255,0] + 6 字节 key，解出凭证后再反向 RLE 还原 flag](ctf-reverse-apk-native-custom-rc4-sbox-rle-credential.md) | verified | high | 2026-11-07 |
| [APK 内加密 Lua 的提取与逆推：libluajava 的 luaL_loadbuffer 取解密字节码、unluac 反编译、复现魔改 XTEA 校验](ctf-reverse-apk-encrypted-lua-loadbuffer-unluac-modified-xtea.md) | verified | high | 2026-12-13 |
| [APK 内嵌 V8 执行远程 JS：自注册 my_encryption→RSA 加密，逆出模数分解后解密外传文件内容](ctf-reverse-apk-v8-jsengine-registered-rsa-modulus-decrypt.md) | verified | high | 2026-12-10 |
| [APK 加密归档逆向：64 维低密度背包 LLL 还原选择向量，派生 ChaCha20 密钥解密 RBV2 归档](ctf-reverse-apk-knapsack-chacha20-vault.md) | verified | high | 2026-11-05 |
| [APK 原生 ChaCha20 校验：识别 expand 常量与 counter=1 后异或还原 flag](ctf-reverse-apk-chacha20-counter-one-native.md) | verified | high | 2026-11-06 |
| [APK 原生校验黑盒反推：Hook Java eq 与 native strcmp，用 XOR 线性关系消去 keystream](ctf-reverse-android-native-luajit-xor-keystream-cancel.md) | verified | high | 2026-11-07 |
| [APK 多层加载链：Lua 5.3 字节码解出 hex dex → 反射改 key → native 加载 wasm 实现 RC4](ctf-reverse-apk-lua-bytecode-dex-wasm-rc4-chain.md) | verified | high | 2026-12-10 |
| [APK 多源参数派生 RC6 密钥：DEX 音律序列 + ELF 常量 + assets DB CRC 流](ctf-reverse-apk-rc6-base58-dex-db-derive.md) | verified | high | 2026-11-06 |
| [APK 环境状态绑定校验：dex/签名哈希 + 资源 ID + 自定义 chunk 折叠为 VM keystream](ctf-reverse-android-apk-environment-state-derived-keystream.md) | verified | medium | 2026-11-06 |
| [APK 签名 SHA1 作异或密钥：还原被 UI 隐藏的 flag](ctf-reverse-apk-signature-sha1-xor-key-hidden-flag.md) | verified | high | 2026-11-06 |
| [APK 签名双哈希派生 RSA 素数 + md5(p/q) 作 AES key/iv：native OpenSSL BN 加密链逆解](ctf-reverse-apk-signature-double-hash-rsa-aes.md) | verified | high | 2026-12-10 |
| [APK 运行时释放 yongye.dex 的提取 + assets 内 MP3 MD5 前缀作 RC4 密钥解出 VIP 码](ctf-reverse-apk-runtime-dex-asset-md5-rc4-vip.md) | verified | high | 2026-12-10 |
| [APL 数组语言单行混淆程序阅读：从右向左求值 + {} 函数 ⍵/⍺，用 tryapl 试运行子表达式逐段识别 ⎕UCS/⍴/⊤/⊥/⊖/⌽/≠/↑/∊/¨/⍳/⌊ 等符号，还原矩阵变换 + 移位异或的加密流程](ctf-reverse-apl-array-language-right-to-left-symbol-experiment-deobfuscate.md) | verified | medium | 2026-12-20 |
| [ArkTS ABC 三步串联加密逆向：KSA 下标互换 + 加法替代异或的 RC4、单字节 RSA 与换表 Base64](ctf-reverse-arkts-abc-modified-rc4-addition-rsa-custom-base64.md) | verified | medium | 2026-11-08 |
| [ArkTS ABC 双段 flag 逆向：长度偏移+索引递减变换与 Base64 反转，绕过百万次点击门控](ctf-reverse-arkts-abc-two-part-flag-string-transform.md) | verified | medium | 2026-11-08 |
| [AutoJS APK 加密 main.js 解密：AES key 由应用元数据 MD5 派生，IV 复用 buildID+name 的 MD5 十六进制串前 16 个字符](ctf-reverse-autojs-encrypted-main-js-aes-key-iv-derived.md) | verified | high | 2026-11-16 |
| [Autothink 组态工程逻辑逆向：FBD 迷宫位图还原与上升沿计数篡改](ctf-reverse-autothink-plc-project-maze-counter-tamper.md) | verified | high | 2026-11-06 |
| [Base64 换表 + 索引魔改还原：先映射回标准表再按 key 逆运算](ctf-reverse-base64-table-index-mutation.md) | verified | high | 2026-11-06 |
| [Bevy/Rust ECS 游戏逆向：按 system 注册字符串定位 run_unsafe 虚表，跨多个 system 拼出 XXTEA×3+XOR 校验并按运行约束复现](ctf-reverse-bevy-ecs-system-vtable-xxtea-cross-system-verify.md) | verified | medium | 2026-12-11 |
| [BIOS ROM 逆向与远程单比特翻转：qemu-system-i386 -bios 启动 + gdb -s -S dump 0x100000 起内存并重定位 IDA，翻 data[19] 最高位让 data[19]^data[24] 从 0xc8000 变成 0xc0000 命中内存中的 flag 串](ctf-reverse-bios-rom-qemu-gdb-dump-xor-remote-bitflip.md) | verified | high | 2026-12-20 |
| [boost::program_options + spirit::phoenix 表达式求值器逆向：name 既作 24 点算式（5e0*(5-1/5)）又作 XOR 解密 key，利用 || 笔误与 MD5 校验](ctf-reverse-evil-boost-program-options-spirit-phoenix-calc-24game.md) | verified | high | 2026-12-15 |
| [Brotli 内嵌前端 + RC4 + XTEA + XOR 掩码多层解密](ctf-reverse-brotli-embedded-js-rc4-xtea-xor.md) | verified | high | 2026-11-07 |
| [Bukkit 插件用成就依赖链编码 flag 半字节：jadx 逆向与路径还原](ctf-reverse-bukkit-advancement-chain-nibble-encoding.md) | verified | high | 2026-11-06 |
| [C 内嵌加密 Lua 源码的逆向：luaL_newstate 断点 dump 明文、还原手写 BitXOR 并复现 random 序列通过校验](ctf-reverse-c-lua-embedded-encrypted-source-memory-dump.md) | verified | high | 2026-11-18 |
| [C 有符号 int 与无符号 unsigned int 比较按 32 位二进制（补码）判等：%d 打印无符号大数显示为负数，-1 与 0xffffffff 相等](ctf-reverse-signed-unsigned-compare-two-complement-equality.md) | verified | high | 2026-12-17 |
| [C# 按钮点击计数触发隐藏校验：dnSpy 下断点 dump 运行时迷宫，密钥取自控件几何属性](ctf-reverse-csharp-click-counter-hidden-branch-dnspy-dump.md) | verified | medium | 2026-12-13 |
| [C#/.NET CTF 逆向：dnSpy 反编译、de4dot 去混淆与逐字节算术校验逆推](ctf-reverse-dotnet-dnspy-de4dot-arithmetic-inverse.md) | verified | high | 2026-11-06 |
| [C++ boost 校验逆向：boost::spirit 解析 "a@b#c" + boost::mt19937 种子枚举（拷贝构造保留状态）+ 与/或笔误多解与 md5 唯一化](ctf-reverse-cplusplus-boost-spirit-mt19937-seed-bruteforce.md) | verified | high | 2026-12-15 |
| [C++ std::string substr 切片互比校验：按 (pos,len) 映射重排内置参考串还原输入](ctf-reverse-cpp-string-substr-slice-compare-reorder-input.md) | verified | high | 2026-12-19 |
| [C++ STL 高阶函数混淆逆向：std::transform 一元 lambda 加首项、std::accumulate 二元 lambda 折叠反转向量后比对 fib 数列](ctf-reverse-cpp-stl-transform-accumulate-lambda-reverse.md) | verified | high | 2026-12-16 |
| [C++ 向量构造字节码的自定义 VM 逆向：4 条指令解释器与常量表异或](ctf-reverse-cpp-vector-bytecode-vm-constant-xor.md) | verified | high | 2026-11-06 |
| [C++ 异常处理实现的平坦控制流：在异常分发点下断循环 continue 记录 $rax 轨迹还原被拆散的加密循环，再按正向 en() 逐轮取逆解自定义 16 字节分组密文](ctf-reverse-cpp-exception-flattening-gdb-rax-dispatch-trace-block-cipher-inverse.md) | verified | medium | 2026-12-20 |
| [C++ 源码字符画标识符混淆：新建翻译单元编译打印常量表达式，再用 z3 解等式还原输入](ctf-reverse-cpp-ascii-art-identifier-compile-print-z3.md) | verified | high | 2026-12-13 |
| [C++ 自定义寄存器 VM 逆向：定长三 word 指令，首 word 高 8 位为条件执行 flag、低 8 位为 opcode，func_table 按 opcode-1 分发 handler，标注结构体后写 Python 解释器反汇编并逆 4 轮相邻异或与 (36+i)*2 异或校验](ctf-reverse-vm-fixed-three-word-highbyte-flag-lowbyte-opcode-dispatch.md) | verified | high | 2026-12-19 |
| [C++ 虚表分发的自定义寄存器 VM 逆向：vtable 槽位即 opcode handler，还原 Vm 结构后写脚本反汇编硬编码字节码（hi/lo 半字节操作数、4 字节大端 push、xor_block 自解密），按 32 位小端比较常量逆序拼 flag](ctf-reverse-cpp-vtable-dispatch-register-vm-hi-lo-nibble-bytecode-disasm.md) | verified | high | 2026-12-20 |
| [C++ 虚表构造函数混淆：魔改 TEA 生成状态掩码再异或还原输入](ctf-reverse-cpp-vtable-modified-tea-mask-xor.md) | verified | high | 2026-11-06 |
| [C++ 逆向：按 i%3 轮换 0x1f/0x20/0x21 异或的还原 + 用 Str/unk 全局变量 X-ref 挖出主流程“结束后”的隐藏校验函数（access denieda 逆推）](ctf-reverse-mod3-rotating-xor-constant-xref-hidden-validation.md) | verified | high | 2026-12-17 |
| [cccha：三类花指令（call $+5 改返回地址、jmp db、抵消式）patch 后识别 ChaCha20 恢复密钥流](ctf-reverse-cccha-flower-patch-chacha20.md) | verified | high | 2026-11-09 |
| [Crackme 以全字符和值当 srand 种子：srand(sum ^ 0x31333359) 生成 42 个 rand()，逐字符与 hack_one(rand, char)（模 0xFAC96621 的 mul/div 幂链）比对 42 个硬编码 dword；遍历 sum=42..255*42 重放随机数，固定 sum=3681 逐字符 0..254 暴力](ctf-reverse-srand-char-sum-seed-hack-one-mod-hash-bruteforce.md) | verified | medium | 2026-12-20 |
| [CrackMe 口令 = CPUID 厂商字符串 + 固定后缀：malloc 0xf、cpuid 取 EBX/EDX/ECX 经 shift_int_to_char 拆字节写入后 strcmp，不同 CPU 答案不同](ctf-reverse-crackme-cpuid-vendor-string-suffix-password.md) | verified | medium | 2026-12-21 |
| [CrackMe 时间窗校验：cur_hour() 取 localtime 的 struct tm 偏移 8（tm_hour），(hour-5)≤1 无符号比较只放行 5–6 点，把系统时间改到 05:00–06:59 即过时间条件](ctf-reverse-crackme-localtime-tm-hour-time-window-bypass.md) | verified | medium | 2026-12-21 |
| [Crackme 注册机：固定种子 srand 派生可预测 AES 密钥 + 对密文的校验和用填充字段暴破满足](ctf-reverse-crackme-fixed-srand-aes-key-checksum-padding-keygen.md) | verified | high | 2026-11-08 |
| [CrackMe 自注入校验 shellcode：UPX 脱壳 + patch 反调试后，OpenProcess 自身 PID + VirtualAllocEx/WriteProcessMemory 投递 srand(0x3419) rand() 异或的 139 字节 shellcode 并 call rax](ctf-reverse-self-inject-srand-rand-xor-shellcode-check.md) | verified | high | 2026-12-10 |
| [crack：512 位 0/1 输入按位累减 v27，令 v27==0 即求 512×512 矩阵最大路径和 → 简单 DP + 回溯输出位串；随后解密出的 VM 校验 v6+=digit<<i 满足 v6*7==0xf423f（解 79889000968999）](ctf-reverse-crack-512bit-01-matrix-dp-maxpath-and-bit-shift-sum-vm.md) | verified | medium | 2026-12-16 |
| [CRC32 校验表缺失项恢复：reverse 求 4 字节原像 + 未知位置排列爆破，恢复 AES key](ctf-reverse-crc32-table-missing-entry-reverse-permutation.md) | verified | high | 2026-11-09 |
| [CTF 勒索软件逆向：XOR 字符串 + CRC32 种子 + MT19937 流 XOR 解密](ctf-reverse-ransomware-xor-crc32-mt19937-keystream.md) | verified | high | 2026-11-06 |
| [CTF 迷宫逆向：10×10 硬编码地图 WASD 移动校验，BFS 求最短路径后 MD5 得 flag](ctf-reverse-fixed-grid-wasd-maze-bfs-path-md5.md) | verified | high | 2026-11-07 |
| [CTF 逆向：rcl/jb 循环还原字节「左移进位次数+尾零个数」特征，vftable 虚调用定位分组校验后分类爆破](ctf-reverse-easyre-rcl-carry-trailing-zero-vtable-solve.md) | verified | high | 2026-11-16 |
| [CTF 逆向：按程序内权值公式重建 Huffman 编码表，解码 TEA 解密后的 0/1 位流](ctf-reverse-huffman-weight-formula-codebook-tea-bitstream.md) | verified | medium | 2026-11-16 |
| [CTF 逆向：运行时隐藏加密表识别（AES S-box/SHA-256 常量表）+ 逐字节爆破还原 64 字节 flag](ctf-reverse-hidden-runtime-table-aes-sha256-bytewise-bruteforce.md) | verified | high | 2026-11-17 |
| [ctypes 加载原 PE 调用内部函数：GenKey/B90/D30 复用，Python 只逆 E70/B10](ctf-reverse-ctypes-load-pe-call-internal-functions.md) | verified | high | 2026-11-06 |
| [CUDA 二进制逆向：cuobjdump -sass -ptx 还原核函数，按 grid/block/thread 映射逐段还原混淆算法并用 GPU 重写解密核函数](ctf-reverse-cuda-cuobjdump-ptx-sass-kernel-mapping-decrypt.md) | verified | medium | 2026-12-11 |
| [Cython pyd 校验器盲测：替换模块函数返回值包装成「比较即打印」的 Symbol 对象，从 __eq__ 日志读出每段期望值，再枚举被掩码吃掉的高位补出 8 位 hex 输入](ctf-reverse-pyd-symbol-eq-oracle-masked-permutation-enumeration.md) | verified | medium | 2026-11-08 |
| [debug_maze 逆向：TLS 回调隐藏逻辑 + PEB 花指令反调试 + 异常分发 VM + SM3 校验迷宫](ctf-reverse-tls-callback-exception-vm-sm3-maze.md) | verified | high | 2026-11-13 |
| [DES-ECB 纯干扰：比较对象是 PKCS#7 填充后的明文 hex，不是密文](ctf-reverse-des-red-herring-pkcs7-padded-plaintext.md) | verified | high | 2026-11-06 |
| [DLL 导出序号链逆向：IDA Python 还原 1-48 号调用顺序，按序调用改 CAST128 密钥解密内嵌 PE 与 Beep 校验输出 flag](ctf-reverse-dll-ordinal-chain-cast128-beep-flag.md) | verified | high | 2026-11-12 |
| [DOCM 宏用 certutil -decode 释放 PE：olevba 提取宏 + 位移 6/异或 7 校验逆运算](ctf-reverse-docm-vba-certutil-decode-shift-xor-check.md) | verified | high | 2026-11-08 |
| [DontEatME：patch ZwSetInformationThread 反调试；一串魔改 Blowfish 只用于生成 dword_4053A8 表；check 按 a/d/s/w 移动坐标并对表取值的 DFS 求唯一路径，再手动求逆魔改 Blowfish 解 flag](ctf-reverse-zwsetinformationthread-patch-blowfish-table-dfs-wasd-path.md) | verified | medium | 2026-12-16 |
| [DOS/MBR 引导扇区逆向：psadbw 绝对差和校验用 z3 建模，逐轮清零第 i 与 i+8 字节分离高低 8 字节约束，解出 16 字符后按 [12:]+[8:12]+[:8] 三段重排还原 flag](ctf-reverse-mbr-boot-sector-psadbw-absdiff-z3.md) | verified | medium | 2026-12-20 |
| [Electron asar + Rust WASM 许可证校验：32 位滚动哈希碰撞 + Z3 联立解锁输出约束](ctf-reverse-electron-asar-wasm-license-hash-collision-z3.md) | verified | medium | 2026-11-06 |
| [ELF REL 可重定位目标文件差分重定位建模：未定义符号作输入位点还原仿射校验](ctf-reverse-elf-rel-differential-relocation-affine-model.md) | verified | high | 2026-11-06 |
| [ELF 三层可逆校验逆解：256 字节 S-box + 前缀异或链 + 8 位重排](ctf-reverse-elf-sbox-rolling-xor-bit-permutation-inverse.md) | verified | high | 2026-11-06 |
| [ELF 三阶段加密逆向：位交换/加减/XOR + .data 代码块复制到 RWX 页自解密](ctf-reverse-elf-rwx-selfdecrypt-staged-transform.md) | verified | high | 2026-11-06 |
| [ELF 登录校验 SM4 加密链逆向：用户名转 hex → 标准 SM4（FK/CK 密钥扩展、硬编码 key）→ 大写 hex → 换表 Base64 比较，逆序解出用户名](ctf-reverse-sm4-standard-custom-base64-hex-username.md) | verified | high | 2026-12-16 |
| [ESP32-S3 RF 发射固件逆向：JPEG COM 取频道/ID，Xtensa 还原 16 字节触发帧与校验](ctf-reverse-esp32-rf-trigger-frame-reconstruction.md) | verified | high | 2026-11-06 |
| [exec 多层 base 编码源码还原 + 分段 RC4：密钥流先加 2 再异或且每段重置状态](ctf-reverse-exec-multilayer-base-segmented-rc4-keystream-plus2.md) | verified | high | 2026-12-13 |
| [exit(code) 返回下标当 oracle：把比较失败改成 exit(i)，用子进程返回码逐字节爆破 flag](ctf-reverse-exit-code-index-oracle-byte-brute.md) | verified | high | 2026-11-08 |
| [findit 逆向：6 位口令 MD5 爆破 + 字节置换异或链多解 DFS 还原](ctf-reverse-md5-prefix-crack-byte-permute-xor-dfs.md) | verified | high | 2026-11-13 |
| [FJM 高地址 RV32 状态机：逆向输入格式与 16-bit 状态约束恢复 flag body](ctf-reverse-fjm-rv32-state-machine.md) | verified | high | 2026-11-06 |
| [FNV-1a 假 flag + 29 字节自定义逐字节变换逆解](ctf-reverse-fnv1a-decoy-29byte-transform-inverse.md) | verified | high | 2026-11-06 |
| [FNV-1a 取模跳表分发 + 131 进制哈希反解：剔除假 flag 分支](ctf-reverse-fnv1a-jumptable-base131-hash.md) | verified | high | 2026-11-06 |
| [fork 子进程解密 + 父进程比较的校验题：ptrace 跟到断点读子进程 r0 拿到明文，再用 5 个 key 常量与三组差值反推 flag](ctf-reverse-fork-child-decrypt-parent-compare-ptrace-r0-key.md) | verified | medium | 2026-12-21 |
| [Frida 主动调用破解卡死校验型逆向题：逐进程超时爆破合法下标 + 主动调用内部 qpow/mod 求种子 + patch 哈希输入取 flag](ctf-reverse-frida-active-call-timeout-bruteforce-seed-patch.md) | verified | medium | 2026-12-09 |
| [Game Boy ROM 逆向：IDA 选 z80 处理器，按 LOSER/DEAD 字符串交叉引用定位校验与碰撞死亡分支，z80 nop(0x00) 补丁绕过死亡判定，bgb 断在 cp 比较处读寄存器 a(输入) 与 c(正确值) 逐位录出答案](ctf-reverse-gameboy-rom-ida-z80-bgb-compare-breakpoint-flag.md) | verified | high | 2026-12-17 |
| [GBA ROM 用 DMA 寄存器当布尔门：unary 按键编码 + 电路反解](ctf-reverse-gba-dma-boolean-circuit-unary-input.md) | verified | high | 2026-11-06 |
| [GBA ROM 逆向：radare2 按字符串交叉引用定位打印函数并用补丁验证，找到 %c 输出循环后发现逐字符 = 常量串 XOR 手柄输入单字节，256 爆破还原 flag](ctf-reverse-gba-rom-radare2-print-func-patch-xor-single-byte-bruteforce.md) | verified | medium | 2026-12-20 |
| [gdb Python 黑盒逐字节明文爆破：断点监控加密输出，与已知密文逐字节比对还原 flag](ctf-reverse-gdb-blackbox-bytewise-plaintext-brute.md) | verified | high | 2026-11-07 |
| [GDB 在解密函数返回后的指令下断点，直接读全局 flag_buf 中的明文（无需逆算法）](ctf-reverse-gdb-breakpoint-after-decrypt-dump-global-flag-buffer.md) | verified | high | 2026-12-20 |
| [GIF 像素打包为十进制大整数流：逆向还原图像与二维码](ctf-reverse-gif-pixel-shift-packing-integer-stream.md) | verified | medium | 2026-11-06 |
| [Go CTF pic.exe：5 字符 RC4 密钥 + PNG 文件头已知明文爆破](ctf-reverse-go-pic-rc4-short-key-png-header-bruteforce.md) | verified | medium | 2026-11-06 |
| [Go 程序 paper.bin 多层逆向：XOR/ROL 解包 + RC4-like 控制块 + 改造 XXTEA 参数派生](ctf-reverse-go-paper-bin-rc4-custom-xxtea-multilayer.md) | verified | high | 2026-11-06 |
| [Go 魔改 SM4：FK 异或固定 MASK + 种子派生 16 字节 key 解密 .data 密文](ctf-reverse-go-modified-sm4-fk-mask-key-derivation.md) | verified | high | 2026-11-06 |
| [Godot 4 单文件导出逆向：EXE 尾部 GDPC 内嵌 PCK + 40 字节头 AES-256-CFB 资源解密](ctf-reverse-godot4-embedded-pck-encrypted-resource-aes-cfb.md) | verified | high | 2026-11-06 |
| [Godot GDExtension 伪 DLL 逆向：RC4 解密 + 12 字节热补丁跳转自解密 shellcode + 魔改 Base64/LCG 求逆](ctf-reverse-godot4-gdextension-rc4-hotpatch-shellcode.md) | verified | high | 2026-11-06 |
| [Godot 游戏逆向：pck/gdc 解包反编译、12 位十进制编码还原与补丁重打包](ctf-reverse-godot-pck-gdc-decompile-patch-repack.md) | verified | high | 2026-11-06 |
| [GPT-2 logits 序列反推输入：逐 token MSE 匹配与 loss 断崖剪枝](ctf-reverse-gpt2-logits-inversion-mse-token-recovery.md) | verified | high | 2026-11-06 |
| [HarmonyOS 手势锁逆向：N-API verifyPattern 校验 + XXTEA 解 9 元组恢复解锁顺序](ctf-reverse-harmonyos-pattern-lock-napi-xxtea-recover.md) | verified | medium | 2026-11-08 |
| [hash 逆向：MD5 摘要偶数位异或 1 还原 + 弱口令 birthday 爆破](ctf-reverse-md5-digest-even-xor1-birthday-crack.md) | verified | high | 2026-11-13 |
| [IDA 反编译硬编码常量失真时以汇编立即数修正：负常量/符号扩展导致 TEA 密钥错误的重写解密](ctf-reverse-ida-negative-constant-asm-correction-tea.md) | verified | medium | 2026-12-10 |
| [IDA 的 8 字节字符常量是小端反序的：逐 qword 反转得内存序假 flag，再与整数数组逐字节异或还原真 flag](ctf-reverse-ida-qword-little-endian-reversed-xor-array.md) | verified | high | 2026-12-17 |
| [int3 调度基本块的控制流混淆：父进程 ptrace 转储结构体并重建 CFG](ctf-reverse-int3-basic-block-cfg-recovery.md) | verified | high | 2026-11-07 |
| [Intel AMX 矩阵乘法实现的状态机逆向：64 符号转移 + 行和约束 BFS](ctf-reverse-intel-amx-matrix-state-bfs.md) | verified | medium | 2026-11-06 |
| [Intel PT 硬件分支追踪还原爆破循环：perf_event_open 抓 trace 后用 ptdump 解析 TNT 包，按 taken/not-taken 模式逐字节读出 flag](ctf-reverse-intel-pt-tnt-packet-flag-brute-recovery.md) | verified | medium | 2026-12-19 |
| [Intel PT 轨迹逆向：simple-pt fastdecode 解 packet 取 TNT（taken/not-taken）位串模拟 JCC 还原循环生成字符；多线程时按 perf.sideband 线程切换顺序重排](ctf-reverse-intel-pt-tnt-packet-branch-simulation-sideband-thread-reorder.md) | verified | medium | 2026-12-19 |
| [iOS ARM64 Mach-O 游戏逆向：Unicorn 装载 + 用直接 actor handler 替换 Mach IPC，复现 RC4 解密](ctf-reverse-ios-macho-unicorn-mach-ipc-rc4.md) | verified | high | 2026-11-06 |
| [iOS ARM64 无调试环境逆 Crypto 题：用 Unicorn 模拟 init 段机器码，从内存里直接取魔改 Base64 表与 RC4 解密结果](ctf-reverse-ios-arm64-unicorn-init-string-base64-table-rc4-decrypt.md) | verified | high | 2026-11-09 |
| [iOS CrackMe：CCCrypt AES-128-CBC 校验口令，key/iv 与固定串 XOR 掩码后离线解密](ctf-reverse-ios-cccrypt-aes-xor-masked-key-iv.md) | verified | high | 2026-12-10 |
| [iOS CrackMe：deb 内 dylib Hook generate 生成比较串，静态还原「图片字节→奇数位十六进制→XOR 表」，再按逐字符异或+5 反推 flag](ctf-reverse-ios-hook-generate-image-bytes-xor-key-flag.md) | verified | high | 2026-12-10 |
| [iOS IPA 逆向：UUID 正则格式校验 + SHA256(格式串字段错位) 的十六进制子串与 replace 链还原各段 flag](ctf-reverse-ios-ipa-uuid-regex-sha256-substring-replace-flag.md) | verified | high | 2026-12-13 |
| [iOS Mach-O Swift 九宫格手势逆向：路径数字串加权编码与 target_all 反查](ctf-reverse-ios-swift-nine-grid-path-weight-encoding.md) | verified | high | 2026-11-06 |
| [Java String.hashCode 8 位数字授权码爆破：按 h*31+c 逐位枚举匹配 32 位目标](ctf-reverse-java-string-hash-8digit-bruteforce.md) | verified | high | 2026-11-06 |
| [Java 字符流（InputStreamReader/FileReader）读二进制时非法序列被替换为 U+FFFD(65533)：逆向复现校验算法须按解码后 char 值计算](ctf-reverse-java-charset-reader-binary-fffd-65533.md) | verified | high | 2026-12-14 |
| [JIT 型 VM 逆向：munmap 时机抓生成的 x64 或按字节码语义用 claripy 重建表达式，把 XOR 链拆成独立模方程后按 hex 分块 2^32 爆破](ctf-reverse-jit-vm-claripy-expression-split-mod-equations-bruteforce.md) | verified | medium | 2026-12-13 |
| [keygenme 序列号校验逆向：128 hex→16 DWORD、16 个固定密钥、XOR 链式(extra=前一密文块)解密、CRC32 校验与注册机编写（movzx/movsx 差异）](ctf-reverse-keygenme4-xor-chain-crc32-keygen.md) | verified | medium | 2026-11-07 |
| [KeygenMe 魔改 XTEA 自耦合校验 trick：KEY[0] 既是密钥又是密文（sign 加密结果须等于 KEY[0]），固定其余密钥字 + 多线程按线程号切高位暴力 KEY[0]](ctf-reverse-keygenme-xtea-self-referential-key-bruteforce.md) | verified | high | 2026-11-08 |
| [Kotlin/Native so 保留符号的 Android 逆向：JNI 自注册定位 native_natget，XOR 常量还原 AES-GCM key 与 AAD 解密](ctf-reverse-android-kotlin-native-jni-xor-aes-gcm.md) | verified | high | 2026-12-11 |
| [Language Server Protocol 二进制逆向：patch 父进程 code.exe 与文件名检查，利用 completion/applyEdit 协议还原状态，按 md5 首字节回溯解码 base58/反转/递增凯撒链](ctf-reverse-language-server-binary-parent-check-patch-chained-encoding-decode.md) | verified | medium | 2026-12-11 |
| [LinuxChal 多层逆向：花指令修复 + XOR 0x27 内嵌 ELF + 魔改 RC4 数组 + z3 解 NAND 电路](ctf-reverse-linux-junk-xor-embedded-elf-nand-circuit-z3.md) | verified | high | 2026-11-06 |
| [LLVM bitcode 逆向赛题：clang 把 .bc 编成本地可执行再上 IDA，识别 CRC-64/WE 后按 2 字节块独立爆破拼出 flag](ctf-reverse-llvm-bitcode-clang-native-crc64-block-bruteforce.md) | verified | high | 2026-12-10 |
| [LLVM pass 混淆的逐字符校验：每位字符满足三次多项式 i*A-(i²*B-i³)==C，枚举 0..255 还原 flag](ctf-reverse-llvm-obfuscated-per-char-cubic-equation-bruteforce.md) | verified | high | 2026-12-15 |
| [Love2D 游戏 lovely-injector 注入逆向：改 dump_all 标志导出 LuaJIT 字节码并反编译](ctf-reverse-love2d-lovely-injector-luajit-dump-decompile.md) | verified | high | 2026-11-07 |
| [ltrace 截获 srand 种子：复现 glibc rand()%127 密钥流逆异或校验](ctf-reverse-ltrace-srand-seed-rand-xor-keystream.md) | verified | high | 2026-12-12 |
| [Lua 5.3 字节码逆向：循环异或解密 + unluac + RC4/XOR 逆推](ctf-reverse-lua53-bytecode-xor-rc4.md) | verified | high | 2026-11-06 |
| [memcmp 长度写错只比 2 个 int：菜单状态机逆向 + reward 变换还原 flag](ctf-reverse-memcmp-length-bug-state-machine-reward.md) | verified | high | 2026-11-06 |
| [MFC 程序最小化后在内存出现 flag：EnumWindows 定位窗口 + ShowWindow(SW_MINIMIZE) + ReadProcessMemory 全内存扫描](ctf-reverse-mfc-minimize-window-memory-scan-flag.md) | verified | high | 2026-12-13 |
| [MIDI 生成器参数反推：用静态查找表 DFS 匹配输出音符序列，再按 -j/-m/-r 摩斯解码拿 flag](ctf-reverse-midi-generator-args-dfs-morse.md) | verified | high | 2026-12-10 |
| [MIPS 逆向：函数体每字节按位反转（bit-reversal）后才是真实指令，flag 数据依次异或 i+1、区间异或 0x30、再按周期 4 异或字节表](ctf-reverse-mips-bit-reversal-code-decrypt-xor-flag.md) | verified | medium | 2026-12-21 |
| [MIPS 逆向：字符串定位换表 Base64 与标准 RC4，按加密顺序逆解出 flag](ctf-reverse-mips-rc4-custom-base64-ereere.md) | verified | high | 2026-11-08 |
| [MMX/SIMD 字节级块加密逆运算：XOR→奇偶交换→循环左移→逐字节加 key](ctf-reverse-mmx-simd-block-xor-swap-rot-add.md) | verified | high | 2026-11-07 |
| [MSP430 单片机固件逆向：IDA 选 MSP430 反汇编识别 RC4，keygen 把单字节 i 线性派生进 key[4..7]（3i、2i、(i&0x74)<<1、i+0x50），枚举 0..255 试 ARC4 得明文](ctf-reverse-msp430-rc4-keygen-single-byte-brute.md) | verified | medium | 2026-12-19 |
| [M·CORE 固件逆向：先 RC4（key=testkey）再对结果做「从后往前累加异或」，倒序一次即可还原 flag](ctf-reverse-mcore-rc4-then-reverse-cumulative-xor.md) | verified | medium | 2026-11-08 |
| [NOR-Machine 单指令虚拟机逆向：从 PE 提取 16 位 NOR 字节码，按 mem[mem[IP+2]]=NOR(mem[mem[IP]],mem[mem[IP+1]]) 用 Python 仿真并逐字符爆破 flag](ctf-reverse-nor-machine-single-instruction-vm-emulate-bruteforce.md) | verified | high | 2026-11-12 |
| [NRO 顶点缓冲重绘：按 6 float/顶点 + 三角形光栅化还原白字 flag](ctf-reverse-nro-vertex-buffer-rasterization-text.md) | verified | high | 2026-11-06 |
| [obfusheader.h 花指令混淆动调：内存断点定位 memcmp，转储 rand 值与密文逆半字节交换/取反/16 位 XOR](ctf-reverse-obfusheader-dynamic-memcmp-rand-xor-nibble-swap.md) | verified | high | 2026-11-07 |
| [OLLVM 平坦化校验的 XOR 已知模板反推：以 .data 31 字符字典串（脚本补前导 0 成 32 字符 dic）为参照，三组 16 dword 常量数组异或还原 32 字节输入](ctf-reverse-ollvm-flat-xor-dict-template-recover.md) | verified | medium | 2026-12-19 |
| [ONNX ViT 后门逆向：图差分定位 flag 常量 + 逐层逆 Transformer 重建触发图](ctf-reverse-onnx-vit-backdoor-flag-constant-inversion.md) | verified | high | 2026-11-07 |
| [ONNX 模型 DCT 频域触发器逆向：构造频点命中触发图像](ctf-reverse-onnx-dct-frequency-trigger.md) | verified | high | 2026-11-06 |
| [PE 隐藏初始化改写 .data 中的 AES 密钥：静态/运行时内存差分恢复 XOR 补丁并解密](ctf-reverse-pe-runtime-data-patch-aes-key-diff.md) | verified | high | 2026-11-06 |
| [PELoader 内存 dump 脱壳 + 自定义 64 位 ARX 轮函数逆序还原 16 字节口令](ctf-reverse-peloader-dump-custom-arx-round-inverse.md) | verified | high | 2026-11-07 |
| [PNG 蓝通道 LSB 提取自定义 S-box：复现 AES-256 变体解密 flag](ctf-reverse-png-lsb-custom-sbox-aes256-decrypt.md) | verified | high | 2026-11-06 |
| [ptrace(PTRACE_TRACEME) 反调试定位与 patch：改条件跳转后动调 dump 栈上自解密明文](ctf-reverse-ptrace-traceme-patch-stack-selfdecrypt-dump.md) | verified | high | 2026-12-12 |
| [PyArmor 保护程序不脱壳：以受保护程序为黑盒 oracle 用已知输入差分推断自定义哈夫曼容器格式并解出内层文件](ctf-reverse-pyarmor-oracle-canonical-huffman-container.md) | verified | high | 2026-12-13 |
| [pyd 原生扩展当解密 oracle：import 后直接调用导出的 xor_crypt，遍历 0..2e6 整数密钥用明文前缀 flag 筛选](ctf-reverse-pyd-export-xor-oracle-key-bruteforce.md) | verified | high | 2026-12-10 |
| [PyInstaller + pyarmor 1shot 还原源码：逆自定义 XTEA 与 Carlotta 变换解密](ctf-reverse-pyarmor-pyinstaller-custom-xtea-carlotta.md) | verified | high | 2026-11-07 |
| [PyInstaller 反编译后按字频串约束还原：z3 解线性方程组得到"字符+频次"对，再按频次展开出 flag](ctf-reverse-pyinstaller-character-frequency-string-z3-linear-system.md) | verified | medium | 2026-12-10 |
| [PyInstaller 提取 marshal code object 后逆 XXTEA/btea 分组加密](ctf-reverse-pyinstaller-marshal-btea-xxtea-decrypt.md) | verified | high | 2026-11-06 |
| [pyo 反编译还原逐字符开方公式加密：用 flag 末尾 '}' 与密文末值确定 randint 乘数，再按字符集建表逆推](ctf-reverse-pyo-decompile-sqrt-per-char-random-multiplier-infer.md) | verified | high | 2026-12-14 |
| [Python 3.13 自定义 VM 逆向：隐藏容器解密 + 逐字节分支 oracle 求解](ctf-reverse-python-vm-hidden-container-branch-oracle.md) | verified | high | 2026-11-06 |
| [Python 3.8 pyc 反编译回退：pycdc 输出中断改 uncompyle6，垃圾代码中只取模块级 print 常量](ctf-reverse-pyc-pycdc-fail-uncompyle6-module-constant-extract.md) | verified | high | 2026-12-13 |
| [Python 逆向：monkey-patch str.__eq__ 记录 flag 校验的比较对](ctf-reverse-python-str-eq-monkey-patch-comparison-log.md) | verified | high | 2026-11-06 |
| [Pytrans ：PyInstaller ELF 解包 + 原生库十元方程组门禁 + marshal/dis 还原双网格迷宫按路径取 flag](ctf-reverse-pytrans-pyinstaller-elf-linear-system-marshal-dual-grid-maze.md) | verified | high | 2026-11-14 |
| [Qt 授权校验定位：错误串→signal→activate(QMetaObject) 追到 license 校验 slot，逆出自链式 enc_byte(c,magic) 后按 0x20–0x7f 可打印集逐字节爆破，通过后 AES 解密资源 PNG 并从内存 dump](ctf-reverse-qt-signal-activate-slot-enc-byte-ascii-bruteforce.md) | verified | medium | 2026-12-20 |
| [RC4 变种 S[i]=~i + (P⊕X)+A：用全 0/全 255 加密 oracle 反推 keystream 解密 PNG](ctf-reverse-rc4-inverted-sbox-add-xor-oracle-keystream.md) | verified | high | 2026-11-06 |
| [RC4 密钥由 MSVC rand(GetTickCount 种子) 逐字符生成：离线枚举种子空间、按 flag{ 前缀筛出正确解密](ctf-reverse-rc4-msvc-rand-tickcount-seed-bruteforce.md) | verified | high | 2026-12-10 |
| [RC4 逐字节异或指令处下 IDA 条件断点打印密钥流寄存器：绕过 KSA 逆向，直接与比较常量异或还原明文](ctf-reverse-rc4-xor-instruction-breakpoint-keystream-log.md) | verified | medium | 2026-12-17 |
| [RDMA Soft RoCE 逆向：用 rdma-core 调试符号建 IDA Type Library，dump WQE 理解 ATOMIC_FETCH_AND_ADD 自修改 CAS 校验](ctf-reverse-rdma-soft-roce-wqe-selfmodify-atomic-cas.md) | verified | high | 2026-11-10 |
| [RE 逆向两段校验：checktime 用 8 个 rand() 值乘固定系数等于常数的线性方程组解出 flag 前 8 位；check 变体 Base58 改密码表解码得后半段](ctf-reverse-linear-equations-rand-check-custom-base58-alphabet.md) | verified | medium | 2026-12-15 |
| [RE 逆向：getNum 从数字串 "27644437104591489104652716127" 按偏移切出 5 个模数，mod 按位求 input % m_i == r_i，中国剩余定理（CRT）解出 25 位 Key](ctf-reverse-multi-modulus-linear-congruence-crt-getnum-bigmod.md) | verified | high | 2026-12-17 |
| [RE 逆向：srand(time(0)) 生成三元一次方程组常数，scanf 读入的字符串按 10 字节偏移 atoi 成 3 个 int 两两求和校验，解方程构造 30 字节输入](ctf-reverse-srand-time-rand-three-linear-equations-atoi-offset.md) | verified | high | 2026-12-17 |
| [RE 逆向：把 func2 里查 matrix 表的 != 判断 patch 成 == 并用 gdb 在 cmp al 处下断点，从寄存器逐字节 dump 期望的 password](ctf-reverse-patch-cmp-gdb-breakpoint-dump-matrix-expected-password.md) | verified | high | 2026-12-17 |
| [Rust ELF 后门魔改 AES-128-CBC：自定义 S-box 与 ShiftRows，逆向外带流量解密 flag](ctf-reverse-custom-aes-sbox-shiftrows-c2-traffic-decrypt.md) | verified | high | 2026-11-06 |
| [rust_vm：Rust 自定义 VM 逆向，识别 8×8 位矩阵马步校验后用骑士巡游（Hamiltonian 路径）构造输入](ctf-reverse-rust-vm-bitboard-knight-tour-hamiltonian-input.md) | verified | high | 2026-11-12 |
| [SHA256 三字节滑动窗口 + 二叉搜索树乱序密文的逆向：3 字符爆破与 2 字节重叠链还原 flag](ctf-reverse-sha256-sliding-window-bst-bruteforce.md) | verified | medium | 2026-11-07 |
| [SMC 自解密 + 魔改 XXTEA：mix 改成同一变量双移位项，运行时 Attach 取真代码后逆轮](ctf-reverse-smc-runtime-attach-xxtea-same-var-double-shift-mix.md) | verified | medium | 2026-11-08 |
| [SMC 自解码逆向：静态看到函数地址处是加密数据，OllyDbg 单步到 call 寄存器（解密后的函数指针）处跟入，多层逐层跟进或全部解码后 dump](ctf-reverse-smc-selfdecode-dynamic-call-register-follow.md) | verified | medium | 2026-12-15 |
| [snake 逆向：PyInstaller pygame 程序 pyc 提取 + 游戏内盐值 + sha256(salt+flag) 掩码爆破](ctf-reverse-pyinstaller-pygame-salt-sha256-mask-crack.md) | verified | high | 2026-11-13 |
| [so .rodata 内嵌加密 dex 分段广播拼装：dump 后 jadx 提取隐藏校验逻辑](ctf-reverse-android-native-embedded-encrypted-dex-segment-dump.md) | verified | high | 2026-11-08 |
| [SPARC 大端 ROM 逆向与 ChaCha8 魔改验证：fake_flag XOR 密文再 XOR keystream](ctf-reverse-sparc-rom-chacha8-fakeflag-xor.md) | verified | high | 2026-11-06 |
| [SQLCipher 加密库密钥恢复：应用内多层编码藏 key 后 PRAGMA 解密导出](ctf-reverse-android-sqlcipher-key-recovery-export.md) | verified | high | 2026-11-08 |
| [SQLCipher 数据库密钥 = APK 签名证书 MD5：解库并按 PBKDF2WithHmacSHA256 重算用户口令](ctf-reverse-sqlcipher-key-apk-signature-md5-pbkdf2.md) | verified | high | 2026-12-10 |
| [SQLite VDBE 字节码逆向：把 addr/opcode/p1-p5 当汇编读，Column + Function(substr) + Ne 逐位比较还原输入](ctf-reverse-vdbe-bytecode-column-substr-ne-comparison-flag.md) | verified | medium | 2026-12-21 |
| [Strace 系统调用跟踪定位文件型 CrackMe：openat 报错回显所需文件名、read 后紧跟拒绝分支，再到 radare 找比较串 scrambled egg 42 填进文件通过](ctf-reverse-crackme-strace-openat-file-compare-string.md) | verified | medium | 2026-12-21 |
| [Swift String 迭代引发的 UTF-8 重编码混淆：c2/c3 前缀还原后逆向多层加密链](ctf-reverse-ios-swift-utf8-reencode-obfuscation-chain.md) | verified | high | 2026-11-08 |
| [Switch NRO 尾部追加 JPEG：按 SOI/EOI 边界 carve 提取隐藏图片](ctf-reverse-nro-appended-jpeg-carving.md) | verified | high | 2026-11-06 |
| [Tcl/Tk 解释器逆向题：Tcl_CreateInterp→Tcl_Init→Tk_Init→Tcl_EvalFile 执行拖入的 TCL 脚本，check 要求 12 行各取头 2 字符拼 24 字符后 SHA256 前 20 hex=a683618184fc18105b71、EnumChildWindows 计 TkChild×10+Button==13、cwd 匹配且存在 Taskmgr.exe 后被 Terminate；解：照参考窗写 12 条命令，cmd.exe 改名 Taskmgr.exe 绕过 TCL exec invalid argument](ctf-reverse-tcl-tk-evalfile-script-check-2char-sha256-childwindow-count.md) | verified | medium | 2026-12-20 |
| [TEA 家族标准算法逆向识别与解密：0x9E3779B9 定家族，按移位组合区分 TEA（<<4>>5 xor，32 轮）/ XTEA（<<4>>5>>11，三参 num_rounds）/ XXTEA（>>5<<2>>3<<4，rounds=6+52/n 两层循环）](ctf-reverse-tea-family-standard-xtea-xxtea-identification-decrypt.md) | verified | high | 2026-12-18 |
| [TEA 调块指针按 DWORD 下标步进：步长 32 字节只加密首块与 +0x20 块，中段明文直接从比较缓冲区取](ctf-reverse-tea-dword-pointer-stride-partial-encryption.md) | verified | high | 2026-12-13 |
| [Telink TC32 固件逆向：CRC-CCITT 约束恢复 AES key + 解密数据区还原双 QR](ctf-reverse-telink-tc32-crc-aes-qr.md) | verified | high | 2026-11-06 |
| [time(0) 时间种子 + 双轮 65537 次洗牌与自定义 mix：按样本 mtime 窗口爆破 seed 并逆变换](ctf-reverse-time-seed-shuffle-mix-bruteforce-mtime.md) | verified | high | 2026-11-06 |
| [TLS 回调 SMC + 双线程轮换表 Base64：按组左移码表并重排 6 位索引的逆向](ctf-reverse-tls-smc-rotating-base64-bit-permutation.md) | verified | high | 2026-11-18 |
| [Tracr 编译 Transformer 逆向：pickle/zstd stub 反序列化 + NumPy 前向 + residual_labels](ctf-reverse-tracr-transformer-residual-labels.md) | verified | high | 2026-11-06 |
| [Twofish 逆向解密：PEID/KANAL 签名或结构特征识别后，按 IDA 还原密钥编排（RS 0x14d / MDS 0x169）重写 16 轮逆函数解出密文](ctf-reverse-twofish-ida-key-schedule-inverse-decrypt.md) | verified | medium | 2026-12-15 |
| [Twofish 逆向：Q-box/MDS 查表识别、dump 表与逆向 16 轮 Feistel](ctf-reverse-twofish-table-dump-decrypt.md) | verified | high | 2026-11-06 |
| [Unicorn 用户态仿真 Android ARM64 JNI .so：伪造 JNIEnv/Java String 与导入桩，构建离线加解密 oracle](ctf-reverse-android-arm64-jni-unicorn-offline-oracle.md) | verified | high | 2026-11-06 |
| [Unity 游戏胜利条件对地图状态串做 SHA1：4/5 个位置的小组合排列爆破还原旗标](ctf-reverse-unity-mapstate-sha1-small-permutation-brute.md) | verified | high | 2026-12-14 |
| [UPX 脱壳 + PE .data 参数提取 + LCG 可打印字符环移逆推（OR 分支只解快分支）](ctf-reverse-upx-pe-data-lcg-printable-shift-or-branch.md) | verified | high | 2026-11-06 |
| [UPX 自定义 VM 逆向：PE 段表 VA 映射补零 + 不可达解密路径的 rol/xor/ror 求逆](ctf-reverse-upx-custom-vm-unreachable-decrypt-rol-xor-ror-inverse.md) | verified | high | 2026-11-06 |
| [UPX 自解压 ELF 内存 dump + VM 逐字符可逆变换反推（滚动 hash 与 pair check 复核）](ctf-reverse-upx-vm-rolling-hash-per-char-inversion.md) | verified | high | 2026-11-06 |
| [VBS 字符算术 dropper + 凯撒/Base64 校验：正则改写 VB 语法为 Python 跑出下层脚本，再把比较语句改为输出](ctf-reverse-vbscript-chr-dropper-translate-patch-output.md) | verified | high | 2026-12-13 |
| [VM 加密器逆向：core dump 恢复运行时上下文 + 两阶段 VM 变换逆序求逆](ctf-reverse-vm-encryptor-core-context-two-stage-inverse.md) | verified | high | 2026-11-06 |
| [VM 单字节校验的插桩侧信道爆破：Frida hook opcode 分发计数 / Pintools 指令计数，逐位选执行路径最长的字符](ctf-reverse-vm-instrumentation-instruction-count-bruteforce.md) | verified | high | 2026-11-06 |
| [VM 解释器中的 TEA 识别与解密：从 opcode 分发器还原 sum/delta 轮函数，按魔改 delta 与 36 轮反推 flag](ctf-reverse-vm-tea-interpreter-recovery.md) | verified | high | 2026-11-06 |
| [VM 题 opcode 编码还原：首字节低 2 位选操作数解析格式（1 字节/2 字符/字符+qword/3 字节大端拼装）、高 6 位选 handler](ctf-reverse-vm-opcode-low2-format-high6-dispatch.md) | verified | high | 2026-11-08 |
| [WASM 前端登录时间戳签名：覆盖 Date.now 在给定时间窗内爆破 MD5 前缀](ctf-reverse-wasm-login-date-now-timestamp-bruteforce.md) | verified | high | 2026-11-06 |
| [WASM 前端登录校验逆向：FNV-1a 用户名 + 8 轮 Feistel 逆解密码 + xorshift64* 密钥流解密](ctf-reverse-wasm-login-fnv1a-feistel-xorshift-keystream.md) | verified | high | 2026-11-06 |
| [WASM 逆向：strings 提取 base64 码表与密文，_check 逐字符 +3 变换，base64 解码后逐位减 3 还原 flag](ctf-reverse-wasm-strings-base64-check-char-add3-decode.md) | verified | medium | 2026-12-19 |
| [Windows PE 异常驱动状态机逆向：VEH + PAGE_GUARD/自定义 RaiseException(0xE04254xx) 改 RIP 进 landing pad（marker==channel 时 tag 恒等可离线跳过），62×24 帧表按 idx==accepted/magic/CRC-16 XMODEM/marker 校验并用 dword keystream XOR 解密，双槽字节码 VM（parity 切表、op10 混合）→ Z3 位向量求解 26 字节凭证](ctf-reverse-pe-veh-guard-exception-frame-keystream-dual-slot-vm-z3.md) | draft | high | 2026-12-25 |
| [wordy：jmp-db 花指令 EB FF C0 BF ?? 00 00 00 E8 批量 NOP 后重建 main 并自动提取 putchar 字符](ctf-reverse-wordy-jmp-db-patch-putchar-extract.md) | verified | high | 2026-11-09 |
| [xorshift Fisher-Yates 逆置换 + 38 字节自定义变换逆解](ctf-reverse-xorshift-fisher-yates-inverse-permutation-38byte-transform.md) | verified | high | 2026-11-06 |
| [XSLT 写成的栈式 VM 逆向：xsl:when 按元素名分派指令、drinks 当栈、æblegrød 跳 block，再把二分查找翻译成 XML 指令](ctf-reverse-xslt-xalan-stack-vm-isa-binary-search.md) | verified | high | 2026-12-18 |
| [XXTEA 魔改 delta 0x87654321 + 异或循环移位派生密钥：按自定义 mix 与 42 轮逆推](ctf-reverse-xxtea-custom-delta-derived-key.md) | verified | high | 2026-11-07 |
| [Z3 BitVec 建模复杂 flag 校验：字节变换 + SWAR popcount + SplitMix64 哈希约束求解](ctf-reverse-z3-bitvec-popcount-splitmix64.md) | verified | high | 2026-11-07 |
| [Z3 求解逆向题约束方程组：按变量表取值，注意移位与逻辑或](ctf-reverse-z3-constraint-equation-solve.md) | verified | high | 2026-11-06 |
| [Zig 加密器黑盒探测：构造输入确认字节→像素灰度恒等映射，直接读 secret 图像通道还原明文（有损 JPEG 用已知明文纠错）](ctf-reverse-zig-blackbox-byte-to-pixel-identity-mapping.md) | verified | high | 2026-11-12 |
| [三关串联校验逆向：魔方公式密钥 + FNV1a32、五元线性方程组与 seed 派生动态迷宫](ctf-reverse-multi-stage-cube-fnv1a-linear-system-dynamic-maze.md) | verified | medium | 2026-11-06 |
| [三寄存器虚拟机字节码题：输入长 0x1C，逐字节经 ((ch*0x3f)+0x78)%0x80 仿射变换后与常量数组比对，枚举可打印字符即可还原](ctf-reverse-vm-bytecode-affine-transform-per-byte-brute.md) | verified | medium | 2026-12-19 |
| [三层可逆编码逆向：标准 Base64 → strrev 字符串反转 → 逐字符与下标 i 异或，按逆序还原 .rdata 常量得 flag](ctf-reverse-base64-strrev-index-xor-three-layer-inverse.md) | verified | high | 2026-12-17 |
| [不逆算法，直接 GUI 自动化通关：pyautogui 点击+输入 + pywinauto UIA 读弹窗文本，用「已访问集合」剪枝跑 BFS](ctf-reverse-ui-automation-pyautogui-pywinauto-game-solve.md) | verified | medium | 2026-11-08 |
| [两层 SMC 手剥流程：动调改 eax 绕反调试、NOP 掉花指令 jmp、取 sum 后按魔改 TEA（key 先 XOR 0x52）解出前半段，后半段再补 Caesar 逆移](ctf-reverse-double-layer-smc-antidebug-junk-tea-key-xor-caesar.md) | verified | medium | 2026-11-09 |
| [两段式校验逆向：第一段 flag 作 init 种子生成 4×256 盒表，动调 dump 后按 Feistel 链反推第二段自定义盒加密](ctf-reverse-two-stage-flag-seeded-sbox-custom-feistel.md) | verified | high | 2026-12-13 |
| [两道 XXTEA 题：由常数 0x9E3779B9 识别 XXTEA 家族；未知末 2 字节按 md5 提示爆破密文（输出还 xor 0x17）；account/password 交叉构造使 s2^0xcc 解密常量成立](ctf-reverse-xxtea-standard-delta-md5-brute-and-cross-construct.md) | verified | high | 2026-12-16 |
| [主函数为空、逻辑藏在 atexit/全局析构：按注册逆序还原 rot13 + DCT 校验管线并反变换](ctf-reverse-atexit-reverse-order-dct-coefficients-rot13.md) | verified | medium | 2026-11-08 |
| [主函数解密不通时排查静态 TLS 回调：回调在 main 前修改密钥并预变换数据，需把回调与主函数的变换按运行顺序一起重放](ctf-reverse-tls-callback-pre-main-key-data-transform.md) | verified | medium | 2026-12-13 |
| [二叉树建树+先序遍历、DES-ECB(fa1conn) 与 6×6 常量矩阵乘法校验：逆矩阵还原密文、DES 解密得先序明文，再按先序值作 seed 解 SMC 补全下标](ctf-reverse-bitree-preorder-des-ecb-matrix-inverse-smc-index-solve.md) | verified | medium | 2026-12-19 |
| [二次多项式索引交换图像加密逆向：RGB 通道逐轮还原 + 轮数爆破](ctf-reverse-quadratic-swap-image-encryption-rounds.md) | verified | high | 2026-11-06 |
| [仓颉(Cangjie)二进制逆向：StringBuilder::append 切片定位 7 段可逆字符变换，二叉树 DFS 打印顺序错位后重排还原](ctf-reverse-cangjie-segment-transform-btree-print-order.md) | verified | medium | 2026-11-08 |
| [信号驱动的异常型虚拟机逆向：SIGILL/SIGTRAP/SIGSEGV/SIGFPE 作 opcode，父进程 ptrace 调试子进程分发 VM 指令](ctf-reverse-signal-based-vm-exception-opcode-ptrace-child.md) | verified | medium | 2026-12-15 |
| [像素低 4 位方向编码的 10x10 迷宫逆向：XOR 0x7f 解密 + BFS 求路径](ctf-reverse-pixel-low-nibble-direction-maze-bfs.md) | verified | high | 2026-11-06 |
| [内嵌 wasm 校验逆向：Wasm GC/函数引用类型令 wasm2c 失败，改 Chrome 断点观察运行时异或解密的 g 数组并解 4 元方程组（babywasm）](ctf-reverse-embedded-wasm-gc-function-references-devtools-equation-solve.md) | verified | high | 2026-11-12 |
| [分块魔改 MD5 依赖前块状态无法离线复现：让程序输出每块摘要，按 4 字符块子进程枚举匹配](ctf-reverse-chunked-md5-block-output-oracle-brute.md) | verified | high | 2026-12-13 |
| [分支计数表当指纹 oracle：随机差分 payload 区分相邻字符，按签名查表逐位爆破 flag](ctf-reverse-branch-counter-fingerprint-oracle-char-brute.md) | verified | medium | 2026-12-17 |
| [分组异或方程组用 z3 求解：解不唯一时用已知明文前缀（flag{）收紧约束并迭代枚举模型](ctf-reverse-xor-equation-multisolution-known-prefix-z3.md) | verified | high | 2026-11-11 |
| [列换位（columnar）密钥派生与双阶段输入校验逆向：HDB3 统计的全零绕过](ctf-reverse-columnar-transposition-two-stage-check.md) | verified | medium | 2026-11-06 |
| [加密 SQLite 资源库逆向：点击序列→TEA/CRC32 tag→CRC32 流解密→seed 驱动改版 RC6](ctf-reverse-tag-crc32-encrypted-sqlite-seed-rc6.md) | verified | medium | 2026-11-06 |
| [动态 CodeType 校验函数的反编译：没有 pyc 可造，直接构造 xdis Code2 调 uncompyle6.main.decompile（绕开非 ASCII 标识符），再用 z3 解校验约束](ctf-reverse-python-codetype-code2-uncompyle6-direct-decompile-z3.md) | verified | high | 2026-12-20 |
| [反调试 ExitProcess 统一改 ret + 跳过 initterm：定位空 main 旁的隐藏函数释放 runMe.exe，改判定输出分块爆破 flag](ctf-reverse-exitprocess-thunk-ret-hidden-payload-bruteforce.md) | verified | high | 2026-12-13 |
| [变化三维迷宫逆向：8×8×8 索引(V=x+8y+64z)、方向键滑行至撞墙、双地图按步数奇偶交替的 DFS 求路径](ctf-reverse-3d-maze-dual-map-sliding-dfs.md) | verified | high | 2026-12-13 |
| [可打印 ASCII 链式 Caesar + 异或隐藏置换表的 16 轮矩阵变换逆向](ctf-reverse-printable-ascii-caesar-hidden-permutation-table.md) | verified | low | 2026-11-06 |
| [可预测分数派生 AES key/IV：从高分值解密硬编码密文](ctf-reverse-predictable-score-derived-aes-key-iv.md) | verified | high | 2026-11-06 |
| [右移一位约束 + MD5 校验：笛卡尔积爆破恢复 flag](ctf-reverse-right-shift-constraint-md5-bruteforce.md) | verified | high | 2026-11-06 |
| [基础 VM（+/-/^ 三元组 opcode）双解：按可逆性从后往前手撕逆算，或正向符号执行交给 Z3（须保留原始变量副本）](ctf-reverse-basic-vm-triplet-opcode-invert-or-z3-forward.md) | verified | medium | 2026-12-11 |
| [多 witness 残缺约束 + Base32 字符集枚举：32^5 空间恢复 5 个未知字符](ctf-reverse-multi-witness-partial-constraint-base32-enumeration.md) | verified | medium | 2026-11-06 |
| [多命令共用字节缓冲区只清零前段：Compare 返回值最高字节残留在另一分支判决里，把相等 oracle 升级成大小 oracle 二分爆破秘密串](ctf-reverse-shared-buffer-residue-compare-sign-bisect.md) | verified | high | 2026-12-21 |
| [多层字节变换逆向：S 盒→ROR2→mod257 逆元→半字节线性映射→ROL3/XOR→按下标 ROL 的逆序还原](ctf-reverse-bytewise-multilayer-sbox-rot-nibble-mod257-inverse.md) | verified | medium | 2026-11-07 |
| [多层字节变换逆向：识别净效果恒等的混淆层，差分链用正向相邻和逆解](ctf-reverse-identity-mix-layer-adjacent-difference-inverse.md) | verified | high | 2026-12-13 |
| [多段 SMC shellcode 线程流水线逆推：16 位循环左移⊕密钥表变换枚举 0x10000 反演，再逐组还原 32 字节输入](ctf-reverse-smc-shellcode-thread-pipeline-rotl16-xor-brute-inversion.md) | verified | medium | 2026-12-20 |
| [多阶段 PE + 自定义 VM 魔改 SM4 逆向](ctf-reverse-multistage-pe-vm-modified-sm4.md) | verified | high | 2026-11-06 |
| [奇偶位分流加密逆向：奇数位按索引表置换、偶数位按位置异或固定 key](ctf-reverse-odd-even-split-index-permutation-xor.md) | verified | high | 2026-12-13 |
| [字节对加法+ROL8+缓冲区轮转的五轮可逆变换逆向：解析求逆与诱饵串识别](ctf-reverse-byte-pair-add-rol8-buffer-rotate-inverse.md) | verified | high | 2026-11-06 |
| [字节数组逆变换：每字节减 10 再异或 100 还原 flag](ctf-reverse-byte-subtract-xor-100.md) | verified | high | 2026-11-08 |
| [小游戏分数校验逆向：0x5F3759DF 快速平方根倒数 float 公式复刻枚举 win_count，按 score 二进制位（LSB 先行）拼出 flag](ctf-reverse-game-score-rsqrt-magic-float32-bruteforce-lsb-bits.md) | verified | high | 2026-12-15 |
| [强混淆逆向题的 angr avoid 自动提取：按失败分支机器码字节特征（mov ecx,0 = B9 00 00 00 00、双字节 nop 66 90）扫 ELF 生成 avoid 列表](ctf-reverse-angr-obfuscated-opcode-scan-auto-avoid-list.md) | verified | medium | 2026-12-17 |
| [微信小程序 VIN 校验变种 RC4 逆向：反向 KSA + 位置异或解密](ctf-reverse-miniprogram-variant-rc4-reverse-ksa.md) | verified | high | 2026-11-06 |
| [微信小程序 wxapkg 未加密直接读取：ROR 位数取密钥和 + 循环异或校验的逆推](ctf-reverse-miniprogram-wxapkg-ror-xor-hardcoded-array.md) | verified | high | 2026-11-07 |
| [微信小程序包内嵌 WASM 段提取：按 00 61 73 6D 魔数 dump，IDA 9 解析后 XOR 0x99 解出 flag](ctf-reverse-wechat-miniprogram-embedded-wasm-extract-xor.md) | verified | medium | 2026-11-07 |
| [恒值局部变量比较导致永远走 lose 分支：IDA 把 cmp 立即数 patch 成与当前值一致，使 jnz 落空进入 win 打印 flag](ctf-reverse-always-true-cmp-patch-win-branch.md) | verified | low | 2026-12-17 |
| [恶意天气 App 三层解密：两次 KSA 魔改 RC4 + ChaCha20 + 自定义 Base64 字母表（native+Java）](ctf-reverse-native-double-ksa-rc4-chacha20-custom-base64.md) | verified | high | 2026-12-10 |
| [恶意样本 killswitch 域名解密：复现 7*n+66 密钥生成循环 + Base64 + 循环 XOR](ctf-reverse-xor-keygen-base64-killswitch-decrypt.md) | verified | high | 2026-11-07 |
| [成对字节异或 + dword 索引数组重排：main 依次 encode(dword_表[i]) 逐字符打印，encode(k)=data[2k]^data[2k+1] 打出全是乱码，取 data 偶数位可打印字符按同一索引表重排即得 flag](ctf-reverse-paired-byte-xor-index-array-reorder.md) | verified | medium | 2026-12-20 |
| [扫雷游戏通关校验 patch：把通关判定函数返回后的 jz 改为 jnz 跳过「雷全部扫完」检查，随便点开一格即进 You win 分支输出 flag](ctf-reverse-minesweeper-win-check-jz-jnz-patch.md) | verified | medium | 2026-12-19 |
| [把校验程序 patch 成输出密文的加密 oracle：输入=已知前缀+候选字符+填充，按输出是否与目标密文前缀相同逐字符（或每两字符）爆破 flag](ctf-reverse-patch-binary-encrypt-oracle-prefix-compare-brute.md) | verified | medium | 2026-12-19 |
| [投毒 bash 后门 DSMV 协议逆向：自定义帧 + VM 字节码 + RSA 块变换还原外带](ctf-reverse-trojan-bash-dsmv-vm-rsa-exfil.md) | verified | high | 2026-11-06 |
| [按调用点反堆栈取异或键，用 IDC PatchByte 批量还原被 XOR 加密的代码段](ctf-reverse-idc-patch-xor-encrypted-code-segment.md) | verified | medium | 2026-11-08 |
| [损坏驱动 PE 修复与两轮链式异或逆向：每 4 字节 XOR 0x44 + z3 多解约束](ctf-reverse-pe-driver-4byte-xor-repair-chained-xor-z3.md) | verified | high | 2026-11-06 |
| [换表 Base64 + 轮密钥 XOR 两层编码逆向：先 translate 解码，再按 key[i%5] 异或还原（勿额外加索引）](ctf-reverse-base64-custom-table-then-repeating-xor.md) | verified | high | 2026-11-06 |
| [改版 RC4（自定义 KSA）逆向：动调在 PRGA 前 dump 256 字节状态与比较密文，重放 PRGA 解出明文](ctf-reverse-rc4-runtime-sbox-state-dump-prga-replay.md) | verified | high | 2026-12-13 |
| [改版 UPX 壳 + 加法收尾 RC4：修补 magic 后同构解密](ctf-reverse-upx-magic-rc4-addition-decrypt.md) | verified | high | 2026-11-06 |
| [数独校验型 RE：按行优先把 48 位输入填入空格，回溯求解棋盘后按 6 位十进制转 hex 得 flag](ctf-reverse-sudoku-validator-row-major-input-backtracking.md) | verified | high | 2026-12-13 |
| [文件十六进制字节序整体反转还原 + (c+14)%94+33 可打印字符平移变换逆向（ROT47 变种）](ctf-reverse-byte-order-reversed-file-rot47-variant.md) | verified | high | 2026-12-11 |
| [文件驱动地图 VM 逆向：状态机复刻 + A* 搜索生成通关行动文件](ctf-reverse-zhie-map-vm-search.md) | verified | high | 2026-11-06 |
| [无格式二进制顶点/边结构推断：按重复 ID 字符串与长度字段解析 packed 结构，matplotlib 绘制图形还原 flag](ctf-reverse-unknown-packed-binary-edge-dot-struct-inference-plot.md) | verified | high | 2026-12-13 |
| [无符号菜单程序绕过权限校验：x64dbg 在栈上输入串下硬件断点，顺 strlen→strcpy 追到校验函数并把返回值 1 改成 0](ctf-reverse-x64dbg-input-hardware-breakpoint-check-return-patch.md) | verified | low | 2026-12-17 |
| [无附件黑盒服务逆向：逐比特翻转输入按彩色回显定位映射位置，恢复 768 位位置换后重排密文得到明文](ctf-reverse-blackbox-bitflip-permutation-mapping-recovery.md) | verified | high | 2026-12-12 |
| [木马标准 SM4 密钥逆向：握手 4 字节种子经 glibc srand/rand 生成 128 位密钥](ctf-reverse-sm4-srand-seed-key-schedule.md) | verified | medium | 2026-11-06 |
| [标准 SM4 逆向识别：FK/CK/Sbox 常量定位与小端字序解密](ctf-reverse-sm4-constant-recognition-little-endian-decrypt.md) | verified | high | 2026-11-05 |
| [栈式 VM 双套指令按轮交替执行魔改 XTEA/TEA：sum 跨组不重置与有符号除法陷阱还原](ctf-reverse-stack-vm-dual-alternating-modified-xtea-tea-chained-sum.md) | verified | high | 2026-11-16 |
| [校验状态与明文字节耦合导致不可逆：正向逐位爆破 + 双字结对缩小候选 + 语义猜解收尾](ctf-reverse-state-chained-plaintext-forward-brute-multi-solution.md) | verified | medium | 2026-11-09 |
| [校验逻辑是 DFT 变换：从 .so 提取实部/虚部双精度数组做逆 DFT 还原 flag](ctf-reverse-dft-real-imag-array-ifft-flag.md) | verified | high | 2026-12-10 |
| [校验逻辑藏在内嵌 PE 的可执行文件里：把 flag 当「贪吃蛇通关走位」解——按分数曲线反推投食时机，用命名管道协议重建对局求解](ctf-reverse-embedded-game-validator-pipe-snake-path-solve.md) | verified | low | 2026-11-08 |
| [海量小型校验函数批量提等式：IDAPython 遍历 funcN 反编译 + 正则生成 z3 约束求解 flag（angr explore 替代方案）](ctf-reverse-batch-funcn-linear-equations-idapython-z3.md) | verified | high | 2026-12-10 |
| [混淆校验函数逐轮字节枚举：复刻状态机匹配目标字节表](ctf-reverse-obfuscated-state-machine-per-round-byte-enumeration.md) | verified | high | 2026-11-06 |
| [滚动哈希 hash = c ^ (0x8B * hash) 的逆推：从 64 位哈希递归回溯明文字符（可打印过滤）](ctf-reverse-xor-multiply-rolling-hash-0x8b-invert-recursion.md) | verified | medium | 2026-12-21 |
| [父进程 ptrace(PTRACE_POKEDATA) 改写子进程常量：静态偏移 4 运行时变 3，按改写后的值逆向循环移位](ctf-reverse-ptrace-pokedata-child-constant-rewrite.md) | verified | high | 2026-12-13 |
| [父进程改写子进程 EIP 的自我调试反调试：附加子进程 + Findcrypt 识别 Blowfish + VM 栈/队列变换逆](ctf-reverse-parent-child-selfdebug-blowfish-vm-stackqueue.md) | verified | high | 2026-11-18 |
| [生物题逆向：密码子表 DFS 枚举多解 RNA，用 MD5 前缀过滤收敛唯一输入](ctf-reverse-rna-codon-degeneracy-dfs-md5-filter.md) | verified | high | 2026-12-14 |
| [白盒 AES 运行时表重建与按列 MITM 逆向：控制流混淆外壳下的 10 轮查表](ctf-reverse-whitebox-aes-runtime-table-reconstruction-mitm.md) | verified | high | 2026-11-06 |
| [矩阵乘 RE：IDA 条件断点+IDAPython 现场导出 mul 系数与中间值，z3 解 4 元线性方程 + 单字节异或爆破 + 置换逆序还原 16 字节 flag](ctf-reverse-matrix-permutation-xor-conditional-breakpoint-z3.md) | verified | high | 2026-11-12 |
| [程序把 argv 里的 flag 前缀逐字符加密后按 hex 打印：每位密文互相独立，直接对每一位枚举可打印字符、比对目标 hex 对即可还原 flag](ctf-reverse-per-char-hex-ciphertext-argv-prefix-brute.md) | verified | medium | 2026-11-08 |
| [程序输出的十六进制串转 ASCII 后按奇偶位交替异或两个 1 字节密钥（偶数位 ^0x2D、奇数位 ^0x2C）：hex 解码 + 双密钥轮换 XOR 自反还原 flag](ctf-reverse-hex-ascii-alternating-xor-two-key.md) | verified | medium | 2026-12-20 |
| [类 base64 六位分组 + 成对校验题的 Frida 全局错误计数侧信道：按计数下降贪心恢复 flag](ctf-reverse-frida-global-error-counter-oracle-paired-sextet-brute.md) | verified | medium | 2026-12-13 |
| [素数约束时间 + 三素数 RSA 变体：用目标自带 GMP 枚举时间并解密两段密文](ctf-reverse-prime-constrained-time-three-prime-rsa.md) | verified | high | 2026-11-06 |
| [自修改 VM 字节码解密 + PATCH/DATAXOR + Z3 符号执行恢复 16 字节输入](ctf-reverse-self-modifying-vm-bytecode-z3-symbolic-execution.md) | verified | high | 2026-11-06 |
| [自定义 Python VM 字节码逆向：反汇编器与多轮变换逆推](ctf-reverse-custom-python-vm-bytecode-disassembler.md) | verified | high | 2026-11-06 |
| [自定义 S 盒流密码逆向：魔改 KSA 条件索引 + ROR3 密钥流 + 前后异或链解密](ctf-reverse-custom-sbox-stream-cipher-ror-keystream.md) | verified | high | 2026-11-07 |
| [自定义 SM4 变体逆向：24 轮 + 自定义 S-box/FK/CK 的 native .so 解密](ctf-reverse-custom-sm4-24round-native-so-decrypt.md) | verified | high | 2026-11-06 |
| [自定义 VM 字节码逆向：VM 上下文/ISA 恢复 + rol24 XOR 混淆 Base64 求逆](ctf-reverse-custom-vm-isa-rol24-xor-base64-inverse.md) | verified | high | 2026-11-06 |
| [自定义 VM 校验器逆向：掩码 opcode + 可逆指令反向执行恢复 witness](ctf-reverse-custom-vm-masked-opcode-inverse-witness-recovery.md) | verified | high | 2026-11-06 |
| [自定义 VM 还原 + TEA-like 30 轮加密：按 4 字节块暴力枚举可见字符解 flag](ctf-reverse-custom-vm-tea-like-30round-block-bruteforce.md) | verified | high | 2026-11-06 |
| [自定义 VMC2 寄存器虚拟机逆向：从 handler 抠精确 ISA + 逐轮可逆 ARX 求逆（字节内存/8 位 rotate/STAGE S-box/非零初值）](ctf-reverse-custom-vmc2-vm-isa-extraction-invertible-arx.md) | verified | high | 2026-11-06 |
| [自定义 WAMP 音频编码逆向：PCM16 归一化 float32 + 双字节 RLE（255 分块）反推并写解码器还原 WAV](ctf-reverse-wamp-custom-audio-codec-rle-decode.md) | verified | high | 2026-12-10 |
| [自定义栈式 VM 字节码逆向：push/pop 虚拟内存指令还原，6 字节密码逐位 XOR (0x78+i) 累加器判零反推 xyz{|}](ctf-reverse-vm-bytecode-push-pop-xor-accumulator-password.md) | verified | high | 2026-12-16 |
| [自定义栈式 VM 字节码逆向：跳转表还原 15 条指令，逐字符约束反解 flag](ctf-reverse-custom-stack-vm-bytecode-constraint-recovery.md) | verified | high | 2026-11-06 |
| [自定义模拟器题：二进制内校验是诱饵，模拟器对固定 mmap 地址的 hook 才是真实校验](ctf-reverse-emulator-fixed-address-hidden-check-decoy-flag.md) | verified | high | 2026-12-13 |
| [自解密 ELF + TF 位决定解密表索引的反调试：pushfd 取 EFLAGS.TF 经 ror/xor/popfd+cmove 在 0x40 与 5 间选 j，静态枚举 j 用 enc[i]^table[j+i*5] 还原明文](ctf-reverse-self-decrypt-tf-flag-table-index-bruteforce.md) | verified | high | 2026-12-20 |
| [花指令修复 + TLS 回调重排 Base64 码表 + 输出异或 0x18 的换表 Base64 逆向](ctf-reverse-junk-code-tls-callback-base64-table-shuffle-xor.md) | verified | high | 2026-12-13 |
| [超大范围循环的字符串字典序排序取值：把 1..a 按 strcmp 排序后的第 b 个元素用前缀块计数 table=[1,11,111,…] 闭式求出](ctf-reverse-lexicographic-kth-number-prefix-count.md) | verified | medium | 2026-12-17 |
| [输入前两字节作 LFSR 初值的密钥流异或：反馈位移位 + ROL + 位交换逐字节还原](ctf-reverse-lfsr-derived-keystream-bit-swap-xor.md) | verified | high | 2026-11-08 |
| [输入字节与常量分别排序后再比对：排序抹掉顺序导致任意排列都过校验，7 字节全排列 + 程序输出格式作 oracle 还原原序](ctf-reverse-sorted-bytes-lost-order-permutation-brute-oracle.md) | verified | medium | 2026-12-17 |
| [输入经 base64 后做 25 条「单字符相等 / 两字符相对位置」校验：建 36 元字符表联立还原 base64 串](ctf-reverse-base64-char-relative-position-constraint-recover.md) | verified | medium | 2026-12-17 |
| [输出回显当进度条：程序打印的递增字符/星号数量即前缀匹配长度，逐字节枚举还原 flag（含 VM 双字节变体）](ctf-reverse-output-prefix-oracle-byte-brute.md) | verified | high | 2026-11-08 |
| [远程随机二进制加解密同函数：交换 qword 内两 dword 由 crypto(swap(crypto(x)))==swap(x) 求逆运算，patchkit 在 main 处注入 write/exit 钩子，本地补丁机算逆加密 shellcode，exit(code) 逐字节泄 flag](ctf-reverse-patchkit-remote-binary-involution-exitcode-byte-oracle.md) | verified | medium | 2026-12-19 |
| [逆向嵌入 shellcode 生成 AES-256 密钥：从 .rodata 机器码提取 32 字节 key 并用 AES-CBC 解密](ctf-reverse-embedded-shellcode-builds-aes256-key-cbc-decrypt.md) | verified | high | 2026-11-07 |
| [逆向自实现的类 RC4 分组加密：定位 20 轮异或+字节置换的轮函数，从 .rodata 取密钥常量后写逆运算程序直接还原明文](ctf-reverse-custom-block-cipher-round-inverse-key-constant.md) | verified | high | 2026-11-08 |
| [逆向题的恒真障眼校验：同一缓冲区被同一加密处理两次后与自身比较，跳过假加密并把内置"flag"串当作真校验的密文](ctf-reverse-self-compare-decoy-encryption-hardcoded-ciphertext.md) | verified | medium | 2026-12-13 |
| [逆向题转图论：9 结点无向图欧拉路径 DFS 搜索 + 路径位置约束过滤还原 flag](ctf-reverse-euler-path-dfs-graph-constraints.md) | verified | high | 2026-11-10 |
| [逐位可变移位表 b[i] 的移位校验：校验常量 a[i] 与输入按 b[i] 移位比较，解密脚本对常量右移 b[i] 逐字符还原](ctf-reverse-variable-right-shift-constant-left-shift-restore.md) | verified | medium | 2026-12-17 |
| [逐字符加盐 MD5 爆破：识别 decoy 路径并按位置枚举字符](ctf-reverse-per-char-salted-md5-bruteforce-decoy-path.md) | verified | high | 2026-11-06 |
| [逐字符独立变换的查表爆破：枚举候选字符建密文→明文映射表](ctf-reverse-per-char-transform-lookup-table-brute.md) | verified | high | 2026-12-12 |
| [逐字节 if 比较链（3296 个 cmp）静态还原：按 cmp al,imm8 与 xor+cmp 机器码模板批量抽取期望字节](ctf-reverse-long-if-chain-compare-immediate-static-extract.md) | verified | medium | 2026-12-17 |
| [逐字节乘法+整体反转的 26 字节校验逆向：允许字符集内枚举求逆](ctf-reverse-byte-multiply-reverse-26-byte-check-inverse.md) | verified | high | 2026-11-06 |
| [长字符串 + 数列提示的下标取字符还原：以斐波那契前 N 项作 1-based 下标从长串拼出 flag](ctf-reverse-fibonacci-index-extraction-long-string.md) | verified | medium | 2026-12-13 |
| [除零异常处理器劫持 TEA：idiv 触发 SEH 把 sum 增量改为 rand() 并按上下文改 key](ctf-reverse-divzero-seh-tea-rand-sum-key-patch.md) | verified | high | 2026-12-13 |
| [静态 ELF 栈上成对常量异或还原隐藏 flag](ctf-reverse-elf-stack-constants-xor-hidden-flag.md) | verified | high | 2026-11-06 |
| [静态取初始密文 + Base58 解码 + 单字节 XOR 爆破还原 flag](ctf-reverse-base58-xor-key-bruteforce.md) | verified | high | 2026-11-07 |
| [魔改 AES 逆向：差分定位 MixColumns 额外异或 0x55，改标准 AES 写注册机](ctf-reverse-aes-mixcolumns-extra-xor-0x55.md) | verified | high | 2026-11-07 |
| [魔改 Base64 只打乱组内字符位置（每组第 2/3 位对调）：与标准编码比对找出换位规律后换回再解码](ctf-reverse-base64-group-char-swap-position-permutation.md) | verified | medium | 2026-11-09 |
| [魔改 Base64（换表）逆向：strings 正则从 stripped 静态 ELF 定位 64 字符码表 + 标准 base64 差分确认 + 自定义字典解码](ctf-reverse-custom-base64-strings-alphabet-locate-decode.md) | verified | high | 2026-12-17 |
| [魔改 DES S 盒逆向：比对标准表定位改动，照 .so 表重建 DES 解密校验口令](ctf-reverse-modified-des-sbox-table-replace-decrypt.md) | verified | high | 2026-12-10 |
| [魔改 RC4 校验的逐字符爆破：输入字节经位旋转/异或混淆后与位置相关密钥流异或再比对密文](ctf-reverse-modified-rc4-bitmix-per-char-bruteforce.md) | verified | high | 2026-12-13 |
| [魔改 RC4 的 PRGA 输出额外异或常量：密钥藏在配套 pcap 认证流量、密文在服务端二进制的多件套拆分](ctf-reverse-modified-rc4-const-xor-pcap-key-multifile.md) | verified | high | 2026-12-13 |
| [魔改 RC4 识别与解密：轮数/S 盒初始化改动需逐处同步](ctf-reverse-modified-rc4-rounds-sbox.md) | verified | high | 2026-11-06 |
| [魔改 RC4 逆向：KSA 中密钥字节 ^0x37、PRGA 输出半字节交换，NOP 校验打印 key 后解密硬编码密文](ctf-reverse-custom-rc4-key-xor37-nibble-swap-decrypt.md) | verified | high | 2026-12-09 |
| [魔改 RC4 逆运算：20 字节密钥表重复 256、PRGA 后先减 0x71 再异或 keystream](ctf-reverse-modified-rc4-keytable-subtract-xor.md) | verified | high | 2026-11-07 |
| [魔改 RC5 识别与解密：自定义 P32/Q32 轮常量 + 12 轮 + 半块交换逆推](ctf-reverse-modified-rc5-custom-p32-q32.md) | verified | high | 2026-11-07 |
| [魔改 SHA-512 常量 + PBKDF2 + 非标准 RC4 KSA：VMP 脱壳后解密 flag.enc](ctf-reverse-modified-sha512-pbkdf2-nonstandard-rc4-decrypt.md) | verified | high | 2026-11-06 |
| [魔改 SM4 常量整体异或掩码识别：S 盒/CK 与标准表逐字节比对还原掩码后解密 native SO](ctf-reverse-sm4-masked-sbox-ck-xor-mask-native-so-decrypt.md) | verified | medium | 2026-12-13 |
| [魔改 SM4 逆向：轮函数额外异或 TEA delta + 双层 Base64 还原 rawfile 加密图片](ctf-reverse-sm4-round-extra-xor-tea-delta-rawfile-image.md) | verified | medium | 2026-11-08 |
| [魔改 TEA 只加密首两块 + 后续 DWORD 链式 XOR：从末尾 T^n 反推 T^0 还原 40 字节](ctf-reverse-tea-first-block-chained-xor-reverse-chain.md) | verified | high | 2026-12-13 |
| [魔改 TEA 逆向：delta 取 GetTickCount 但环境固定为 0x68547369，按 48 轮逆推解密](ctf-reverse-tea-delta-gettickcount-fixed-value.md) | verified | high | 2026-11-07 |
| [魔改 TEA 逆向：自定义 delta 0x897354D2 + 密钥 [2,0,2,2] 的 32 轮小端解密](ctf-reverse-modified-tea-custom-delta-little-endian-decrypt.md) | verified | high | 2026-11-07 |
| [魔改 XXTEA 识别与解密：delta 0x9E3779B9 + xor/shift 聚类认出 TEA 家族，MX 改为 (a>>3^b<<3)+(b>>4^a<<2) 且 key 下标 (p&2)^e、轮数 4+60/n](ctf-reverse-modified-xxtea-mx-rounds-4-plus-60-over-n.md) | verified | high | 2026-12-13 |
| [魔改流密码逆向：把硬编码密文回写进输入缓冲区再执行同一加密函数，利用 XOR 自反性直接得到明文](ctf-reverse-ciphertext-reencrypt-involution-plaintext.md) | verified | high | 2026-12-13 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
