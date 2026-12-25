# 混淆

## 这层是什么

控制流平坦化、字符串加密、指令替换与还原。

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
| [.NET 混淆字符串表按偏移取串：查表函数 iAGT7PZUW(offset) 经包装方法调 GetString(bytes, index, count)，表内偏移处先有 4 字节长度 DWORD 再跟字符串，dump 内存表即可解出硬编码口令/常量](code-analysis-reverse-obfuscation-dotnet-string-table-getstring-offset.md) | verified | medium | 2026-12-22 |
| [AES-CBC 固定 key/iv 的 encryptCode 请求体还原与伪造](code-analysis-reverse-obfuscation-aes-cbc-encryptcode-request-forge.md) | verified | high | 2026-11-05 |
| [Agile.Net 混淆 .NET 样本（Agent Tesla）字符串解密：运行后 MegaDumper 内存转储去壳，de4dot -p <解密方法 token>（0x06000001）还原 H.G() 加密字符串](code-analysis-reverse-obfuscation-agilenet-megadumper-de4dot-method-token-string-decrypt.md) | verified | high | 2026-12-20 |
| [AI + Chrome DevTools MCP 辅助前端加密 JS 逆向：自然语言定位加密参数并生成验证脚本](code-analysis-reverse-obfuscation-ai-mcp-chrome-devtools-js-encryption-reverse.md) | verified | medium | 2026-11-06 |
| [AI IDE 辅助高度混淆 JS 解混淆：先脚本批量还原字符串表，再由 IDE 语义重构并交叉验证](code-analysis-reverse-obfuscation-ai-ide-assisted-js-deobfuscation.md) | verified | high | 2026-11-06 |
| [ARM64 花指令批量修复：JNI_OnLoad 的 ADR/STR/LDP/BR 跳板用 keystone 模拟求目标后改 B](code-analysis-reverse-obfuscation-arm64-jni-onload-junk-jump-br-patch.md) | verified | high | 2026-11-08 |
| [AutoIt 脚本以外部 test.txt 作字符索引表：按 $A[n] 拼接还原命令与十六进制 shellcode，再 Execute/DllStructSetData/VirtualProtect/EnumWindows 执行](code-analysis-reverse-obfuscation-autoit-external-chartable-index-concat.md) | verified | medium | 2026-11-11 |
| [Babel AST 自动化 JS 混淆器：成员访问转 []、标识符 Unicode、字符串双 base64/数组化、数值异或、二项式转函数与指定行 eval 加密](code-analysis-reverse-obfuscation-babel-ast-js-obfuscator-multi-transform.md) | verified | high | 2026-11-16 |
| [Babel AST 还原 JS while-switch 控制流平坦化：按分发数组顺序拼接 case 语句](code-analysis-reverse-obfuscation-js-ast-control-flow-flattening-restore.md) | verified | medium | 2026-11-15 |
| [Base64 多层打包 + XOR 字符码/整数混淆的 JS 工具包静态去混淆（正则常量折叠 + AI 语义重构）](code-analysis-reverse-obfuscation-xor-charcode-js-kit-static-regex-deobfuscation.md) | verified | high | 2026-11-06 |
| [BAT/CMD 变量替换混淆还原：set 单字符片段 + EnableDelayedExpansion 运行时拼命令，静态搜不到关键字](code-analysis-reverse-obfuscation-cmd-bat-variable-substitution.md) | verified | high | 2026-11-10 |
| [C 源码宏混淆还原：UUID 命名的](code-analysis-reverse-obfuscation-c-macro-uuid-alias-chain-unwrap.md) | verified | high | 2026-12-13 |
| [C++ constexpr 编译期字符串加密：消除 .rdata 明文特征](code-analysis-reverse-obfuscation-constexpr-compile-time-string-encryption.md) | verified | high | 2026-11-05 |
| [C++ 异常处理控制流混淆：正常路径只抛异常/除零，真实校验在异常处理器中调用，VirtualAlloc+异或解密代码块后执行且 PEB 调试标志混入密钥](code-analysis-reverse-obfuscation-cpp-exception-flow-runtime-decrypt.md) | verified | medium | 2026-12-13 |
| [call $+5 改写返回地址型 jmp 花指令：按 imm 宽度计算目标并用 E9/EB 重建跳转](code-analysis-reverse-obfuscation-call5-retaddr-jump-eb-e9-rebuild.md) | verified | high | 2026-11-09 |
| [call $+5; add dword ptr [esp], 11h; jnz/jz 同一落点; pop eax; jmp eax —— 改写返回地址式入口反汇编花指令，中间夹 E9 28 14 垃圾字节让静态线性反汇编错位](code-analysis-reverse-obfuscation-call5-add-esp-jnz-jz-pop-jmp-eax-junk.md) | verified | high | 2026-12-20 |
| [cmd 拼字符码数组还原 PowerShell 命令：Set X= -jOIn[CHAr[]](40,39,40,78,…) 写进环境变量、| .($PSHOME[21]+$PSHOME[30]+'x') 用环境变量下标拼出 iex，再用 [char] 拼占位符 -replace 还原引号/管道后 IEX 下载远程脚本](code-analysis-reverse-obfuscation-cmd-powershell-charcode-array-join-pshome-iex-replace.md) | verified | medium | 2026-12-19 |
| [Cobalt Strike PowerShell stager 分层解码：-EncodedCommand → Base64+Gzip → 反射加载器 → XOR 35 shellcode 落盘](code-analysis-reverse-obfuscation-powershell-encodedcommand-gzip-xor35-shellcode.md) | verified | high | 2026-11-17 |
| [CryptoAPI SHA1 派生 40 位 RC4 密钥解密恶意样本配置：CryptDeriveKey 0x280011 参数与离线复现](code-analysis-reverse-obfuscation-cryptapi-sha1-rc4-config-decrypt.md) | verified | high | 2026-11-06 |
| [Dean Edwards packer 多层 eval 嵌套解包：剥离压弹窗函数后本地逐层还原 key](code-analysis-reverse-obfuscation-dean-edwards-packer-nested-eval-unwrap.md) | verified | high | 2026-11-14 |
| [DevTools 异步调用栈跟栈定位前端加密点：XHR initiator → send 断点 → Promise.then 链向上回溯到明文](code-analysis-reverse-obfuscation-async-stack-promise-encryption-locate.md) | verified | high | 2026-11-11 |
| [DevTools 断点作用域改明文变量：在签名与加密执行前改 Scope 中的请求对象，绕过前端校验并让密文/签名基于篡改值重算](code-analysis-reverse-obfuscation-devtools-scope-edit-plaintext-before-encrypt.md) | verified | high | 2026-11-09 |
| [Dridex API Hash 还原：crc32(name) ^ 0x7AF3DA47 与 HashDB XOR Key](code-analysis-reverse-obfuscation-dridex-api-hash-crc32-xor-key.md) | verified | high | 2026-11-05 |
| [Electron 游戏辅助 JS 混淆还原：执行字符串数组 + Babel AST 替换、别名消除与花指令清理](code-analysis-reverse-obfuscation-javascript-obfuscator-babel-ast-string-array-cleanup.md) | verified | medium | 2026-11-07 |
| [Emotet API 哈希解析：栈上哈希数组 + DLL 导出表遍历哈希比对（xorword）+ 诱饵哈希，Ghidra ShowCCallScripts 取调用参数并用导出名列表反查标注 API 名](code-analysis-reverse-obfuscation-emotet-stack-api-hash-export-resolve.md) | verified | medium | 2026-12-16 |
| [enphp 混淆还原：PHP-Parser 提取 $GLOBALS 乱码字符串表并按 ArrayDimFetch 节点批量替换回字符串与函数名](code-analysis-reverse-obfuscation-enphp-globals-string-table-ast-restore.md) | verified | high | 2026-11-21 |
| [ESP 非 4 字节对齐压栈欺骗 IDA F5 参数识别：sub esp,9 / inc esp 让实参字节错位（F5 显示 12345678 实际 0xbc61），push+xor [esp]+dec esp 可精确控制假象与真值](code-analysis-reverse-obfuscation-ida-f5-esp-misaligned-push-fake-args.md) | verified | high | 2026-12-16 |
| [Frida 辅助 OLLVM 字符串解密：.datadiv_decode/.init_array + RegisterNatives 枚举](code-analysis-reverse-obfuscation-ollvm-string-decrypt-frida.md) | verified | high | 2026-11-06 |
| [Frida 辅助 OLLVM 指令替换分析：Hook memcpy/寄存器提取运算结果](code-analysis-reverse-obfuscation-ollvm-instruction-substitution-frida-register.md) | verified | high | 2026-11-06 |
| [Frida 辅助 OLLVM 控制流平坦化分析：NewStringUTF/LR 追踪 + base64/MD5 识别](code-analysis-reverse-obfuscation-ollvm-cff-frida-trace.md) | verified | high | 2026-11-06 |
| [garble 编译 Go loader：哈希标识符/包路径、-literals 混淆字面量、-ldflags "-w -s" 去符号表](code-analysis-reverse-obfuscation-garble-go-binary-symbol-static-evasion.md) | verified | high | 2026-11-08 |
| [Go AST 跨文件代码混淆：私有符号/字符串/文件名与链接器包路径多层替换，消除静态特征](code-analysis-reverse-obfuscation-go-ast-cross-file-obfuscation.md) | verified | medium | 2026-11-07 |
| [Grandoreiro 字符串解密：三次 Base64 密钥 + 自定义 hex/差分异或 + AES-256-CBC（密钥与 IV 同样加密）](code-analysis-reverse-obfuscation-grandoreiro-string-decryption-triple-base64-diff-xor-aes.md) | verified | high | 2026-11-08 |
| [HTA VBScript 连字符填充字符串还原：Replace 去填充隐藏 Shell.Application/powershell 与整条命令](code-analysis-reverse-obfuscation-hta-vbscript-hyphen-fill-string.md) | verified | high | 2026-11-09 |
| [Huffman 式字符串混淆：frequency/left/right 树 + 0/1 位串 + Crypto++ Base64 的识别与还原](code-analysis-reverse-obfuscation-huffman-tree-bitstring-string-decode.md) | verified | medium | 2026-11-09 |
| [IDA microcode 去除 OLLVM 控制流平坦化：常量熵启发式识别 + 双状态变量提取 + CMOV 条件块改写 + 支配树回溯常量](code-analysis-reverse-obfuscation-ida-microcode-ollvm-cff-unflatten.md) | verified | medium | 2026-12-14 |
| [IDAPython 伪代码特征匹配批量还原"每串一解密函数"的 XOR 字符串混淆：% 取密钥长度、while 取密文长度、XrefsTo 定位全局密文块](code-analysis-reverse-obfuscation-idapython-decompile-feature-match-multi-string-xor-decrypt.md) | verified | high | 2026-12-11 |
| [IDAPython 通配符掩码 bin_search 批量定位花指令并 NOP/重建跳转](code-analysis-reverse-obfuscation-idapython-wildcard-binsearch-patch.md) | verified | high | 2026-11-09 |
| [Java 字节码反反编译隐藏术：ACC_SYNTHETIC/ACC_BRIDGE 与 FernFlower hiddenMembers 隐藏方法与字段，MethodParameters 属性伪造参数名](code-analysis-reverse-obfuscation-java-hidden-members-methodparameters.md) | verified | high | 2026-11-12 |
| [Java 客户端可查密钥 + 硬编码 IV：AES/CBC 保护的 API 敏感字段可被任意客户端解密](code-analysis-reverse-java-client-secret-key-command-hardcoded-iv-api-decrypt.md) | verified | high | 2026-11-09 |
| [JavaScript Obfuscator Debug Protection：递归 debugger + setInterval 的识别与绕过](code-analysis-reverse-obfuscation-javascript-obfuscator-debug-protection-recursive-debugger.md) | verified | medium | 2026-11-06 |
| [JavaScript Obfuscator Self Defending 的格式化陷阱：compact 绑定 + ReDoS 正则与安全分析方式](code-analysis-reverse-obfuscation-javascript-obfuscator-self-defending-format-trap.md) | verified | medium | 2026-11-06 |
| [JavaScript Obfuscator v5.3.0 字符串数组提取：底部数组定义、取值函数偏移与洗牌后数组还原](code-analysis-reverse-obfuscation-javascript-obfuscator-v530-string-array-extraction.md) | verified | high | 2026-11-06 |
| [JavaScript 混淆下定位 AES-CBC 参数加密并还原 key/iv 与 iv||密文格式](code-analysis-reverse-obfuscation-js-aes-parameter-restore.md) | verified | high | 2026-11-05 |
| [jQuery $.ajax 自动加密逆向：RSA 长文本+AES-ECB 嵌套 keyScript、动态公钥取明文与 execjs 自动化](code-analysis-reverse-obfuscation-jquery-ajax-rsa-aes-keyscript-automation.md) | verified | high | 2026-11-11 |
| [JS-Forward 明文点插桩改包：DevTools 本地替换注入同步 XHR，把加密前变量经本地桥转给 Burp 修改后回写](code-analysis-reverse-obfuscation-js-forward-plaintext-override-burp-bridge.md) | verified | high | 2026-11-09 |
| [JScript.Encode + Unicode 转义 + 动态 String.fromCharCode 的 JSE Dropper 静态去混淆与 IOC 提取](code-analysis-reverse-obfuscation-jse-dropper-jscriptencode-unicode-dynamic-charcode-regex.md) | verified | high | 2026-11-12 |
| [jsjiami.com.v6 混淆逆向：字符串数组 RC4 解码器 + switch 顺序表，抠取 generateHostKey 等签名函数](code-analysis-reverse-obfuscation-jsjiami-v6-string-array-switch-order-extraction.md) | verified | high | 2026-11-12 |
| [JSR/RET 叠加 POP/SWAP 的控制流欺骗：JVM 运行时执行真实代码，IDEA/FernFlower 反编译展示虚假代码](code-analysis-reverse-obfuscation-jsr-ret-pop-swap-decompiler-deception.md) | verified | high | 2026-11-12 |
| [jz 跳过 E8 的线性扫描花指令：xor/jz/E8 垃圾字节与 IDA 修复](code-analysis-reverse-obfuscation-jz-skip-e8-junk-ida-repair.md) | verified | high | 2026-11-06 |
| [LATRODECTUS 字符串解密：前 4 字节 u32 x 与 2 字节 u16 y 派生长度，明文 = ((x+i+1) XOR 密文字节) & 0xFF](code-analysis-reverse-obfuscation-latrodectus-string-decrypt.md) | verified | high | 2026-11-09 |
| [Linux 恶意样本 API 调用混淆：dlopen/dlsym、导出表哈希匹配与运行时 syscall stub](code-analysis-reverse-obfuscation-linux-dynamic-api-hash-syscall-stub.md) | verified | medium | 2026-11-06 |
| [LLVM 18 新版 PassManager 最小闭环：PassInfoMixin 写 run()、PassRegistry.def 注册 encode、ninja opt 后以 -O3 生成的 .ll 验证](code-analysis-reverse-obfuscation-llvm18-new-pass-manager-minimal-loop.md) | verified | medium | 2026-11-09 |
| [LLVM 混淆 Pass 实现：基本块分割、控制流平坦化、虚假/随机控制流与指令/常量替代](code-analysis-reverse-obfuscation-llvm-pass-implementation.md) | verified | high | 2026-11-06 |
| [LuaJIT 字节码字符串表去混淆：自定义 Base64 字母表 + 密钥 XOR 循环，断点 dump 明文](code-analysis-reverse-obfuscation-luajit-bytecode-string-table-xor.md) | verified | medium | 2026-11-10 |
| [LummaStealer PowerShell 加载器解密：Base64 双层密钥 + AES-256-ECB/Zeros + 跳过前 16 字节 + 尾部零裁剪后 Gzip](code-analysis-reverse-obfuscation-powershell-aes-ecb-zeros-gzip-loader.md) | verified | high | 2026-12-10 |
| [MCP + Skill 模板驱动 JS 逆向自动化：AI 定位加密入口并生成 JSRPC/Flask/autoDecoder 工件](code-analysis-reverse-obfuscation-mcp-skill-jsrpc-autodecoder-automation.md) | verified | medium | 2026-11-06 |
| [movfuscator 全 mov 样本的高层逻辑还原：demovfuscator 简化后在 IDA 看调用，再在 libc 函数的 PLT 入口（memset/strcpy/strlen/srand/rand/printf）下断点看参数，还原出 C 伪代码骨架](code-analysis-reverse-obfuscation-movfuscator-libc-plt-breakpoint-highlevel-skeleton.md) | verified | high | 2026-12-20 |
| [movfuscator 全 mov 混淆逆向：UPX 脱壳 + IDA F5 失效 + 按 C7 05 固定前缀扫描提取 flag](code-analysis-reverse-obfuscation-movfuscator-all-mov-flag-immediate-scan.md) | verified | high | 2026-11-08 |
| [movfuscator 全 mov 程序无字符串无输出：strace/ltrace 见连续 SIGILL，gdb 在 SIGILL 断下每次栈顶多一个字符，x/ 查看 esp 逐字符还原 flag](code-analysis-reverse-obfuscation-movfuscator-sigill-stack-char-output.md) | verified | high | 2026-12-17 |
| [movfuscator 无输入样本用 qira 做指令级 trace：跟 rand() 返回值在 mov 链里逐站搬运（0x8052060→0x805206c→0x81fb090→0x81fb004）与运算（&0xffff、not、+1），盯住结果被逐字节写入的内存，dump 24 字节与 bss 数组异或还原 flag](code-analysis-reverse-obfuscation-movfuscator-qira-trace-rand-dataflow-bss-xor-dump.md) | verified | medium | 2026-12-20 |
| [Mystic Stealer 类样本 C2 自动化提取：TEA 变种常量识别 + 指令特征码内联密钥 + .rdata 扫描解密](code-analysis-reverse-obfuscation-mystic-stealer-tea-variant-c2-auto-extract.md) | verified | high | 2026-11-06 |
| [Obfuscar 字符串隐藏自动还原：dnlib 定位 InitializeArray 字节数组 + offset/size 切片 + byte^i^key 解密](code-analysis-reverse-obfuscation-obfuscar-dnlib-string-auto-decrypt.md) | verified | high | 2026-11-06 |
| [OEP 识别与 call/add/retn 花指令：按编译器特征找入口并 NOP 掉跳转](ctf-reverse-oep-junk-code-call-add-retn.md) | verified | high | 2026-11-06 |
| [OLLVM 反混淆流水线：deflat/debogus 符号执行去平坦化 + .bss 零初值清理不透明谓词 + d810 插件化简](code-analysis-reverse-obfuscation-ollvm-deflat-bss-opaque-predicate-d810.md) | verified | medium | 2026-12-11 |
| [OLLVM 字符串混淆三形态识别（.init_array 启动解密/伪 std::string 名/运行时映射表解码）与 Frida 定点 dump](code-analysis-reverse-obfuscation-ollvm-string-decrypt-timing-frida-dump.md) | verified | high | 2026-12-10 |
| [OLLVM 控制流平坦化动态调试提效：分派链尾块下断 F9 跳块、F4 越过重复块、盯索引数据缓冲区定位 XOR 与比较](code-analysis-reverse-obfuscation-ollvm-cff-ida-debug-f9-f4-buffer-anchor.md) | verified | medium | 2026-12-19 |
| [OLLVM 编译期混淆：控制流平坦化、虚假控制流与指令替换](code-analysis-reverse-obfuscation-ollvm-cff-bcf-substitution.md) | verified | medium | 2026-11-05 |
| [PE .data 节整体 XOR 加密：高熵 RW 节区 + 运行时逐字节解码还原字符串表与内嵌 PE](code-analysis-reverse-obfuscation-pe-data-section-xor-decode-embedded-pe.md) | verified | medium | 2026-11-08 |
| [PHP eval 变种壳还原：自定义解码函数内 gzinflate+base64 后再逐字节 ASCII 偏移](code-analysis-reverse-obfuscation-php-eval-chr-shift-custom-decoder.md) | verified | high | 2026-11-08 |
| [PHP eval(gzinflate(base64_decode())) 外壳动态还原：eval 改 echo + ob_start 递归剥壳](code-analysis-reverse-obfuscation-php-eval-gzinflate-echo-unwrap.md) | verified | high | 2026-11-08 |
| [PHP gzinflate+strtr+base64 多层混淆静态还原：从 eval 壳取出 backdoor 源码](code-analysis-reverse-obfuscation-php-gzinflate-strtr-base64-unwrap.md) | verified | high | 2026-11-07 |
| [PHP 三行混淆（O0O0000O0 base64 壳 + strtr 自定义字母表 + base64）静态解密：正则从解出内容抽 key 与截取长度，strtr+base64_decode 还原源码](code-analysis-reverse-obfuscation-php-three-line-strtr-key-len-decode.md) | verified | medium | 2026-12-15 |
| [PHP 变量分片 + str_replace 填充噪声的预置后门静态还原：重组 create_function 加密马源码](code-analysis-reverse-obfuscation-php-strreplace-padding-concat-create-function.md) | verified | high | 2026-12-14 |
| [PHP 扩展 hook zend_compile_string 自动 dump eval 明文：多层混淆与 call_user_func 间接 eval 的通用还原](code-analysis-reverse-obfuscation-php-evalhook-zend-compile-string-dump.md) | verified | high | 2026-11-16 |
| [phpjiami 混淆解壳：注释 4 处反调试后在解密函数 return 处断点 dump 明文（base64+XOR 流→gzuncompress→str_rot13）](code-analysis-reverse-obfuscation-phpjiami-antidebug-return-dump.md) | verified | high | 2026-11-21 |
| [PowerShell 云端载荷三层去混淆：$Env:COMSpEc[4,15,25] 子串拼出 iex，-f 索引乱序重排 + Base64 DeflateStream + 反转全文](code-analysis-reverse-obfuscation-powershell-envsubstr-index-reorder-deflate-reverse.md) | verified | high | 2026-12-18 |
| [PowerShell 从多个单行 txt 分片读取注入关键词并拼回反射调用：load/GetType/getMethod/Invoke/NewPE2.PE/Execute，二进制串隐藏 aspnet_compiler 路径](code-analysis-reverse-obfuscation-txt-fragment-keyword-reflection-assembly.md) | verified | medium | 2026-11-09 |
| [PowerShell 加密字节数组 + 重复密钥 XOR + iex 的多阶段脚本加载器与静态还原](code-analysis-reverse-obfuscation-powershell-bytearray-xor-iex-multistage.md) | verified | high | 2026-11-11 |
| [PowerShell 十进制 ASCII 编码脚本：Set-Item Variable:OfS 置空 + [string] 强转字符数组无分隔拼源码，Get-Variable "*MDR*" 命中 MaximumDriveCount 后用 Name[3,11,2] 下标拼出 iex](code-analysis-reverse-obfuscation-powershell-decimal-ascii-ofs-getvariable-name-index-iex.md) | verified | high | 2026-12-20 |
| [PowerShell 反引号 + -f 格式化占位重排 + 字符串拼接三重混淆的 Python 正则自动化去混淆](code-analysis-reverse-obfuscation-powershell-string-format-concat-backtick-regex-deobfuscation.md) | verified | high | 2026-12-18 |
| [PowerShell 反混淆清理网络：Seq2Seq（LSTM 编码器-解码器）按词对齐混淆/非混淆单词对，逐字符预测把随机大小写变量名与命令名还原为规范写法](code-analysis-reverse-obfuscation-powershell-seq2seq-cleanup-network-variable-name-normalization.md) | verified | medium | 2026-12-20 |
| [PowerShell 字符串插入固定串 + Replace 还原 URL：WebClient.DownloadData 下载 .NET 程序集后 Assembly.Load/EntryPoint.Invoke 内存执行](code-analysis-reverse-obfuscation-powershell-string-insert-replace-webclient-assembly-load.md) | verified | high | 2026-12-10 |
| [PowerShell 机器学习反混淆流水线：LSTM 文件状态四分类器（Hex/Decimal/Obfuscated/Non-Obf）驱动十进制 ASCII 解码、去反引号/splatting/-f 重排规则与 Seq2Seq 清理网络循环](code-analysis-reverse-obfuscation-powershell-ml-lstm-deobfuscation-pipeline.md) | verified | medium | 2026-12-20 |
| [PowerShell 花括号变量名伪装 + -f 占位重排 + 字符码替换的三层混淆与去混淆](code-analysis-reverse-obfuscation-powershell-braced-variable-format-reorder.md) | verified | high | 2026-11-06 |
| [PowerShell 载荷反混淆三法：-replace 替换链（正则循环 + 拼接预处理 + [char] 映射）、DeflateStream 原始 deflate（zlib wbits=-15）、ASCII 数组（split+chr），并识别 $VerbosePreference 下标拼出的 iex](code-analysis-reverse-obfuscation-powershell-replace-deflate-ascii-array-deobfuscation.md) | verified | high | 2026-12-21 |
| [ptrace 父进程改写子进程门函数控制流：int3 gate + 加密节点表调度](code-analysis-reverse-obfuscation-ptrace-parent-child-gate-flow.md) | verified | high | 2026-11-06 |
| [push imm; call 混淆函数（返回地址 + 0x101 − imm）跳转混淆：按固定机器码定位、XrefsTo 找调用点，IDAPython 批量 NOP 后改写为 E9 jmp](code-analysis-reverse-obfuscation-push-call-retaddr-arith-jump-idapython.md) | verified | high | 2026-12-22 |
| [Pyarmor 静态脱壳：Pyarmor-Static-Unpack-1shot 解析 runtime AES-CTR 密钥批量还原源码](code-analysis-reverse-obfuscation-pyarmor-static-unpack-aes-ctr.md) | verified | high | 2026-11-07 |
| [Python AST 控制流平坦化：py2cfg + 状态机 switchVar 重写函数体](code-analysis-reverse-obfuscation-python-ast-control-flow-flattening.md) | verified | medium | 2026-11-07 |
| [Python AST 混淆：变量/属性名重写与 getattr/__dict__/gc.get_referents 别名](code-analysis-reverse-obfuscation-python-ast-identifier-attribute-rename.md) | verified | medium | 2026-11-07 |
| [Python 恶意模块字符串表达式混淆（''.join + chr(round(abs(复数))) 嵌套条件）与动态求值去混淆：正则抽取表达式、本机 Python 执行、回写源码](code-analysis-reverse-obfuscation-python-chr-round-complex-string-dynamic-deobfuscation.md) | verified | high | 2026-12-13 |
| [Python 源码 getattr/lambda 混淆还原：lambda 隐式 append 构造列表、空串.__class__.__name__[0] 拼 hashlib 模块名、SequenceMatcher ratio==1 当判等，改打印 inputs 得每 5 字符哈希查表](code-analysis-reverse-obfuscation-python-getattr-lambda-string-slice-hash-chunk-deobfuscation.md) | verified | medium | 2026-12-17 |
| [Python 自解密执行：exec(os.popen("echo <base64> | openssl aes-256-cbc -A -d -a -k %s -md md5" % get_uid()))，口令为 用户名-uuid.getnode()（MAC）逐字符 hex 拼接](code-analysis-reverse-obfuscation-python-openssl-exec-user-mac-derived-key.md) | verified | medium | 2026-12-20 |
| [Rust 恶意样本 ChaCha20-Poly1305 字符串解密：硬编码 32 字节 key + IDAPython 批量还原](code-analysis-reverse-obfuscation-rust-chacha20poly1305-string-decrypt-idapython.md) | verified | high | 2026-11-06 |
| [Ryuk API 字符串表 XOR 解密：68 条定长 50 字节密文数组(0x1400280D0) + 独立 DWORD 长度数组(0x1400208B0)，5 字节密钥 bZIiQ 按 idx%5 循环，IDAPython 批量解密并按明文 MakeName 重命名](code-analysis-reverse-obfuscation-ryuk-xor-api-string-array-length-table-idapython.md) | verified | high | 2026-12-20 |
| [Shellcode 源码级突变器：在 NASM 汇编中随机插入语义等价无副作用指令，改变字节序列与哈希以绕过 YARA/内存签名扫描](code-analysis-reverse-obfuscation-shellcode-mutator-yara-evasion.md) | verified | high | 2026-11-14 |
| [SMC 函数级单字节 XOR 加密的密钥恢复（反汇编合法性筛选爆破）](smc-xor-function-decrypt-disasm-filter.md) | verified | high | 2026-11-08 |
| [Triton 符号执行 + AI/Z3 化简 OLLVM MBA 混淆：从基本块 AST 还原 hash 算法](code-analysis-reverse-obfuscation-ollvm-triton-ast-ai-z3-mba.md) | verified | high | 2026-11-06 |
| [v_jstools 挂钩定位前端加密明文点：从 JSON.stringify/atob 钩子回溯请求拦截器并锁定加密与签名函数](code-analysis-reverse-obfuscation-vjstools-plaintext-hook-encryption-locate.md) | verified | high | 2026-11-09 |
| [VBA 宏混淆组合：字符串逐字符 ASCII 减固定常数解码（每样本常数不同，如 5）、恒真 If（1 < 9）包住解码循环当死代码、返回 0 的诱饵函数与假字符串常量](code-analysis-reverse-obfuscation-vba-char-shift-constant-always-true-if-dummy-function.md) | verified | medium | 2026-12-19 |
| [VBE→PowerShell→.NET 三层嵌套样本分析：MSXML2 Base64 解码、AES-256-CBC 载荷还原与 procdump 抓进程镂空](code-analysis-reverse-obfuscation-vbe-powershell-dotnet-layered-sample.md) | verified | high | 2026-11-06 |
| [VBS chr() 算术混淆 + 复制 PowerShell 设隐藏系统属性执行 + 自读宿主末行 gzip/反转 AppDomain.Load：四层脚本加载器还原](code-analysis-reverse-obfuscation-vbs-chr-junk-powershell-selfread-gzip-reverse-appdomain-load.md) | verified | high | 2026-12-13 |
| [VBS Execute 包裹 Chr 算术表达式拼接的混淆：把执行入口替换为 Echo/MsgBox/写文件，运行时 dump 明文源码](code-analysis-reverse-obfuscation-vbs-execute-chr-arith-sink-replacement-dump.md) | verified | high | 2026-12-13 |
| [VBS 脚本解码 dropper：ExecuteGlobal 动态执行函数返回的解码源码，Replace 解字符混淆 + XMLDOM bin.base64 出字节 + ADODB.Stream 落盘 + WScript.Shell.Run 拉起](code-analysis-reverse-obfuscation-vbs-executeglobal-replace-xmldom-binbase64-dropper.md) | verified | medium | 2026-12-17 |
| [WARMCOOKIE 原生 PE 字符串加密：.rdata 中 [4 字节长度][4 字节 RC4 key][密文] 记录 + 用后清零](code-analysis-reverse-obfuscation-warmcookie-rc4-string-record.md) | verified | high | 2026-11-08 |
| [webpack 运行时 loader 抠取与“缺啥补啥”：把打包站点中的加密函数离线复现](code-analysis-reverse-obfuscation-webpack-runtime-module-loader-extract.md) | verified | high | 2026-11-12 |
| [wmiexec-Pro 生成的 VBS 混淆还原：算术表达式逐字符编码 + chr(EVAL(除法表达式)) 现算分隔符，Split 后逐段 eval 转 ASCII 拼回原文](code-analysis-reverse-obfuscation-vbs-arithmetic-charcode-eval-split.md) | verified | high | 2026-12-12 |
| [x64 子函数改写父函数返回地址劫持控制流：pop 返回地址 → add 偏移 → push 回栈 → retn](code-analysis-reverse-obfuscation-x64-callee-pop-retaddr-add-push-retn-hijack-caller.md) | verified | high | 2026-12-16 |
| [x64 花指令 call $+5; pop rax; add rax,8; jmp rax 精确落点 + jmp short 前加 EB 字节：EB EB 10 解成跳往指令中间的 jmp，IDA 判数据 dd/db、F5 丢失后续 puts](code-analysis-reverse-obfuscation-call5-pop-add-jmp-rax-eb-prefix-misaligned-jmp.md) | verified | high | 2026-12-16 |
| [X86 函数级指令粉碎混淆：每条指令拆块随机乱序到新 text 段，popfd/pushfd + call/pop/add/push/ret 链回执行顺序并修复重定位](code-analysis-reverse-obfuscation-x86-function-instruction-shatter-relink.md) | verified | high | 2026-12-14 |
| [x86 子函数用 esp 偏移改写父函数栈上参数：wrapper 第二次 printf 输出被改，IDA F5 无法反编译 func 而 wrapper 伪代码看不出痕迹](code-analysis-reverse-obfuscation-ida-f5-callee-overwrite-parent-stack-arg.md) | verified | high | 2026-12-16 |
| [x86 调用点 patch push→sub esp 让被调函数复用上层参数槽：IDA F5 显示 vuln(v3)（平级函数参数借用），gdb-peda Guessed arguments 失效](code-analysis-reverse-obfuscation-ida-f5-flat-func-push-to-sub-esp-arg-reuse.md) | verified | high | 2026-12-16 |
| [x86-64 指令重叠：入口处无害指令流掩盖偏移执行的隐藏流](code-analysis-reverse-obfuscation-x86-64-instruction-overlap-dual-stream.md) | verified | high | 2026-11-05 |
| [XORStringsNet 字符串自动解密：ClassLayout 最大 Size + FieldRVA 相邻差定位加密表，逆序+单字节 XOR 还原](code-analysis-reverse-obfuscation-xorstringsnet-automated-decrypt.md) | verified | high | 2026-11-06 |
| [Zig comptime 编译期字符串异或加密：build.zig 每次编译生成随机 key，运行时在栈上解密](code-analysis-reverse-obfuscation-zig-comptime-string-xor-encryption.md) | verified | high | 2026-11-08 |
| [不存 DLL 名字的动态解析：枚举 System32\*.dll 对每个文件名算 CRC32 匹配常量后 LoadLibraryW](code-analysis-reverse-obfuscation-wildcard-dll-crc32-resolution.md) | verified | high | 2026-11-09 |
| [仓颉(Cangjie)自带字符串混淆还原：string_decode 循环单字节 0x26 异或，静态提取密文或运行时断点取明文](code-analysis-reverse-obfuscation-cangjie-xor26-string-decrypt.md) | verified | high | 2026-12-13 |
| [代码对齐扰乱：用多字节指令操作码吞掉后续字节使反汇编错位，单步进入正确指令边界绕过](code-analysis-reverse-obfuscation-broken-code-alignment-opcode-swallow.md) | verified | medium | 2026-11-10 |
| [假验证码投递 HTA 伪装 mp3 的多层脚本脱混淆：JS fromCharCode 数组 → 十六进制 XOR → PowerShell 字符码](code-analysis-reverse-obfuscation-fake-captcha-hta-js-charcode-powershell.md) | verified | high | 2026-11-07 |
| [兄弟文件当密钥的重复异或：同目录 .dll 作 key 解其余三份落地文件，解出配置与二级载荷地址](code-analysis-reverse-obfuscation-sibling-file-as-xor-key-multi-drop-decrypt.md) | verified | high | 2026-11-08 |
| [前端 AES 参数复现：key/iv 取 Authorization 后 16 位与 ZeroPadding/PKCS#7 填充对齐](code-analysis-reverse-obfuscation-js-aes-zeropadding-authorization-key.md) | verified | high | 2026-11-08 |
| [前端 AES-CBC 密钥与 IV 存放在 JWT/localStorage（SecretKey/SecretIV）：解 token 还原 requestData 解密-篡改-重加密](code-analysis-reverse-obfuscation-jwt-secretkey-secretiv-aes-cbc-traffic.md) | verified | high | 2026-11-09 |
| [前端 d1/d2/d3 国密信封逆向：SM4-CBC 报文 + SM2 加密随机 key/iv，响应以客户端私钥解](code-analysis-reverse-obfuscation-frontend-d1d2d3-sm4-sm2-envelope.md) | verified | high | 2026-11-12 |
| [前端 JS 硬编码 AES/ECB 密钥导致应用层加密流量可解密](front-end-hardcoded-aes-ecb-traffic-decrypt.md) | verified | high | 2026-11-08 |
| [前端 RSA-OAEP 参数加密逆向：隐藏 DOM 公钥还原与任意 id 密文伪造](code-analysis-reverse-obfuscation-rsa-oaep-dom-public-key-parameter-forge.md) | verified | high | 2026-11-06 |
| [前端/小程序请求签名逆向与脚本重签：复刻 MD5/HMAC 拼接签名后任意改包测试越权与短信轰炸](code-analysis-reverse-obfuscation-frontend-request-sign-reverse-resign.md) | verified | high | 2026-12-10 |
| [前端伪加密参数逆向：encryptAjaxParams 实为 URL+Base64+URL，逆运算改包与 SM2 分支硬编码公钥重加密](code-analysis-reverse-obfuscation-frontend-encryptajaxparams-pseudo-encryption.md) | verified | medium | 2026-11-13 |
| [前端加密 JS 整文件复用：PyExecJS 直接加载站点打包 chunk，补浏览器全局桩、ESM 转 CommonJS、修 Windows gbk 后免扣函数构造加密请求](code-analysis-reverse-obfuscation-pyexecjs-whole-bundle-adaptation.md) | verified | high | 2026-12-13 |
| [前端登录 RSA 密码加密复刻：定位 getPwd/RSAKey，复用 setPublic(modulus,exponent) 或 RSAKeyPair+encryptedString 生成密文](code-analysis-reverse-obfuscation-rsa-login-password-encrypt-reproduce.md) | verified | medium | 2026-11-13 |
| [前端短信接口加密逆向：bizData AES-CBC ZeroPadding 随机密钥 + SHA256(encryptKey+signMethod+timestamp+bizData+salt) 签名复现](code-analysis-reverse-obfuscation-aes-cbc-sha256-concat-sign-request-forge.md) | verified | medium | 2026-11-16 |
| [加密 VBA 宏静态提取与嵌套载荷解码：移除工程密码、从窗体控件属性取码，Base64+UTF-16 外层与 Base64+DeflateStream 内层逐层还原](code-analysis-reverse-obfuscation-vba-form-hidden-code-base64-deflatestream-decode.md) | verified | high | 2026-12-14 |
| [加盐 FNV-1a API 哈希解析：字符串哈希后再哈希 4 字节盐，遍历导出表缓存函数指针](code-analysis-reverse-obfuscation-salted-fnv1a-api-hash-resolve.md) | verified | high | 2026-11-08 |
| [加载器硬编码口令 + CryptoAPI AES-256-CBC 加密下载 URL：.rdata 无明文 C2，分析时用同一 password 派生密钥即可还原](code-analysis-reverse-obfuscation-cryptapi-hardcoded-password-aes-url-decrypt.md) | verified | medium | 2026-11-09 |
| [动态密钥前端加密接口的越权测试：断点固定 generateKey 并复用页面加解密函数](code-analysis-reverse-dynamic-key-encrypted-api-idor.md) | verified | medium | 2026-11-05 |
| [反汇编 patch 花指令：EB FF 跳入 jmp 自身中段配 inc/dec eax，与 jz 跳进 mov ax,5EBh 立即数内 EB 的错位解码](code-analysis-reverse-obfuscation-jmp-self-middle-eb-ff-mov-ax-5eb-jz-operand-eb.md) | verified | medium | 2026-12-16 |
| [反静态调试花指令压制 IDA 栈指针平衡：__asm+_emit 跳转越过垃圾字节/互补条件跳转使反汇编错位、ESP 模型发散（sp-analysis failed / positive sp value），按栈指针差值 Alt+K 修复后恢复 F5](code-analysis-reverse-obfuscation-junk-code-stack-imbalance-sp-analysis-altk.md) | verified | medium | 2026-12-15 |
| [恶意样本 .bss 段字符串解密：密钥为编译日期字符串（如 "Aug 16 2018"），按 PE 节表定位 .bss 后原地解密并校验固定常量](code-analysis-reverse-obfuscation-bss-section-string-decryption-compile-date-key.md) | verified | medium | 2026-12-20 |
| [扣 JS 复现前端签名：execjs 报 ReferenceError 时逐个补齐 IQ（CryptoJS MD5 工厂）与 TQ（crypto polyfill），并按页面逻辑两次调用签名函数](code-analysis-reverse-obfuscation-js-sign-execjs-dependency-patch.md) | verified | high | 2026-11-10 |
| [批处理未定义环境变量垃圾串混淆：%随机名% 运行时展开为空，静态无关键字，按 DEFINED/set 剔除即还原](code-analysis-reverse-obfuscation-bat-undefined-var-junk.md) | verified | high | 2026-12-10 |
| [整数数组编码的 PowerShell 混淆与 ScriptBlock 内存执行](code-analysis-reverse-obfuscation-powershell-integer-array-scriptblock.md) | verified | high | 2026-11-04 |
| [有道翻译 webtranslate 签名与响应解密：md5(client&mysticTime&product&key) + ydsecret 硬编码 key/iv 的 AES 解密密文](code-analysis-reverse-obfuscation-youdao-translate-sign-aes-decrypt.md) | verified | medium | 2026-11-11 |
| [混淆 IDA F5 参数（x64）：nop 掉调用点 `lea rcx`/`lea rdx` 参数装载，改在必被调用的 func() 的 nop 空隙里补同样的 lea，F5 显示 `scanf(v3)` 而程序仍能运行](code-analysis-reverse-obfuscation-ida-f5-x64-callsite-lea-nop-lea-in-func.md) | verified | high | 2026-12-16 |
| [混淆 JS 中 CryptoJS WordArray 数值数组还原 key/iv 与 AES-CFB 参数还原](code-analysis-reverse-obfuscation-cryptojs-wordarray-key-restore.md) | verified | high | 2026-11-05 |
| [混淆 JS 加密配置数组控制台求值：提取 AES-CBC key/IV 解密双向业务流量并定位外传 URL](code-analysis-reverse-obfuscation-js-config-array-console-aes-key-iv.md) | verified | high | 2026-11-07 |
| [瑞数 6 代 cookie_t 扣代码补环境：抽取 page_url 动态 JS 与 VM 生成逻辑，在浏览器化环境执行后带 cookie_s/cookie_t 直连](code-analysis-reverse-obfuscation-rs-cookie-t-environment-emulation.md) | verified | medium | 2026-11-09 |
| [登录密码 3DES-192-ECB 且密钥由用户名补零派生：密钥可离线重建，抓包密文可解出明文密码](code-analysis-reverse-obfuscation-3des-192-ecb-key-from-username-zero-padded.md) | verified | high | 2026-11-11 |
| [百度翻译 v2transapi 的 sign 算法还原：断点定位 index.js 的 sign 赋值，抽 a/n 两个函数到 Node 并硬编码密钥 r](code-analysis-reverse-obfuscation-baidu-translate-v2transapi-sign-restore.md) | verified | high | 2026-11-11 |
| [网易云 weapi 参数逆向：动态栈回溯锁定 t6n.be6Y → asrsea，还原 AES-CBC 二次加密 + 自制 RSA（encText/encSecKey）并用 Python 复刻](code-analysis-reverse-obfuscation-weapi-asrsea-aes-rsa-hop-param-forge.md) | verified | high | 2026-11-09 |
| [自增拼接 + 可变方法混淆的预留 PHP 后门分析：Bar() 逐次自增拼出 assert、variable() 拼出 _POST，var_dump 还原 assert($_POST['_POST']) 后直接发命令](code-analysis-reverse-obfuscation-php-self-increment-variable-method-webshell-analysis.md) | verified | medium | 2026-12-17 |
| [花指令识别：按等价指令替换、运算抵消与栈平衡判定垃圾代码](code-analysis-reverse-obfuscation-junk-instruction-equivalence-cancellation.md) | verified | high | 2026-11-09 |
| [裸 Shellcode 的 API 哈希解析：Ghidra 定位 PUSH hash + CALL reg，ROR13 类散列还原并 blobrunner 动态验证](code-analysis-reverse-obfuscation-shellcode-api-hash-ror13-blobrunner.md) | verified | medium | 2026-11-08 |
| [请求与响应双层加密 API 的 JS 逆向与 PyExecJS 自动化](code-analysis-reverse-frontend-request-response-encryption-automation.md) | verified | high | 2026-11-05 |
| [返回地址落在 jmp short 位移字节 EB 上的错位双跳：EB EB 13 从第二字节解出 EB 13=jmp 回真流程，静态 IDA 只见假 jmp 与乱码、F5 出 JUMPOUT](code-analysis-reverse-obfuscation-retn-jmp-disp-byte-eb-eb13-overlap-jumpout.md) | verified | high | 2026-12-16 |
| [银狐 BCF 不透明谓词静态还原：常量函数内联 + 只读全局常量化触发 IDA DCE](code-analysis-reverse-obfuscation-silverfox-const-func-global-dce-bcf.md) | verified | high | 2026-11-06 |
| [银狐强混淆 VM 调用还原：IDAPython 识别 call r11 模式并常量折叠 patch](code-analysis-reverse-obfuscation-silverfox-vm-call-idapython-restore.md) | verified | high | 2026-11-05 |
| [银狐样本轻量字符串混淆：@ 隔字符插入、栈上字符串与 API 包装还原](code-analysis-reverse-obfuscation-silverfox-light-string-api-obfuscation.md) | verified | high | 2026-11-05 |
| [阿里云盾 acw_sc__v2 反爬 cookie 复算：移位字符串数组 + RC4 缓存明文 + unsbox/hexXor 算法 Python 复现](code-analysis-reverse-obfuscation-acw-sc-v2-unsbox-hexxor-cookie-forge.md) | verified | high | 2026-11-14 |
| [魔改 RC4 字符串加密：KSA 循环用 S[i]^=key 代替 j 累加与 swap，静态解密需按样本的错误实现复现（VPNFilter stage 1）](code-analysis-reverse-obfuscation-rc4-like-ksa-xor-instead-of-swap.md) | verified | medium | 2026-12-21 |
| [魔改 Tiny C 编译器代码混淆还原：call $+5/pop eax/jmp 调用替换、leave→pop ebx;jmp ebx 返回替换、无效 jnz 与 junk 常数的 IDC 批量 patch](code-analysis-reverse-obfuscation-tcc-junk-controlflow-idc-deobfuscation.md) | verified | medium | 2026-11-07 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
