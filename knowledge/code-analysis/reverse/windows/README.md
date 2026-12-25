# Windows 逆向

## 这层是什么

PE、驱动、系统机制与调试。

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
| [.NET Metadata Token 定位方法体：表类型+RID、RVA/文件偏移换算与 Tiny/Fat 方法头解析](code-analysis-reverse-windows-dotnet-metadata-token-rva-method-body.md) | verified | high | 2026-11-09 |
| [.NET PE 定位 CLR Runtime Header 与元数据流：BSJB 签名、#~/#Strings/#US/#GUID/#Blob 流与 IL-Only 标志](code-analysis-reverse-windows-dotnet-pe-clr-header-metadata-streams.md) | verified | high | 2026-11-09 |
| [.NET WinForms 资源 Bitmap 隐写提取字节并多阶段反射加载（小马拉大马）](dotnet-bitmap-stego-multistage-reflective-load.md) | verified | high | 2026-12-22 |
| [.NET 同源两次构建的 DLL 字节差异归因：0x438 起的 16 字节是 MVID 原始 GUID，0x252 是 Tiny 方法体里 ldc.i4.s 的操作数](code-analysis-reverse-windows-dotnet-two-build-diff-mvid-il-operand.md) | verified | high | 2026-12-25 |
| [.NET 文档感染器：批量开 Office 宏安全注册表 + 遍历磁盘用 Word/Excel COM 自动化给 doc/xls 注入下载宏实现蠕虫式传播](code-analysis-reverse-windows-dotnet-office-document-macro-infector.md) | verified | medium | 2026-12-14 |
| [.NET 样本内嵌 AES 参数还原：key=sha256(口令短语)、IV=UTF8 短语、Padding=Zeros，解 base64 常量取二级 C2](code-analysis-reverse-windows-dotnet-aes-sha256-passphrase-key-utf8-iv-zero-padding.md) | verified | high | 2026-11-08 |
| [.NET 窃密木马把配置藏进程序集 AssemblyDescription：Base64 + ROT13 解码出 Telegram Token、Chat ID 与攻击者主页](code-analysis-reverse-windows-dotnet-assemblydescription-base64-rot13-config.md) | verified | medium | 2026-11-09 |
| [.NET 资源分块拼接 + 循环密钥 XOR 解密内嵌程序集，LateBinding 反射 invoke 其 main 在同进程内运行](code-analysis-reverse-windows-dotnet-resource-chunk-xor-latebinding-invoke.md) | verified | medium | 2026-12-18 |
| [16 位 NE 程序 WinDbg 逆向：0x10000–0xA0000 搜 API 前几字节下断，栈顶段:偏移回溯调用方，再用字节序列搜索定位所属 DLL](code-analysis-reverse-windows-16bit-ne-windbg-api-breakpoint-caller-dll.md) | verified | high | 2026-12-19 |
| [3CX 供应链攻击：签名安装包侧加载恶意 ffmpeg.dll，内存定位 FEEDFACE 特征 + RC4 解出内嵌 DLL 的 shellcode 并调 DllGetClassObject 执行](code-analysis-reverse-windows-3cx-signed-installer-ffmpeg-dll-sideload-rc4-memory-dll.md) | verified | medium | 2026-11-11 |
| [3D OpenGL 游戏受限视角绕过：从鼠标回调定位 view 矩阵相机全局坐标，patch 视角校验并用 CE 移动相机](code-analysis-reverse-windows-opengl-view-matrix-camera-move.md) | verified | high | 2026-11-17 |
| [7 字节热补丁钩取（hotpatch）：函数前 5 字节 CC 填充写 E9 长跳、函数头 mov edi,edi 改 EB F9 短跳回跳，调用原函数从 +2 进入无需脱钩](code-analysis-reverse-windows-hotpatch-7byte-inline-hook.md) | verified | high | 2026-11-14 |
| [ACG（Dynamic code prohibited）进程对远程 VirtualAllocEx+WriteProcessMemory 代码注入不设防，DLL 注入被拦](windows-acg-bypass-remote-code-injection-virtualallocex.md) | verified | high | 2026-12-22 |
| [Amadey Bot 样本分析：CAB 自解压 + PEB/API hash 解析 + 内存 PE 落地 oneetx.exe + 计划任务持久化与 C2 外带](code-analysis-reverse-windows-amadey-api-hash-loader-c2-config.md) | verified | high | 2026-11-07 |
| [APT28 Graphite 前置加载链：Excel customUI onLoad 远程 xls + CVE-2021-40444 OLE 投递 CAB + CPlApplet DLL 下载器](code-analysis-reverse-windows-graphite-customui-40444-cab-cplapplet-loader.md) | verified | medium | 2026-11-09 |
| [APT28 Seduploader 一阶段后门样本分析：btecache.dll 经 HKCU Office test\Special\Perf 注册表持久化、仅 WINWORD.EXE 进程加载 %ALLUSERSPROFILE%\svchost.dll 的 begin 导出；互斥体 + gethostbyname 探测后 HTTP POST 随机路径到 191.101.31.6，自定义加密回传主机信息并解析 [file]/[settings] 指令](code-analysis-reverse-windows-seduploader-apt28-office-test-loader-c2-sample-analysis.md) | verified | medium | 2026-12-16 |
| [APT37 RokRAT 2024 样本执行链：LNK 内嵌 C# 释放 HWP 诱饵与三文件 → PowerShell 壳码加载器 → XOR 解密 PE 内存执行 → pCloud 云盘 C2](code-analysis-reverse-windows-rokratt-lnk-csharp-powershell-xor-pe-pcloud-c2.md) | verified | high | 2026-11-11 |
| [ARM64 全局系统调用 Hook：patch KiSystemService 前 12 字节跳 Code Cave（ADRP/ADD/BR trampoline + 回跳原函数第 4 条指令）](code-analysis-reverse-windows-arm64-kisystemservice-global-syscall-hook.md) | verified | medium | 2026-11-13 |
| [AsyncRAT 注入体分析：Base64+自定义解密配置字符串、AsyncMutex 互斥体、忽略证书校验的 TLS C2 与 Chrome Profile 枚举](code-analysis-reverse-windows-asyncrat-string-decrypt-mutex-tls-c2.md) | verified | medium | 2026-11-09 |
| [AsyncRAT 系 RAT 配置离线解密：PBKDF2 派生 AES/HMAC 密钥 + 家族 salt 差异（VenomRAT/DcRAT/在野变体）](code-analysis-reverse-windows-asyncrat-family-config-pbkdf2-salt-decrypt.md) | verified | medium | 2026-11-11 |
| [AutoIt 编译脚本 .a3x 提取与 XOR+BitNOT 折叠密钥解密分析](code-analysis-reverse-windows-autoit-a3x-xor-not-keyfold-decrypt.md) | verified | medium | 2026-11-09 |
| [AZORult 3.3 加密 URL 解密：16 项 Key→Weight 查找表逐符号累加，0xD8 作 END 分隔符，组内权重之和即明文字符](code-analysis-reverse-windows-azorult-weighted-keybuf-url-decrypt.md) | verified | medium | 2026-12-19 |
| [AZORult 变种 C2 下发配置解析：窃密目标覆盖 Firefox/Thunderbird NSS 登录、32 个 Chromium 系浏览器密码/Cookie/自动填充/信用卡、IE/Edge、Outlook、FileZilla、Windows Vault 与 Electrum/Exodus 等钱包](code-analysis-reverse-windows-azorult-stealer-config-target-list.md) | verified | high | 2026-12-17 |
| [AZORult 变种 C2 响应三段式 HTML 标签协议：<n> 下发 DLL 清单、<d> 下发窃密目标信息、<c> Base64 核心配置，配置用 + / - 字符位开关与 L / I 制表符命令驱动行为](code-analysis-reverse-windows-azorult-c2-html-tag-protocol-config-flags.md) | verified | medium | 2026-12-19 |
| [BADNEWS 远控木马 2024-07 样本逆向：双重 Base64+AES-CBC-128 通信、随机化心跳与指令集](code-analysis-reverse-windows-badnews-rat-double-base64-aes-heartbeat.md) | verified | high | 2026-11-08 |
| [BAT 木马伪 UTF-16LE BOM + %var:~N,1% 字符池切片混淆：三层还原后暴露杀软探测选包、PowerShell 下载解压与 Startup 持久化链](code-analysis-reverse-windows-bat-fake-bom-charpool-slice-loader-chain.md) | verified | high | 2026-12-10 |
| [better_call_saul 勒索加密方案：时间/线程ID/clock 种子生成 AES-256 密钥、RSA 封装、AES 加密文件名 + 配置标识、注册表存公钥与 ID、csrss.exe 启动项持久化](code-analysis-reverse-windows-bettercallsaul-ransomware-aes-rsa-filename-registry-config.md) | verified | medium | 2026-12-22 |
| [BlackNET 样本配置解密：dnSpy 定位 MainController，PBKDF2-SHA1(1000)+AES-CBC 还原 C&C 地址](code-analysis-reverse-windows-blacknet-config-aes-pbkdf2-extract.md) | verified | high | 2026-11-07 |
| [BloodAlchemy 配置解密：Store 下 15 字符随机名文件与 [长度][1 字节密钥][密文] 自变密钥算法还原 C2/mutex/持久化参数](code-analysis-reverse-windows-bloodalchemy-config-1byte-key-decrypt.md) | verified | high | 2026-11-09 |
| [BloodAlchemy/Deed RAT 多阶段加载链：BrDifxapi.exe DLL 侧加载 → DIFX AES-128-CBC 解壳 → FNV-1a 自解密 + LZNT1 → 45AB45AB 自定义载荷映射](code-analysis-reverse-windows-bloodalchemy-loader-aes-fnv-lznt1.md) | verified | high | 2026-11-09 |
| [Brambul（HIDDEN COBRA）SMB 蠕虫样本分析：动态 API 解析、SYSTEM 分支自启与信息收集、随机 IP 445 弱口令爆破、HELO SMTP 邮件外发](code-analysis-reverse-windows-brambul-smb-worm-smtp-email-exfil.md) | verified | high | 2026-11-11 |
| [C++ 全局/静态对象构造定位（MSVC）：main 前 _initterm_0 调 dynamic initializer，构造代理内 eh_vector_constructor_iterator_ 并在 atexit 注册析构代理](code-analysis-reverse-windows-cpp-global-object-initterm-atexit-ctor-proxy.md) | verified | high | 2026-12-16 |
| [C++ 原生加载器从资源定位密文、1024 字节分块异或解密出 .NET 勒索模块并经 CLRCreateInstance 偏移调用](code-analysis-reverse-windows-native-resource-xor-dotnet-ransomware-loader.md) | verified | medium | 2026-11-11 |
| [C2 初始化握手：随机长度 >0x10 的通信密钥，先发长度(1B)+密钥+密钥 hash(4B)，等 4 字节确认比对 hash；成功后发 dna/进程窗口/zlib 压缩用户信息，CC 返回 8 字节作互斥体名](code-analysis-reverse-windows-c2-init-random-key-hash-ack-mutex-name.md) | verified | medium | 2026-12-22 |
| [cave_miner 定位代码空洞 + LordPE 改区段 RWX + 入口点 JMP：文件大小不变的 shellcode 注入](code-analysis-reverse-windows-pe-entrypoint-jmp-code-cave-rwx-shellcode.md) | verified | medium | 2026-12-14 |
| [cbdhsvc 剪贴板历史内存提取：CUnicodeTextFormat vtable 扫描 + Unicode 字符串指针解析](code-analysis-reverse-windows-cbdhsvc-clipboard-history-vtable-memory-scan.md) | verified | high | 2026-11-07 |
| [CHAINSHOT Flash 下载器动态 RSA-512 加密 payload 解密：POST 中的模数 n 分解出私钥 → RSA 解出 AES key → 偏移 0x44 处 16 字节 IV 做 AES-128-CBC → 0x789c zlib 用 offzip 解压](code-analysis-reverse-windows-chainshot-flash-downloader-rsa512-aes-cbc-iv-zlib-decrypt.md) | verified | medium | 2026-12-20 |
| [CHAINSHOT 多阶段投递链：Flash shellcode 在内存加载内嵌 FirstStageDropper.dll 并调导出 __xjwz97 → 线程注入 x64 资源 SecondStageDropper.dll → 内核 shellcode 含 Blackbone/TitanHide 代码 → HTTPS 按项目名 MD5 目录取 final payload](code-analysis-reverse-windows-chainshot-staged-dropper-firststage-secondstage-kernel-shellcode.md) | verified | medium | 2026-12-20 |
| [Cheat Engine Mono Dissect：静态字段/方法枚举与运行时解密调用](code-analysis-reverse-windows-unity-mono-cheat-engine-dissect.md) | verified | high | 2026-11-06 |
| [Cheat Engine 指针扫描定位游戏数值基址+偏移，并用 Python win32 Read/WriteProcessMemory 修改阳光值](code-analysis-reverse-windows-game-sun-pointer-scan-win32-write.md) | verified | medium | 2026-11-08 |
| [Cheat Engine 未知初始值浮点扫描定位 Unity 玩家坐标：增减/不变筛选 + 冻结验证后改坐标穿墙](code-analysis-reverse-windows-cheat-engine-unknown-float-coordinate-scan.md) | verified | high | 2026-11-09 |
| [Cobain 勒索样本分析：TLS 回调与回调表动态 API 解析、Crypto++ AES-256 分块加密，文件重命名 .cobain 并写 !!!READ_ME!!! 勒索信](code-analysis-reverse-windows-cobain-ransomware-tls-callback-api-table-aes-encryption.md) | verified | medium | 2026-12-14 |
| [Cobalt Strike 4.7 Artifact.exe Stager 逆向：命名管道传递并解密执行 shellcode，PEB+ROR13 解析 wininet API 拉取 beacon](code-analysis-reverse-windows-cs47-artifact-stager-pipe-wininet-hash.md) | verified | high | 2026-11-14 |
| [Cobalt Strike 4.x sleeve 资源解密与 SleevedResource 补丁：用 cobaltstrike.auth 密钥解出明文 beacon.dll 并让客户端直接加载，便于修改测试](code-analysis-reverse-windows-cobaltstrike-sleeve-resource-decrypt-plaintext-load.md) | verified | medium | 2026-11-18 |
| [Cobalt Strike DNS 分支 stager 逆向与提取：DnsQuery_A 轮询取回 SOA 记录中的 alpha 编码 stage，按 0xFF 分片拼接并用 call/pop 补 edi 后独立执行](code-analysis-reverse-windows-cs-dns-stager-dnsquery-soa-alpha-extract.md) | verified | high | 2026-11-22 |
| [CobaltStrike Beacon C2Profile settings 逆向：Controller 端 index/type/size TLV 经 0x2E XOR 补丁进 beacon.dll，Beacon 在 DLL_PROCESS_ATTACH 解析为 16 字节槽位表](code-analysis-reverse-windows-cobaltstrike-beacon-c2profile-settings-tlv-parse.md) | verified | high | 2026-11-16 |
| [CobaltStrike Stageless artifact 逆向：在 big Loader 中定位 1024 个 A 的 Patch 点，按 20 字节头（GetProcAddress 槽指针/长度/4 字节 XOR key/API 结果）还原加密的 beacon](code-analysis-reverse-windows-cobaltstrike-stageless-artifact-patch-header-xor-beacon.md) | verified | high | 2026-11-16 |
| [COM 客户端静态分析：CoCreateInstance 的 CLSID/IID 解析、ppv 接口类型修复与虚表偏移方法定位](code-analysis-reverse-windows-com-client-cocreateinstance-vtable-method-resolution.md) | verified | high | 2026-11-09 |
| [COM 激活子进程逆向捕获：svchost 父进程 CreateProcessInternalW 断点定位 TiWorker.exe](code-analysis-reverse-windows-com-activation-child-process-createprocessinternalw-capture.md) | verified | high | 2026-11-09 |
| [COM 类型库动态代理类型混淆：替换接口类型库把指针参数变整数/FakeObject、[out] long* 变 [in] long*，跨 DCOM 在 PPL 进程内任意指针解引用与 32 位零写](code-analysis-reverse-windows-com-typelib-proxy-type-confusion-arbitrary-write.md) | verified | high | 2026-12-20 |
| [CrackMe 卷序列号绑定注册码：GetVolumeInformationA 取 C/D 盘序列号算平方和开方，Name 乘法折叠+ROL 1+OR+AND 后按 mod16 查表生成 Serial，lstrcmpA 比较](code-analysis-reverse-windows-crackme-volume-serial-hypotenuse-keygen.md) | verified | high | 2026-11-08 |
| [CrimsonRAT C# 配置提取：可见诱饵 C2 字符串 + 十进制字节数组隐藏真实 C2 与端口](code-analysis-reverse-windows-crimsonrat-decoy-c2-bytearray-config.md) | verified | high | 2026-11-08 |
| [CryptNet 混合加密格式：每文件随机 AES-256-CBC key/IV + 硬编码 RSA-2048 公钥封装 key/IV 附文件尾](code-analysis-reverse-windows-cryptnet-hybrid-encryption-rsa-wrapped-aes-key-iv.md) | verified | high | 2026-11-08 |
| [Cryptomix .MOLE66 变种加密方案：内嵌 RSA-1024 公钥（公钥文件优先、缺失回退内嵌 PEM）+ CryptoAPI PROV_RSA_AES；CoCreateGuid 字段乘算生成 32 位 hex 随机名 + .MOLE66 后缀；大文件 CreateFileMapping/MapViewOfFile 映射加密，跳过系统文件/已加密文件/勒索信](code-analysis-reverse-windows-cryptomix-mole66-rsa1024-pubkeyfile-guid-rename-mmap.md) | verified | medium | 2026-12-21 |
| [CryptoShield 勒索加密与离线密钥恢复：硬编码 RSA 公钥 blob（RC4 混淆）经 SHA-256 + CryptDeriveKey 派生 AES-256 密钥，断网受害机可提取密钥解密](code-analysis-reverse-windows-cryptoshield-hardcoded-key-aes-derive-offline-recovery.md) | verified | medium | 2026-12-22 |
| [CryptoShield 勒索加载器：资源段 RC4 加密 PE（首字节非 Z 才解密）解密后在内存加载并跳 OEP](code-analysis-reverse-windows-cryptoshield-resource-rc4-inmemory-pe-loader.md) | verified | medium | 2026-12-22 |
| [CrySiS 变种 API 名动态解析：内存解密后的 DLL\0API\0… 串表经 LoadLibraryA + GetProcAddress 逐项填入全局函数指针表 dword_4186B8](code-analysis-reverse-windows-crysis-decryptfuncaddress-loadlibrarya-getprocaddress-api-name-table.md) | verified | medium | 2026-12-21 |
| [CrySiS 变种加密方案：184 字节密钥块（32B RC4 随机密钥 + 4B GUID + 128B RSA 封装 + 20B 公钥 SHA-1）、文件尾 2XU2RV 元数据（FileName/SHA1/AES_IV/RSA_Key/FileCryptLength），≤0x180000 新建后删原、>0x180000 追加后改名 .id-AC8D65A2.[email].java](code-analysis-reverse-windows-crysis-184-byte-key-block-2xu2rv-trailer-id-java-file-encryption.md) | verified | high | 2026-12-21 |
| [CrySiS 变种对抗清理：EnumService+StopService 停 Windows Update/Security Center/WMI 等服务，CreateToolhelp32Snapshot 按名单杀 outlook/postgres/mysqld/sqlserver 进程，CreatePipe+CreateProcessW 向 cmd.exe 标准输入写 "mode con cp select=1251 + vssadmin delete shadows /all /quiet + exit" 删卷影](code-analysis-reverse-windows-crysis-killservices-enumprocess-terminate-vssadmin-cmd-pipe-shadow-delete.md) | verified | high | 2026-12-21 |
| [CrySiS 变种持久化与勒索展示：Global\syncronize_<id> 互斥体防多开，自拷贝到 System32/AppData/两个 Startup 目录，Run 键注册本体与 mshta.exe 拉起 Info.hta，再经 mshta/rundll32 OpenAs_RunDLL 弹勒索页](code-analysis-reverse-windows-crysis-mutex-selfcopy-run-startup-info-hta-mshta-rundll32-persistence.md) | verified | high | 2026-12-21 |
| [CS 分离式 shellcode Stage2：滚动 XOR 解密、反向扫描定位内嵌 PE 并手工映射（区段/导入/重定位/OEP）](code-analysis-reverse-windows-cs-separated-shellcode-stage2-rolling-xor-embedded-pe-map.md) | verified | high | 2026-11-15 |
| [CyberGate RAT 配置提取：Delphi RCDATA 资源 CG-CG-CG-CG、0xBC 单字节 XOR 与 ####@#### 字段映射](code-analysis-reverse-windows-cybergate-rat-config-resource-xor-extract.md) | verified | high | 2026-11-10 |
| [DanaBot C2 二进制协议：TCP 443 无 TLS，183 字节 header（命令/affiliate/payload 长度/bot ID/nonce）+ 六条命令（0x454/0x453/0x44c/0x44d/0x44f/0x44e）](code-analysis-reverse-windows-danabot-c2-binary-protocol-commands.md) | verified | medium | 2026-12-20 |
| [DanaBot C2 列表静态提取：10 个 IP 以 DWORD 小端常量硬编码（g_c2_* 符号），每日轮换并混入 10/225–238 段不可路由诱饵地址](code-analysis-reverse-windows-danabot-c2-ip-dword-decoy-rotation.md) | verified | medium | 2026-12-20 |
| [DanaBot 下发载荷解密：1699 字节 subheader 清零两个长度字段后取 MD5 大写十六进制作 CryptDeriveKey 输入，AES-256-CBC 零 IV，可选 ZLIB，尾部 128 字节 RSA 签名，DLL 交 rundll32 执行](code-analysis-reverse-windows-danabot-module-config-decrypt-md5-subheader-key.md) | verified | medium | 2026-12-20 |
| [DanaBot 反分析三件套：Delphi 垃圾代码（冗余指令/条件/循环）+ Windows API 函数哈希 + 加密字符串以 DWORD 数组存放（key + 替换解密）](code-analysis-reverse-windows-danabot-delphi-junk-api-hash-string-dword.md) | verified | low | 2026-12-20 |
| [DanaBot 回传加密（0x44e）：656 字节 subheader（affiliate/bot ID/明文 MD5/520 字节宽字符文件名）+ ZLIB + AES-256-CBC 密文 + RSA 加密 session key 附于尾部](code-analysis-reverse-windows-danabot-exfil-rsa-session-key-subheader.md) | verified | medium | 2026-12-20 |
| [DarkGate Delphi 加载器：zhRVKFlX 标记定位加密块、key[i]^(len-i) 递变解密钥、自累加索引 XOR 解 payload，手动映射 PE 后 jmp eax](code-analysis-reverse-windows-darkgate-marker-xor-keyindex-manual-pe-loader.md) | verified | high | 2026-11-11 |
| [DarkMe RAT：VB6 编译、时间条件与加密字符串混淆、隐藏窗口 socket 通信与 DNS C2](code-analysis-reverse-windows-darkme-rat-vb6-obfuscation-dns-c2.md) | verified | medium | 2026-11-09 |
| [DefineDosDevice 全局符号链接创建（CSRSS BaseSrvDefineDosDevice）+ KnownDlls 劫持：\GLOBAL??\ 下可 DELETE 的符号链接令 IsGlobalSymbolicLink 成立、关闭调用者模拟并改写设备名为 \GLOBAL??\GLOBALROOT\...，CSRSS 以 SYSTEM/PPL 在 \KnownDlls 创建指向攻击者节对象的符号链接，特权服务 LoadLibrary 加载任意 DLL 提权到 SYSTEM](code-analysis-reverse-windows-definedosdevice-basesrv-global-symlink-knowndlls-dll-hijack-system.md) | verified | medium | 2026-12-20 |
| [Delphi 恶意模块把代码/数据藏进 VCL 窗体控件属性（Edit.Text、Memo.Lines、内嵌位图），主窗体缩成几乎不可见的小窗口，并用 TTimer 的 OnTimer 事件实现「多线程」式周期调度](code-analysis-reverse-windows-delphi-form-controls-data-store-timer-pseudo-thread.md) | verified | medium | 2026-12-22 |
| [Delphi 程序逆向定位校验逻辑：DarkDe4 解析窗体/控件/事件 + IDA MAP 导入 OllyDbg 恢复符号 + 常量搜索](code-analysis-reverse-windows-delphi-darde-form-event-map-symbols.md) | verified | high | 2026-11-15 |
| [Detours 在 32 位进程里 hook：函数指针必须按 DetourFindFunction 导出名或模块基址+偏移取，替换函数必须与目标调用约定/参数签名一致](code-analysis-reverse-windows-detours-funcptr-offset-calling-convention.md) | verified | medium | 2026-11-09 |
| [DLL 注入样本逆向：从 OpenProcess/WriteProcessMemory/CreateRemoteThread 参数回溯还原目标进程、DLL 路径与载荷行为](code-analysis-reverse-windows-dll-injection-sample-arg-backtrack-triage.md) | verified | medium | 2026-12-13 |
| [dnSpy 构造器字段初值补丁：MinesVisible 全置 true 让扫雷胜利条件初始成立](code-analysis-reverse-windows-dnspy-constructor-field-init-patch.md) | verified | high | 2026-11-09 |
| [dnSpy 编辑 IL 绕过 Unity Mono 游戏校验：删地雷检测 + 改胜利条件](code-analysis-reverse-windows-unity-mono-dnspy-il-patch-bypass.md) | verified | high | 2026-11-06 |
| [Dridex C2 静态提取：RC4 配置串定位 + IP/端口表特征码与 VA→RVA 解析](code-analysis-reverse-windows-dridex-c2-table-signature-extraction.md) | verified | high | 2026-11-05 |
| [Dridex 载荷还原：48 字节逆序 key 的 RC4 → Base64 → aPLib 静态提取 shellcode](code-analysis-reverse-windows-dridex-rc4-base64-aplib-shellcode-extract.md) | verified | high | 2026-11-05 |
| [Emotet 变种反分析与 C2 协议：函数切分多段 jmp、字符串/API 加密运行时解密；C2 数据加密 Base64 伪装 Cookie 头，PEB+0x1D4 Session ID](code-analysis-reverse-windows-emotet-variant-anti-analysis-cookie-c2.md) | verified | medium | 2026-12-17 |
| [Emotet 变种执行链与双持久化：Word 宏 PowerShell 下载 → SHFileOperationW 自迁 %LocalAppData%\culturesource → Timer 回调状态机装 culturesource 服务 + HKCU Run 自启](code-analysis-reverse-windows-emotet-macro-culturesource-service-run-persistence.md) | verified | medium | 2026-12-17 |
| [Festi Dropper 静态分析：dword_404000 嵌入数据解密落地 .sys，CreateServiceA 注册内核驱动服务（LoadOrderGroup FSFilter Anti-Virus）并写 .bat 自删除](code-analysis-reverse-windows-festi-dropper-driver-service-selfdelete.md) | verified | medium | 2026-11-08 |
| [FinGhost Gh0st 变种：数据段 XOR 解密内存 PE + C:\Windows 服务与 Common Files/Run 双持久化，远控含 Mimikatz/键盘/QQ 信息/3389](code-analysis-reverse-windows-finghost-gh0st-variant-xor-memory-service-run-rat.md) | verified | medium | 2026-11-11 |
| [Frida 按 IDA 静态地址定位 Windows DLL 功能函数：模块基址换算 + 调用点 hook 改 RDI 使微信撤回无效](code-analysis-reverse-windows-frida-ida-address-hook-wechat-revoke.md) | verified | high | 2026-11-09 |
| [GandCrab V4.3 主机指纹与伪装图片上线：采集用户名/主机名/磁盘/AV 进程拼成 query，MSVC rand LCG 从词表随机拼出 /data/tmp/zuamzuda.gif 式 URL，WinINet multipart POST 上报 id=39&sub_id=482&version=4.3&action=call](code-analysis-reverse-windows-gandcrab43-host-fingerprint-random-image-url-wininet-post.md) | verified | high | 2026-12-20 |
| [GandCrab V4.3 密钥与赎金信息：XOR 5+Salsa20 解出 RSA1 公钥、CryptExportKey 导出 RSA2 私钥存 HKCU\SOFTWARE\keys_data\data，KRAB-DECRYPT.txt 把 {USERID} 填成 ransom_id 并附 BEGIN GANDCRAB KEY，.lock 记感染时间，后缀 .KRAB](code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock.md) | verified | high | 2026-12-20 |
| [GandCrab V4.3 对抗与清理：39 项进程黑名单 TerminateProcess、Global\<20hex>.lock 互斥体、ShellExecuteW 调 wmic 删卷影，以及对 \\.\AntiStealth_V3LITE30F 驱动发 DeviceIoControl 0x82000010/0x8200001E 请求](code-analysis-reverse-windows-gandcrab43-kill-list-mutex-wmic-shadow-avdriver-ioctl.md) | verified | medium | 2026-12-20 |
| [GitHub raw 图标尾部隐写 base64+AES-GCM 加密 C2：长休眠后批量拉取解密，流量伪装成正常图标下载](code-analysis-reverse-windows-icon-tail-aesgcm-c2-deaddrop-long-sleep.md) | verified | high | 2026-11-11 |
| [GlobeImposter .TRUE 早期变种样本行为：AppData 自拷贝 + RunOnce BrowserUpdateCheck 持久化、内存解密排除目录、CryptGenRandom 随机密钥经硬编码 RSA 公钥加密写入 %ALLUSERSPROFILE% 密钥 ID 文件、个人 ID 追加加密文件尾（.TRUE）、how_to_back_file.html 勒索页、%COMSPEC% 自删除](code-analysis-reverse-windows-globeimposter-true-variant-rsa-keyid-file-selfdelete.md) | verified | medium | 2026-12-21 |
| [GlobeImposter 3.0 加密方案：随机 GUID 作 AES 密钥 + 受害者端 RSA 密钥对，攻击者公钥加密受害者私钥（用户唯一 ID），加密文件 = AES 密文 + 用户唯一 ID + 受害者公钥加密的 GUID](code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap.md) | verified | medium | 2026-12-20 |
| [Go 恶意 DLL 静态定位：init 解析全局 API 指针 + 导出函数 loader](code-analysis-reverse-windows-go-dll-init-export-loader-analysis.md) | verified | high | 2026-11-05 |
| [Go 窃密木马 CryptoStealer 目标清单：19 条浏览器 User Data 路径、Chrome credit_cards/autofill_profiles SQL、桌面 TXT 与 Electrum/Exodus/Bitcoin 钱包，ZIP 上传 landing.php](code-analysis-reverse-windows-golang-cryptostealer-browser-wallet-targets.md) | verified | medium | 2026-12-18 |
| [Gootkit 与 AZORult 关联投递链：伪造 Express Courier 邮件 ZIP 内混淆 JS stager → 下载 base64 CAB（TVNDRg/MSCF）→ RuntimeBroker5.exe → hairpd.com 下发 AZORult 与 Gootkit 植入](code-analysis-reverse-windows-gootkit-azorult-js-stager-cab-delivery-chain.md) | verified | medium | 2026-12-17 |
| [Gootkit 的 NodeJS 植入模块：PE 内嵌 JS 经 process.binding("spyware") 暴露 Sp* 能力（HTTP hook/截图/进程/LSA/VNC/端口重定向），与 GitHub 泄露源码比对见私钥证书已更换](code-analysis-reverse-windows-gootkit-nodejs-implant-modules-leaked-source.md) | verified | medium | 2026-12-17 |
| [Grandoreiro 多种子 DGA：日期/月/日驱动 366 个顶级域、31 组 26 字符替换与 12 功能种子，域名经 DoH 解析并按 IP 前四位映射端口](code-analysis-reverse-windows-grandoreiro-multiseed-dga-doh-port-mapping.md) | verified | high | 2026-11-08 |
| [Hellsing 式 FSD 派遣函数 Hook：替换 NTFS/FastFat 的 IRP_MJ_CREATE 并改写 FILE_OBJECT.FileName 保护文件](code-analysis-reverse-windows-rootkit-fsd-dispatch-hook-ntfs-fastfat-filename-redirect.md) | verified | high | 2026-11-18 |
| [Hidden Bee 自定义非 PE 模块格式逆向：t_bee_hdr 头（magic 0x10000301、dll_list/iat 偏移、ep、mod_size、relocs 与大小）+ DLL 分组 djb2(0x1505、×33+c) 校验和 IAT + 重定位偏移表；IDA 按 raw 加载并用 checksum→API 名 .tag + IFL 标注 thunk，动态侧自写加载器（RWX 映射→重定位→填 thunk→跳 EP）](code-analysis-reverse-windows-hidden-bee-custom-module-format-bee-hdr-djb2-checksum-iat-relocs-ida-tag-loader.md) | verified | medium | 2026-12-20 |
| [HWP 文档 EPS 投递链：借自带 gbb.exe 触发 Ghostscript 漏洞后，全系统句柄枚举定位文档尾附载荷并注入 HimTrayIcon.exe](code-analysis-reverse-windows-hwp-eps-gbb-handle-enum-self-payload-injection.md) | verified | high | 2026-12-13 |
| [IAT Hook 安装：遍历导入表定位 IAT 槽，VirtualProtect 改权限后替换函数指针](code-analysis-reverse-windows-iat-hook-install-messagebox.md) | verified | high | 2026-11-06 |
| [IAT 槽位 Hook 识别与还原：VirtualProtect xref 定位 lstrcmpA 劫持 + 魔改 XXTEA 解密](code-analysis-reverse-windows-iat-hook-lstrcmp-xxtea.md) | verified | high | 2026-11-06 |
| [Kbdclass 键盘过滤驱动：绑定键盘类驱动设备栈，在 IRP_MJ_READ 完成例程读取并改写扫描码](code-analysis-reverse-windows-kbdclass-filter-driver-irp-read-scancode-tamper.md) | verified | high | 2026-12-14 |
| [KeyFile 注册校验：ReadFile 读 18 字节，前 14 字节 XOR 'A'+i 还原用户名，字符和 XOR 0x12345678 比对末 4 字节](code-analysis-reverse-windows-crackme-keyfile-xor-checksum-keygen.md) | verified | high | 2026-11-09 |
| [KeygenMe 名称→4 字节序列号：逐字符 c²+((c>>1)+3)c-c 累加翻倍，Serial 前 4 字节小端比较，按字符集约束枚举 Name 生成合法 Serial](code-analysis-reverse-windows-keygenme-name-4byte-serial-keygen.md) | verified | high | 2026-11-08 |
| [Kimsuky 伪 ESET 升级样本分析：字符 -5 字符串解密、GetProcAddress 动态解析、Run 键/屏保注册表持久化与 WinINET C2 命令执行](code-analysis-reverse-windows-kimsuky-eset-update-string-decrypt-c2.md) | verified | medium | 2026-11-22 |
| [KiSystemCall64 系统调用钩子：重写 IA32_LSTAR MSR + 自建伪造 SSDT/Shadow SSDT 跳板](code-analysis-reverse-windows-kisystemcall64-lstar-msr-hook.md) | verified | medium | 2026-11-06 |
| [KnownDlls 目录句柄劫持注入 PPL：改写 LdrpKnownDllDirectoryHandle 低位指向伪造 KnownDlls 目录，借 LDR 按名映射未签名 DLL 执行 DllMain](code-analysis-reverse-windows-knowndlls-handle-hijack-ppl-unsigned-dll-injection.md) | verified | medium | 2026-12-20 |
| [KoiStealer 最终 .NET 载荷获取：MachineGuid 请求 index.php 配置 + 管道字段 key + 字节数组 XOR + Assembly.Load/EntryPoint.Invoke](code-analysis-reverse-windows-koistealer-machineguid-config-xor-assembly-load.md) | verified | high | 2026-11-08 |
| [KPTI/KVA Shadow 用户页表 Hook：改用户页表中 KVASCODE 的 PTE 重定向 ring3→ring0 入口（KiSystemCall64Shadow）以绕过 PatchGuard](code-analysis-reverse-windows-kpti-kvas-user-page-table-syscall-hook.md) | verified | medium | 2026-12-20 |
| [LATRODECTUS 加载器分析：伪装 Bitdefender 驱动、CRC32 动态 API 解析、反沙箱组合、COM 计划任务持久化与 base64+RC4 C2 命令处理](code-analysis-reverse-windows-latrodectus-loader-behavior-c2.md) | verified | high | 2026-11-09 |
| [Lazarus NukeSped 远控样本分析：异或字符串解密、LoadLibraryA 动态加载与 WinHTTP sid/esep C2 命令分发](code-analysis-reverse-windows-nukesped-winhttp-sid-esep-c2.md) | verified | medium | 2026-11-11 |
| [Lockyou 勒索样本解密：向 C2 取 RSA 私钥解出单把 AES key，按文件头 16 字节 IV 做 AES-CBC 还原 .locky 文件](code-analysis-reverse-windows-lockyou-c2-rsa-key-aes-iv-prefix-decrypt.md) | verified | high | 2026-11-11 |
| [LPK 劫持蠕虫样本逆向：服务持久化 + IPC$ 弱口令横向 + 向 rar/zip 注入 lpk.dll + 三 C2 指令调度](code-analysis-reverse-windows-lpk-hijack-worm-sample.md) | verified | high | 2026-11-17 |
| [MFC 程序利用 _initterm 静态初始化表在 main 前 TCP 拉取 ShellCode/DLL](code-analysis-reverse-windows-initterm-static-initializer-tcp-shellcode-loader.md) | verified | medium | 2026-11-08 |
| [mimikatz 适配 Windows 11 24H2：lsasrv.dll LogonSessionList 签名/偏移与 KIWI_MSV1_0_LIST/MSV1_0_PRIMARY_CREDENTIAL 结构体变更](code-analysis-reverse-windows-mimikatz-24h2-lsasrv-offset-struct-adaptation.md) | verified | medium | 2026-11-07 |
| [MiniFilter 目录查询回调摘除 FILE_BOTH_DIR_INFORMATION 链表项隐藏文件：IRP_MJ_DIRECTORY_CONTROL 后处理改缓冲区](code-analysis-reverse-windows-minifilter-directory-control-file-hide.md) | verified | high | 2026-11-12 |
| [msfvenom reverse_tcp DLL stager 逆向：DllMain 创建 rundll32.exe 挂起进程，写 shellcode 并 SetThreadContext 执行，scdbg 还原 C2](code-analysis-reverse-windows-msfvenom-reverse-tcp-dll-stager.md) | verified | high | 2026-11-13 |
| [Name/Serial 逐字符差值注册码：Serial[i] = Name[i] - (NameLen - i)，长度 ≥5 校验与注册机](code-analysis-reverse-windows-keygenme-name-char-delta-serial.md) | verified | high | 2026-11-09 |
| [NjRAT 0.7d VB.NET 客户端 dnSpy 逆向：OK.ko 入口定位安装例程、C2 收发与键盘记录线程](code-analysis-reverse-windows-njrat-vbnet-dnspy-install-c2-analysis.md) | verified | high | 2026-11-06 |
| [NOP 掉驱动设备打开例程的进程 ID 校验（jnz 75 3C → 90 90）：用户态 CreateFile 打开设备即可无条件完成密钥初始化](code-analysis-reverse-windows-driver-create-pid-check-nop-key-init.md) | verified | medium | 2026-12-22 |
| [NukeSped 变体 Type 1 通信协议逆向与 C2 控制端重建：Sec-Fetch-* 头伪装 Google、指令 10/11/12/30/33/34/35、载荷 2-b 自反编码](code-analysis-reverse-windows-nukesped-type1-secfetch-google-c2-rebuild.md) | verified | high | 2026-11-12 |
| [OllyDbg 定位并跟踪 SEH 异常处理程序：FS:[0] 链遍历、handler 断点与 Shift+F9 异常放行](code-analysis-reverse-windows-ollydbg-seh-chain-handler-locate.md) | verified | high | 2026-11-09 |
| [Panda Banker C2 URL 生成算法：Mersenne Twister 随机路径段 + 主机指纹（计算机名/InstallDate/DigitalProductId CRC/OSVERSIONINFOEX CRC）SHA256 前 16 字节循环 XOR，base64 变体替换并随机追加 /](code-analysis-reverse-windows-panda-banker-c2-url-mt19937-host-fingerprint-xor.md) | verified | medium | 2026-12-20 |
| [Patchwork 式 CVE-2015-1641 RTF 钓鱼链：多 OLE 分工、Templates 下 Normal.domx VBE 持久化与签名白程序侧加载 jli.dll](code-analysis-reverse-windows-patchwork-cve-2015-1641-rtf-chain-templates-vbe-sideload.md) | verified | medium | 2026-11-20 |
| [Patchwork（白象）Protego RAT C2 通信模型与二层加密解密：HTTP 表单固定键值、Base64+RC4+12 轮减法变换，自建 C2 复现 inmem/download 指令](code-analysis-reverse-windows-protego-rat-c2-custom-crypto-protocol.md) | verified | high | 2026-12-13 |
| [PC 客户端消息接收函数定位与 Frida Hook：CE 内存搜索 + 硬件写入断点 + 栈回溯到入库前调用点，按结构偏移捕获明文（含撤回消息）](code-analysis-reverse-windows-wechat-message-receive-frida-hook.md) | verified | high | 2026-12-10 |
| [PE .text 代码空洞自动化注入：E8 call rel32 劫持、重定位清零与断点验证](code-analysis-reverse-windows-pe-text-code-cave-call-rel32-patch.md) | verified | medium | 2026-11-05 |
| [PE TLS Callback 隐藏注入器：诱饵 main + 进程快照 + CreateRemoteThread 注入 shellcode](code-analysis-reverse-windows-pe-tls-callback-decoy-main-remote-thread-injection.md) | verified | high | 2026-11-06 |
| [PE TLS 回调：在 OEP 之前执行代码（反调试/早期载荷）](code-analysis-reverse-windows-pe-tls-callback-pre-oep.md) | verified | high | 2026-11-06 |
| [PE 头布局定位链：e_magic/e_lfanew 找 NT 头，SizeOfOptionalHeader/NumberOfSections 定位节表并取入口与节区](code-analysis-reverse-windows-pe-header-layout-locate.md) | verified | high | 2026-11-08 |
| [PE 头被故意写坏导致样本跑不起来：NumberOfRvaAndSizes 改回 0x10、SizeOfRawData 为 0 的节改大以映射数据，再 nop 掉 INT 2D 复位错位指令流](code-analysis-reverse-windows-pe-malformed-header-numberofrvaandysizes-sizeofrawdata-int2d.md) | verified | medium | 2026-12-19 |
| [PE 导入表与基址重定位解析：ILT/IAT/绑定导入与 .reloc 块遍历](code-analysis-reverse-windows-pe-import-reloc-parser.md) | verified | high | 2026-11-06 |
| [PE 导出表（EAT）解析：AddressOfNames/AddressOfNameOrdinals/AddressOfFunctions 三级索引按名字或序号解析导出函数 RVA](code-analysis-reverse-windows-pe-export-directory-eat-name-ordinal-resolve.md) | verified | high | 2026-11-13 |
| [PE 延迟导入表解析：ImgDelayDescr 数组、__imp_load_ 桩与 __tailMerge/__delayLoadHelper 首次调用回填 IAT](code-analysis-reverse-windows-pe-delay-import-descriptor-tailmerge-iat.md) | verified | high | 2026-11-13 |
| [PE 恶意样本静态 triage：StudyPE 概览 + 导入表能力 + Strings 意图交叉推断出「复制伪装 DLL + 互斥 + C2 远程命令后门」](code-analysis-reverse-windows-pe-static-triage-imports-strings-behavior.md) | verified | high | 2026-11-13 |
| [PE 签名改 NO 的内嵌 PE 自解密 shellcode：MZ/NO 双特征定位 + 逐字节 XOR 还原 + DllEntryPoint 执行](code-analysis-reverse-windows-mz-no-embedded-pe-xor-shellcode.md) | verified | high | 2026-11-08 |
| [PE 资源目录三层树解析：类型→ID/名称→语言目录块与 IMAGE_RESOURCE_DATA_ENTRY 定位资源数据](code-analysis-reverse-windows-pe-resource-directory-three-level-tree-parse.md) | verified | high | 2026-11-13 |
| [Pegasus C&C 通信：DES-CBC/PKCS5 的密钥完全取自编译期 BUILDCHAIN_HASH（泄漏源码值 0x7393c9a643eb4a76），INNER_ENVELOPE 以 28 字节长度+SHA1 头封装；出网前经代理探测（注册表/WPAD/WinHTTP）、微软更新文件与 Google/Mozilla HTTPS 三重校验，仅当地时间 9:00-19:00 通信](code-analysis-reverse-windows-pegasus-c2-buildchain-hash-des-cbc-egress-working-hours.md) | verified | medium | 2026-12-21 |
| [Pegasus 支付拦截模块 mod_KBRI_hd：注入 cmd.exe hook MoveFileExW 分析文件复制中的支付数据，命中即上报 C&C 并按模板即时替换付款信息，经硬编码命名管道 pg<25位十六进制串> 与主模块通信](code-analysis-reverse-windows-pegasus-cmd-exe-movefileexw-payment-hook.md) | verified | low | 2026-12-21 |
| [Pegasus 邮槽凭据广播与 NetMessageEnvelope 三层 XOR：SMB Mailslot 单向域广播每次一组凭据，包首 4 字节密钥每轮循环右移 5 位 + SHA1 校验，8 字节密钥 XOR 凭据结构后再按字段用带移位 8 字节密钥加密](code-analysis-reverse-windows-pegasus-mailslot-credential-broadcast-xor-envelope.md) | verified | medium | 2026-12-21 |
| [Pegasus 银行木马域内复制链：NetServerEnum 枚举域主机 + SMB IPC$/ADMIN$ 验凭据 + 读 %windir% 样本 exe 前 4KB PE 头判架构，机名种子生成 8-15 位十六进制名 RSE dropper 经 WMI 远程执行并由命名管道送入 binpack，事后覆写/改名/删除自清](code-analysis-reverse-windows-pegasus-domain-replication-smb-admin-share-wmi-seeded-dropper.md) | verified | medium | 2026-12-21 |
| [PGoshell（Patchwork）Go 后门 C2 协议逆向与控制器仿真：固定 UA、RC4+Base64 两层字段与 17 条远控指令](code-analysis-reverse-windows-pgoshell-go-c2-rc4-base64-field-protocol.md) | verified | high | 2026-12-13 |
| [PowerShell 下载加密 .NET 载荷：Decode-Binary 多项式状态 XOR 解密 → Assembly.Load → 反射调用 setServerIp/Main](code-analysis-reverse-windows-powershell-polynomial-xor-decrypt-assembly-load-reflect.md) | verified | medium | 2026-11-09 |
| [PPL 缓存签名级别后门：PPL 可写句柄 + NtCreateSection 自动缓存签名（0x40 标志）伪造签名 DLL 提级至 PPL-Windows TCB（CVE-2018-8449 设备保护绕过）](code-analysis-reverse-windows-ppl-cached-signing-level-ntcreatesection-cve-2018-8449.md) | verified | high | 2026-12-20 |
| [PsSetLoadImageNotifyRoutine 驱动监控 DLL 加载：模块路径、进程过滤与加载顺序验证](code-analysis-reverse-windows-load-image-notify-callback.md) | verified | high | 2026-11-07 |
| [PTE Hook：通过 PML4/PDPT/PD/PT 页表重映射实现进程隔离的 Windows 内核函数 inline Hook](code-analysis-reverse-windows-pte-hook-page-table-isolation-inline-hook.md) | verified | medium | 2026-11-07 |
| [Pupy RAT frozen Python 载荷识别与配置解码：pupyrat-config-decoder（Python2 + pylzma/marshal）提取 C2/参数/证书](code-analysis-reverse-windows-pupy-frozen-config-decoder.md) | verified | medium | 2026-11-08 |
| [PyInstaller 3.10 Cobalt Strike 样本：1.json 双字段 code/load 经 AES-CBC(key=IV) 解密，ctypes RWX 内存加载 CS shellcode 并静态提取 C2/URI/UA](code-analysis-reverse-windows-pyinstaller-json-aes-cbc-cs-shellcode.md) | verified | high | 2026-11-10 |
| [pywin32 312 的 win32file.ReplaceFile 前两参数与原生语义相反：封装交叉转换导致被替换/被备份角色对调，备份里是另一份文件](code-analysis-reverse-windows-pywin32-replacefile-arg-order-reversed.md) | verified | high | 2026-12-25 |
| [Qt 伪装加载器：内嵌 LZ4 压缩 PE 解压到堆后拷入 RWX 内存并调用 DllEntryPoint](code-analysis-reverse-windows-lz4-embedded-pe-rwx-memory-loader.md) | verified | high | 2026-12-13 |
| [Qt 注册码程序逆向：NOP 反调试后断点 QLineEdit::text 回溯调用者读取 UTF-16 明文](code-analysis-reverse-windows-qt-license-qlineedit-text-breakpoint.md) | verified | medium | 2026-11-07 |
| [Quasar RAT 1.4.1 客户端执行流程逆向：NETReactor 去混淆、启动自检、双次 TLS 连接与 DoShellExecute 指令循环](code-analysis-reverse-windows-quasar-rat-client-execution-flow.md) | verified | high | 2026-11-11 |
| [Quasar RAT 1.4.1 配置解密：masterKey 经 Rfc2898DeriveBytes(salt,50000) 派生 AES-256 key 与 64 字节 HMAC key，校验后解出 C2/互斥体/证书](code-analysis-reverse-windows-quasar-rat-aes256-config-decrypt.md) | verified | medium | 2026-11-08 |
| [r77-rootkit 用户态 rootkit 部署链：InstallStager 注入 winlogon + dllhost 进程镂空，Service64 释放载荷/注册表/命名管道/计划任务](code-analysis-reverse-windows-r77-rootkit-stager-winlogon-deployment.md) | verified | high | 2026-11-11 |
| [Ramsay 式 SSDT Hook rootkit：改 NtQueryDirectoryFile 隐藏文件、改 ZwQuerySystemInformation 隐藏进程](code-analysis-reverse-windows-rootkit-ssdt-ntquerydirectoryfile-zwquerysysteminformation-hide.md) | verified | high | 2026-11-18 |
| [RedLine .NET 加载器：AES/Base64 内嵌资源解密，落盘 NetFlix 诱饵与 svchost/chrome/winlogon 并启动（主体带 SmartAssembly 混淆）](code-analysis-reverse-windows-redline-dotnet-aes-resource-dropper.md) | verified | medium | 2026-11-08 |
| [RedLine 原生多级加载链：GlobalAlloc 分块解密 shellcode、0x400000 映像映射、RCDATA+CLR 宿主加载 .NET Reactor 载荷](code-analysis-reverse-windows-redline-native-multistage-shellcode-clr-resource-loader.md) | verified | medium | 2026-11-10 |
| [Remcos RAT SETTINGS 资源提取：RC4 与 0x7C1E1E1F7C 分隔的配置字段解析](code-analysis-reverse-windows-remcos-settings-config-extraction.md) | verified | high | 2026-11-05 |
| [Remcos v4.9.3 socket 协议逆向：24 04 FF 00 magic + 小端长度/指令号，自研 TCP 控制端复现初始化、30 秒心跳与 screen_capture/process_manager/command_line 指令](code-analysis-reverse-windows-remcos-socket-protocol-controller-emulation.md) | verified | high | 2026-11-12 |
| [ReplaceFileW 的 WinError 32 双向共享冲突：目标角色需要 DELETE 访问（旧句柄要共享 0x7），源角色因请求不共享读而无论如何都冲突](code-analysis-reverse-windows-replacefile-sharing-violation-share-mode-7.md) | verified | high | 2026-12-25 |
| [Ring0 Inline Hook NtOpenFile：SSDT 索引 116 取函数地址，在 +3 处写 E9 rel32，CR0.WP 关写保护，钩子重放原 5 字节后跳回 +8](code-analysis-reverse-windows-ring0-inline-hook-ntopenfile-e9-trampoline.md) | verified | high | 2026-11-16 |
| [Rootkit SSDT Hook ZwEnumerateKey 隐藏服务注册表项：清 CR0.WP 改只读页 + 调原函数后忽略大小写跳过自身子键 + 关机通知恢复](code-analysis-reverse-windows-rootkit-ssdt-zwenumeratekey-hide-service.md) | verified | high | 2026-11-08 |
| [Rootkit 文件系统过滤驱动隐藏自身：IoCreateFile(\SystemRoot) → IoGetRelatedDeviceObject → IoCreateDevice + IoAttachDeviceToDeviceStack，在 IRP 栈中过滤自身文件名](code-analysis-reverse-windows-rootkit-fs-filter-attach-hide-file.md) | verified | high | 2026-11-08 |
| [Rootkit 日期种子 DGA 回退：主 C&C 域名不可用时用系统时间作种子，经 chrfun1..8 映射生成 .com 域名](code-analysis-reverse-windows-rootkit-dga-date-seed-chrfun.md) | verified | medium | 2026-11-08 |
| [Rootkit 绕过网络监控：手工 ObCreateObject 构造 FILE_OBJECT 并直接向 \Device\Tcp/\Device\Udp 发 IRP_MJ_CREATE，避开 ZwCreateFile Hook](code-analysis-reverse-windows-rootkit-direct-irp-tcp-udp-bypass-monitor.md) | verified | high | 2026-11-08 |
| [Rust（MSVC Windows x64）启动链逆向：mainCRTStartup→lang_start→闭包 vtable→FnOnce::call_once，定位用户 main（文件名__main）](code-analysis-reverse-windows-rust-lang-start-locate-user-main.md) | verified | high | 2026-12-12 |
| [Ryuk Dropper：srand(GetTickCount) 生成 5 字母随机文件名，按系统版本落地 \Documents and Settings\Default User\ 或 \Users\Public\（失败回退自身目录+大写 V），Wow64 判定释放 32/64 位载荷后 ShellExecuteW 启动](code-analysis-reverse-windows-ryuk-dropper-srand-tickcount-public-shell-execute.md) | verified | high | 2026-12-20 |
| [Ryuk 全进程自映像注入：OpenProcess(0x1FFFFF) → VirtualAllocEx 请求与自身模块相同的基址 CurrModuleBase(PAGE_EXECUTE_READWRITE) → WriteProcessMemory 写自身 PE 镜像 → CreateRemoteThread；无重定位，基址被占即注入失败](code-analysis-reverse-windows-ryuk-self-image-remote-thread-injection-fixed-base.md) | verified | high | 2026-12-20 |
| [Ryuk 勒索对抗清扫与驻留：taskkill 40+ 进程/180 服务黑名单（杀软/数据库/备份/办公）、HKCU Run 键 svchos 自启、SeDebugPrivilege 提权，加密后执行 vssadmin Delete Shadows/resize + del 备份扩展名批处理](code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos.md) | verified | high | 2026-12-20 |
| [Ryuk 勒索软件三层密钥模型：样本内嵌 per-victim RSA 公钥与用全局密钥预加密的私钥，逐文件 CryptGenKey(AES-256) 并以二层密钥作 hExpKey 经 CryptExportKey 导出——样本复用即 pay-once-decrypt-many](code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes.md) | verified | medium | 2026-12-20 |
| [SafeSEH 堆指针 handler 特权绕过：溢出改写 SEH handler 指向堆上 shellcode，DEP 关闭时校验放行](code-analysis-reverse-windows-safeseh-heap-handler-bypass.md) | verified | medium | 2026-11-11 |
| [SafeSEH 绕过：SEH handler 指向未启用 SafeSEH 的 DLL 中 pop pop ret 跳板，再跳栈上 shellcode](code-analysis-reverse-windows-safeseh-unregistered-module-trampoline-bypass.md) | verified | medium | 2026-11-11 |
| [Sage 2.0 IPGA 动态 IP 生成：r=(1−111051·r)&0x3FFFF 线性同余，目标 IP 取 bswap16(r^0x3F390)，跳过 0xF0000000 段后向 0x2000 个地址 UDP 发送](code-analysis-reverse-windows-sage-ipga-lcg-bswap-ip-generation.md) | verified | medium | 2026-12-22 |
| [Sage 2.0 勒索三方 curve25519 密钥协商：共享密钥1 复用为 s_secret2，ChaCha20 逐文件加密，f_public 存文件尾](code-analysis-reverse-windows-sage-ransomware-three-party-curve25519-chacha20.md) | verified | medium | 2026-12-22 |
| [Sage 2.0 样本尾部 ChaCha20 加密 C2 配置：32 字节 key 与 0x19 字节密文相邻存放，零 nonce 解密出域名后缀并与硬编码前缀拼接](code-analysis-reverse-windows-sage-chacha20-tail-c2-config-decrypt.md) | verified | medium | 2026-12-22 |
| [Section 型进程映像伪装取证：EPROCESS ImageFileName/ImageFilePointer/ImagePathHash 与 image coherency](code-analysis-reverse-windows-process-image-masquerade-forensics.md) | verified | high | 2026-11-07 |
| [SEH 除零异常隐藏校验分支：在 __except 块下断点 + Z3 还原序列号](code-analysis-reverse-windows-seh-exception-logic-jump-z3-serial.md) | verified | medium | 2026-11-07 |
| [SEHOP 校验链伪造绕过：next-SEH 指向原链末尾合法记录、handler 覆盖为 shellcode](code-analysis-reverse-windows-sehop-chain-forge-bypass.md) | verified | medium | 2026-11-11 |
| [Session 0 隔离绕过：服务进程 DuplicateTokenEx 出主令牌后 SetTokenInformation(TokenSessionId=WTSGetActiveConsoleSessionId)，CreateProcessAsUser 在用户桌面会话创建进程](code-analysis-reverse-windows-session0-duplicate-token-createprocessasuser.md) | verified | high | 2026-11-10 |
| [SFC /VERIFYFILE 校验链逆向：COMPONENTS\DerivedData 组件键 S256H、TiWorker.exe 与 FileHashAlgorithmToDigest](code-analysis-reverse-windows-sfc-verifyfile-deriveddata-s256-tiworker-hash.md) | verified | high | 2026-11-09 |
| [ShellCode 滚动 XOR 自解密内嵌 Cobalt Strike PE：0x59 初值 + xor 后 add 明文的倒序循环还原 MZ](code-analysis-reverse-windows-shellcode-rolling-xor-embedded-cs-pe.md) | verified | high | 2026-11-08 |
| [SideWinder WarHawk 重构样本分析：死代码中 WarHawk JSON 模板与巴基斯坦时区指纹同源，WinHTTP TLS(8443) 上线 + CryptStringToBinaryA 指令解码与 0x01–0x05 五类指令](code-analysis-reverse-windows-sidewinder-warhawk-tls-c2-protocol.md) | verified | high | 2026-11-10 |
| [SilentCryptoMiner 3.4.0 挖矿载荷：powercfg 关闭睡眠 + svchost 注入 UPX 载荷 + WinRing0 驱动 + 远程 prohashing 配置](code-analysis-reverse-windows-silentcryptominer-340-svchost-powercfg-winring0.md) | verified | high | 2026-11-08 |
| [SilentCryptoMiner 3.4.1 持久化与驱动面：随机服务 LDQRSTKE 自启动 + 释放 WinRing0x64.sys + 明文挖矿配置提取（dialer.exe 注入隐藏见关联卡）](code-analysis-reverse-windows-silentcryptominer-service-injection-winring0.md) | verified | high | 2026-11-08 |
| [Smoke Loader 字符串/URL 解密：四常量 XOR（dword 0x3604AEB8 的 4 个字节）后按位取反，可化简为单字节 XOR 0xDB](code-analysis-reverse-windows-smokeloader-not-xor-dword-url-decrypt.md) | verified | high | 2026-12-19 |
| [Snake Keylogger 配置解密：MD5(硬编码 key) 前 8 字节作 DES 密钥 + Base64 + ECB，还原 SMTP 账号/口令/服务器/端口](code-analysis-reverse-windows-snake-keylogger-des-ecb-md5-key-config.md) | verified | high | 2026-11-08 |
| [Snake4444 勒索样本分析：运行时字符串解密、RSA 密钥与多线程加密，临时 BAT 删卷影/清 RDP 与日志/自删](code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics.md) | verified | medium | 2026-11-17 |
| [Spore 勒索密钥模型：每受害机 1024 位 RSA 私钥经 AES-256 加密、AES 密钥经硬编码 RSA 公钥封装写入 .KEY 文件三处存放，逐文件 AES 密钥与 CRC32 写入文件](code-analysis-reverse-windows-spore-ransomware-rsa-aes-keyfile-crc32.md) | verified | medium | 2026-12-22 |
| [Spore 勒索文件夹快捷方式感染：快捷方式以 cmd 调 explorer 开窗，再用 type 把样本复制到 %tmp% 并 start 复燃](code-analysis-reverse-windows-spore-ransomware-folder-shortcut-lnk-cmd-type-tmp-reexec.md) | verified | medium | 2026-12-22 |
| [Spore 投递链的崩溃诱饵：HTA 释放临时 JS 多层解密后写 1 字节 docx 并运行致 Word 崩溃，用弹窗拖延用户后启动临时目录 exe](code-analysis-reverse-windows-spore-ransomware-one-byte-docx-crash-decoy.md) | verified | low | 2026-12-22 |
| [SugarGh0st 2023-12 加载链：VBS 登录脚本持久化 + 250MB 增肥 VMP DLL + authz.lib XOR shellcode 内存加载 RAT](code-analysis-reverse-windows-sugargH0st-vbs-logon-fat-vmp-dll-authz-lib-xor-shellcode.md) | verified | medium | 2026-11-11 |
| [Sunburst 隐蔽 C2：GUID 自定义编码 DGA 域名 + DNS CNAME 引导 + 伪装证书/静态资源 HTTP 通道](code-analysis-reverse-windows-sunburst-dga-dns-cname-http-c2.md) | verified | medium | 2026-11-18 |
| [SWIFT 勒索软件持久化与勒索展示：启动目录 [ID].exe、ProgramData 壁纸、OEMInformation/legalnotice 注册表](code-analysis-reverse-windows-swift-ransomware-startup-wallpaper-oeminfo-legalnotice.md) | verified | medium | 2026-11-11 |
| [SWIFT 勒索软件文件加密方案：X25519 密钥 + CryptoPP XChaCha20，≤0x96000 全量、更大文件按 0x20000 分块加密](code-analysis-reverse-windows-swift-ransomware-x25519-xchacha20-file-encryption.md) | verified | medium | 2026-11-11 |
| [Trickbot 变种资源 RSA 解密加载：FindResourceA(0x65,"HHHHJKGHGTRRWSA") 取密文，CryptoAPI PROV_RSA_FULL 导入内嵌 300 字节公钥 BLOB，16 字节私钥倒序拼 76 字节 key blob 再 CryptImportKey，CryptEncrypt 解出 DLL/导出 shellcode_main 并映射 0x10000000 调用](code-analysis-reverse-windows-trickbot-rsa-resource-dll-shellcode-main-loader.md) | verified | medium | 2026-12-20 |
| [Unity Mono 游戏静态逆向：Managed/Assembly-CSharp.dll 识别与 dnSpy 关键逻辑定位](code-analysis-reverse-windows-unity-mono-assembly-csharp-dnspy-analysis.md) | verified | high | 2026-11-06 |
| [Ursnif 银行木马两阶段加载：UPX 脱壳后自读文件尾加密载荷，进程镂空注入 Payload1，用编译日期字符串 "Aug 16 2018" 作密钥解密 .bss 字符串后再镂空执行 Payload2 核心模块](code-analysis-reverse-windows-ursnif-loader-self-read-tail-hollowing-bss-date-key-two-stage.md) | verified | medium | 2026-12-20 |
| [ValleyRAT 多阶段加载链：PyInstaller 投递 BGL.exe、shellcode1 按 codemark 取配置下载二期 shellcode、shellcode2 反射加载上线模块](code-analysis-reverse-windows-valleyrat-staged-shellcode-codemark-reflective-pe.md) | verified | high | 2026-11-06 |
| [VBoxSVC.exe 侧加载 tedutil.dll：tsunami.avi 解密解压后覆盖 pla.dll .text 注入 cmd.exe 并投递窃密木马](code-analysis-reverse-windows-vboxsvc-tedutil-pla-text-stomp-stealer.md) | verified | medium | 2026-11-10 |
| [VEH/UEH 异常链驱动的 CTF 逆向：内存写异常分发大小写变换与 SM4，UEH 顶层过滤器反调试，变种 base64 还原](code-analysis-reverse-windows-veh-ueh-exception-chain-sm4-variant-base64.md) | verified | medium | 2026-12-11 |
| [vmsk.exe 加载器：文档图标与伪造版本信息、内嵌块滚动 XOR 0x33 解密代码、解密 PE 后内存加载并在入口点起线程执行](code-analysis-reverse-windows-vmsk-loader-rolling-xor-inmemory-pe-thread-entry.md) | verified | medium | 2026-12-22 |
| [VMware 串口命名管道 + bcdedit 搭建双机内核调试环境（WinDbg 连接）](code-analysis-reverse-windows-kernel-debugging-vmware-windbg.md) | verified | high | 2026-11-05 |
| [WannaCry 样本级加密链：资源 80A 释放的 t.wnry 是加密 DLL，用内嵌 RSA 公钥解密后跳转导出 TaskStart；per-victim RSA-2048 封装 per-file AES-128，密钥文件 00000000.pky / 0000000.eky / 00000000.res 与免费解密名单 f.wnry](code-analysis-reverse-windows-wannacry-twnry-encrypted-dll-rsa-keywrap-files.md) | verified | medium | 2026-12-22 |
| [WannaMine 类永恒之蓝挖矿蠕虫传播链：srv 主服务 → spoolsv 扫 445 写 svchost.xml → EternalBlue → spoolsv.xml DoublePulsar → x86/x64.dll 自复制归档装服务循环 + TrueServiceHost 挖矿](code-analysis-reverse-windows-wannamine-eternalblue-doublepulsar-miner-worm-loop.md) | verified | high | 2026-12-21 |
| [Water Hydra OCX 加载链：HKCU CLSID InprocServer32 指向 soundtrack.ocx，rundll32 /sta 触发解密 WMFile01.tmp 并注入 WINDBVERS.EXE](code-analysis-reverse-windows-water-hydra-ocx-clsid-loader-tmp-dll-injection.md) | verified | high | 2026-11-09 |
| [WDigest 凭据提取：从 LSASS 定位 l_LogSessList 与 h3DesKey/hAesKey/IV 解密密码，改 g_fParameter_UseLogonCredential 强制明文缓存](code-analysis-reverse-windows-wdigest-logsesslist-key-decrypt-logoncredential.md) | verified | medium | 2026-11-07 |
| [WikiLoader 式 C2 还原：混淆串取奇数位字符拼回 URL、Cookie 携带 Base64 主机画像、伪 WordPress 页面按标记偏移取下一段 ShellCode](code-analysis-reverse-windows-wikiloader-c2-url-odd-index-cookie-profile.md) | verified | medium | 2026-11-10 |
| [Win32 DOS 路径到 NT 路径的规范化与根本地设备豁免：尾点/尾空格被移除、COM1 等映射为设备，\\?\ 与 \??\ 前缀跳过规范化](code-analysis-reverse-windows-win32-dos-nt-path-normalization-root-local-device.md) | verified | high | 2026-12-25 |
| [Win32 GS+SafeSEH 组合绕过：SEH 指向非 SafeSEH DLL gadget，fgets 两段式读入完整 shellcode](code-analysis-reverse-windows-gs-safeseh-combined-two-stage-shellcode.md) | verified | medium | 2026-11-12 |
| [WinDbg 双机内核调试：用 PE 入口点 RVA 把 IDA 地址换算成运行时地址下断（base+poi(poi(base+0x3c)+base+0x28)-(entry-addr)），断在解密函数前后 dump 明文](code-analysis-reverse-windows-windbg-pe-entry-rva-breakpoint-runtime-decrypt-dump.md) | verified | high | 2026-12-22 |
| [WinDbg 枚举 PspCreateProcessNotifyRoutine 定位 Defender 进程创建回调与检测点](code-analysis-reverse-windows-process-notify-callback-analysis.md) | verified | medium | 2026-11-05 |
| [WinDbg 枚举 PspCreateThreadNotifyRoutine：杀软线程创建回调与注入检测点](code-analysis-reverse-windows-thread-notify-callback-analysis.md) | verified | medium | 2026-11-05 |
| [Windows /GS 的 SEH 绕过：溢出覆盖栈上异常处理指针指向缓冲区 shellcode，异常分发先于 canary 校验](code-analysis-reverse-windows-gs-seh-overwrite-bypass.md) | verified | medium | 2026-11-11 |
| [Windows 10 x64 DKOM 隐藏进程：EPROCESS+0x448 ActiveProcessLinks 摘链、PsLookupProcessByProcessId 定位与摘链后置 NULL 防 PspDeleteProcess 蓝屏](code-analysis-reverse-windows-x64-dkom-activeprocesslinks-unlink-null-pspdeleteprocess.md) | verified | medium | 2026-11-14 |
| [Windows API inline hook 隐藏校验分支：MessageBoxA 被重定向到 AES 校验](code-analysis-reverse-windows-api-hook-hidden-aes-branch.md) | verified | high | 2026-11-06 |
| [Windows CNG BCrypt API 定位：RC4/MD5 协议与 MD5 原像](code-analysis-reverse-windows-cng-bcrypt-rc4-md5.md) | verified | high | 2026-11-06 |
| [Windows dropper 尾部配置表：文件末 DWORD 为配置项数，每条 [偏移+大小+文件名+文件名长度]，.dll 条目 zlib 解压后在临时目录 LoadLibraryA 加载](code-analysis-reverse-windows-dropper-tail-config-table-zlib-dll-loadlibrary.md) | verified | high | 2026-12-22 |
| [Windows dropper 载荷自嵌与自复制：fopen 读自身、文件尾部倒数 8/4 字节存长度字段切出二阶段 exe、CreateProcess 后循环自复制到 C:\Windows\System 随机名（含调试跳过循环技巧）](code-analysis-reverse-windows-dropper-self-append-trailer-length-selfcopy-system.md) | verified | high | 2026-11-08 |
| [Windows MSDelta PA30 差分补丁格式：改写头部校验算法为零校验，绕过源数据 MD5 校验并用 ApplyDeltaB 还原数据](code-analysis-reverse-windows-msdelta-pa30-zero-hash-bypass.md) | verified | high | 2026-12-12 |
| [Windows ncalrpc 本地 RPC 接口发现与 MIDL 客户端调用](code-analysis-reverse-windows-ncalrpc-rpcview-midl-client.md) | verified | high | 2026-11-05 |
| [Windows on ARM64 DKOM 隐藏进程：EPROCESS ActiveProcessLinks 偏移 0x400 双向摘链，ImageFileName 0x560 比对](code-analysis-reverse-windows-arm64-dkom-activeprocesslinks-hide-process.md) | verified | medium | 2026-11-13 |
| [Windows on ARM64 SSDT Hook：KiServiceTable CompactOffset 编解码 + ADRP/ADD/BR trampoline 改系统调用分派](code-analysis-reverse-windows-arm64-ssdt-compactoffset-trampoline-hook.md) | verified | medium | 2026-11-13 |
| [Windows rootkit AFD 层 HTTP 响应劫持：打开 \Driver\AFD 用 AfdFastIoDeviceControl 检查 HTTP 消息，命中 www[.]hao123[.]com/www[.]sohu[.]com/i[.]maxthon[.]com/8fac8248872215bf 的进程进入重定向列表，recv 内容被替换为 111[.]l2345[.]cn 伪造主页（地址栏不变）](code-analysis-reverse-windows-rootkit-afd-fastiodevicecontrol-http-content-replace.md) | verified | medium | 2026-12-20 |
| [Windows SFC IsFileProtected 受保护文件判定：WinSxS\FileMaps 哈希清单与 PnP Lockdown class=1 双路径](code-analysis-reverse-windows-sfc-isfileprotected-filemaps-pnp-lockdown.md) | verified | high | 2026-11-09 |
| [Windows WNF 状态变更内核订阅：驱动 ExSubscribeWnfStateChange 订阅 WNF_AUDC_CAPTURE（麦克风采集）/WNF_SHEL_DESKTOP_APPLICATION_STARTED（桌面应用启动），回调 ExQueryWnfStateData 两次调用取 PID 与应用名](code-analysis-reverse-windows-wnf-state-change-subscribe-driver-monitor.md) | verified | medium | 2026-12-20 |
| [Windows WNF 状态名解码与已知名称表定位：StateName ^ 0x41C64E6DA3BC0074 还原 Version/Lifetime/DataScope/IsPermanent/Unique 位域，在 contentDeliveryManager_Utilities.dll 的 .rdata 表 xref dump 全量状态名与描述](code-analysis-reverse-windows-wnf-state-name-decode-dll-table-locate.md) | verified | high | 2026-12-20 |
| [Windows 任意对象目录创建原语（AppInfo/CreateAppContainerToken）：服务未模拟用户以 SYSTEM 在 AppContainerNamedObjects 下建带用户完全访问 SD 的对象目录，删改其中的对象管理器符号链接把创建位置重定向到任意命名空间路径，并抢在 NtCreateLowBoxToken 失败删除前开句柄保活](code-analysis-reverse-windows-arbitrary-object-directory-creation-appinfo-createappcontainertoken-redirect.md) | verified | medium | 2026-12-20 |
| [Windows 内核拦截 ALPC：遍历 AlpcpPortList 找到目标端口的 CompletionPort，塞入自定义 mini completion packet 回调](code-analysis-reverse-windows-alpc-portlist-completion-callback-intercept.md) | verified | high | 2026-11-16 |
| [Windows 蠕虫自动传播：子网 445 扫描先查 65533 感染标记端口去重，SMB 弱口令 PsExec 与 MS17-010 smb_pwn 投递 p.bat 计划任务](code-analysis-reverse-windows-smb-worm-port-marker-ms17-010-psexec-autospread.md) | verified | high | 2026-12-18 |
| [WINELOADER 变种双层 RC4 配置恢复：0x8028 shellcode 首层解密 + 0x20 处 key 与 3 字节轮询间隔的二次字符串表](code-analysis-reverse-windows-wineloader-double-rc4-config-extract.md) | verified | high | 2026-11-09 |
| [WinHex 21.3 SR-8 x86 注册算法逆向与 Keygen：CRC32 校验、DOS 日期/用户数编码与 Delphi license 结构](code-analysis-reverse-windows-winhex-license-crc32-keygen.md) | verified | high | 2026-11-07 |
| [Winos 远控载荷代际识别：内置登录模块.exe、缺失 |p1:| 配置与扩表杀软名单](code-analysis-reverse-windows-winos-payload-generation-identification.md) | verified | medium | 2026-11-06 |
| [Winos4 远控平台载荷生成：资源段插件与 codemark/xiugaishiyong 配置追加](code-analysis-reverse-windows-winos4-builder-resource-config-injection.md) | verified | high | 2026-11-06 |
| [WinRAR SFX 加密自解压包做恶意打包：带密码 SFX + 注释 Setup 命令链（Setup=nl.exe / backdoor-reg-nl-restart、Overwrite=1、Silent=1）运行即静默释放执行](code-analysis-reverse-windows-sfx-rar-password-encrypted-setup-command-chain.md) | verified | high | 2026-12-18 |
| [WinRAR 命令行驱动的文件感染蠕虫：Temp 重命名 WinRAR，解包 rar→感染 exe→重打包，按磁盘多线程传播](code-analysis-reverse-windows-winrar-cli-file-infector-worm.md) | verified | medium | 2026-11-11 |
| [WoW64 x86 ntdll 存根 +6 处 FIXUP_OFF32 重定位：ASLR 后内存与磁盘字节必然不同，不做重定位修正的内存比对照会大量误报](code-analysis-reverse-windows-wow64-ntdll-stub-fixup-off32-relocation.md) | verified | high | 2026-12-25 |
| [X-agent 木马 C2 URL/POST 载荷格式逆向：4 字节随机+4 字节 RC4 密钥+RC4(硬编码 key+卷序列号)，自定义 base64（字母表尾 -_），POST 体按模块 ID（0100/0110/0111/0113）与 # 分隔](code-analysis-reverse-windows-xagent-c2-rc4-custom-base64-protocol.md) | verified | medium | 2026-12-15 |
| [X-agent 木马模块化样本分析：释放 GUID 命名 DLL 经 rundll32 init 加载，ose00000.exe 延迟 120s 写 HKCU Run「Shared Printer Service」并自删；mailslot 指令通道、AttachThreadInput 键盘记录、GDI+ 截屏 base64、FindFirstFile/ShellExecuteW 文件模块](code-analysis-reverse-windows-xagent-loader-modules-persistence.md) | verified | medium | 2026-12-15 |
| [x32 游戏列表类数据定位：CE 值扫描 + 堆栈回溯 + 基址偏移链（背包/仓库/NPC）](code-analysis-reverse-windows-game-list-data-pointer-chain.md) | verified | high | 2026-11-05 |
| [x32 游戏控件数据定位：从登录输入小控件回溯到父级大控件的指针链](code-analysis-reverse-windows-game-control-pointer-chain.md) | verified | medium | 2026-11-05 |
| [x32 游戏血量数据定位：CE 搜数 + 访问断点 + 逐层回溯到基址指针链](code-analysis-reverse-windows-game-health-pointer-chain.md) | verified | medium | 2026-11-05 |
| [x64 下 patch E9 跳转 thunk 实现 inline hook：rel32 相对偏移公式 + 恢复原字节后调用原函数](code-analysis-reverse-windows-x64-e9-thunk-inline-hook-restore-call.md) | verified | high | 2026-11-11 |
| [x86 Inline Hook：5 字节 E9 相对跳转拦截发包/加密函数](code-analysis-reverse-windows-x86-inline-hook-packet-intercept.md) | verified | high | 2026-11-05 |
| [XMRig 注入 credwiz.exe 的监控规避：检测 taskmgr/autoruns/wireshark/tcpview 即停矿并退避 5 小时，线程与矿池按硬件动态调整](code-analysis-reverse-windows-xmrig-monitor-tool-aware-mining-evasion.md) | verified | high | 2026-11-09 |
| [xRAT（早期 Quasar）配置解密：MD5(Key) 作 AES-128 key、前 16 字节为 IV 的 AES-CBC/Base64](code-analysis-reverse-windows-xrat-config-md5-aes-cbc-decrypt.md) | verified | medium | 2026-11-11 |
| [XWorm V5.2 样本识别与 Pastebin 死信箱 C2 提取：从 raw/zNCj2Utm 取 localbeheaders.mcgo.io:4411](code-analysis-reverse-windows-xworm-v5-pastebin-c2-extraction.md) | verified | medium | 2026-11-08 |
| [XWormRAT V5 .NET 远控分析：MD5(mutex) 派生 AES-ECB 配置解密、命令分派、XLogger 键记录与 Plugins DLL 插件化](code-analysis-reverse-windows-xworm-v5-aes-config-plugin-rat-capabilities.md) | verified | high | 2026-11-08 |
| [Zepto/Locky 勒索文件评分排序：扩展名权值表（wallet.dat 7 最高、密钥证书 6、文档 4-5、媒体 -15）+ 文件大小四档扣分，高分文件先加密](code-analysis-reverse-windows-locky-zepto-extension-weight-size-score-encrypt-order.md) | verified | medium | 2026-12-22 |
| [Zepto/Locky 投递链：混淆 JS 的 HTA 从两个站点下载两个文件，解密合并为 DLL 后用 rundll32.exe <dll>,qwerty 以导出函数加载](code-analysis-reverse-windows-locky-zepto-hta-dual-download-decrypt-merge-dll-rundll32-export.md) | verified | medium | 2026-12-22 |
| [ZombieBoy 挖矿蠕虫投放与传播链：EternalBlue/DoublePulsar 植入首个 dll → 123.exe 下载 Themida 加壳 64.exe 释放 70+ 文件到 C:\Windows\IIS，WinEggDrop 扫 445 + DoublePulsar 装 SMB/RDP 后门横向并跑 XMRIG](code-analysis-reverse-windows-zombieboy-miner-worm-eternalblue-doublepulsar-chain.md) | verified | high | 2026-12-21 |
| [ZombieBoy 的 84.exe / Loader.dll 远控：内存解密加载 Loader.dll，注册服务 Dazsks Fsdgsdf（ImagePath 指向 StormII\mssta.exe）自启，主循环采集 OS/CPU/内存/磁盘/中文杀软进程清单后以 HTTP GET /?ocid=iefvrt 发往 dns.posthash[.]org:5200](code-analysis-reverse-windows-zombieboy-loader-dll-memory-decrypt-service-info-collection-c2.md) | verified | high | 2026-12-21 |
| [ZombieBoy 的 Gh0stRAT 变种 NetSyst96.dll 持久化与自清理：74.exe 下载 dll 为 AppPatch\mysqld.dll → 复制自身为 Program Files (x86)\svchost.exe 注册服务 ANqiki cmsuucs + MARKTIME → CreateToolhelp32Snapshot 发现多个 svchost.exe 时生成 VBS 删除多余进程](code-analysis-reverse-windows-zombieboy-netsyst96-gh0st-svchost-service-marktime-vbs-cleanup.md) | verified | medium | 2026-12-21 |
| [下载的伪 PNG 载荷经 RWX 分配后用 EnumFontsW 字体回调执行 shellcode：以 API 枚举回调代替 CreateThread 的样本执行方式识别](code-analysis-reverse-windows-enumfontsw-callback-png-shellcode-exec.md) | verified | high | 2026-12-13 |
| [二阶段 shellcode 在内存解密 PE 并写入新建的 userinit.exe 执行：GetThreadContext 取上下文、按系统版本选择、多次 WriteProcessMemory 后 ResumeThread](code-analysis-reverse-windows-memory-pe-userinit-process-replacement.md) | verified | medium | 2026-12-13 |
| [云端 PowerShell 主机指纹分流：SecurityCenter2 杀软/360 主动防御/域/用户/MAC 拼进 URL 参数，Ddriver 服务与 pp.log 判旧机，new.json/old.json 分路下发](code-analysis-reverse-windows-powershell-av-fingerprint-gated-downloader.md) | verified | high | 2026-12-18 |
| [仿冒 Telegram 安装包的双阶段白加黑加载链：python36.dll 伪装 Python 运行库，RWX 内存异或 0x3A 解内嵌 PE 调导出 run，再落盘 lum_sdk32.dll.dat shellcode 拉起 UPX 载荷服务持久化](code-analysis-reverse-windows-fake-telegram-installer-python36-sideload-xor3a-pe-export-run.md) | verified | medium | 2026-12-13 |
| [仿冒豆包客户端 doubaoai-app.exe 投放链：UAC 提权、AMSI/ETW 补丁、Defender 策略禁用与内核驱动加载](code-analysis-reverse-windows-doubao-imposter-configmanager-uac-amsi-driver.md) | verified | high | 2026-11-05 |
| [伪装 VPN 客户端的 PyInstaller Python 后门：OSS 图片承载 a85→b64→hex 编码 shellcode，ctypes RWX 执行](code-analysis-reverse-windows-pyinstaller-vpn-oss-image-a85-b64-hex-shellcode.md) | verified | medium | 2026-11-15 |
| [偏移 +1 的 NOP 前缀内联钩：ntdll 存根首字节垫 90 再写 FF 25 跳板，绕过只检查 +0 字节的 Hook 检测器](code-analysis-reverse-windows-ntdll-stub-offset-one-nop-ff25-hook.md) | verified | high | 2026-12-25 |
| [免杀 loader 取证：fun.dll 只提供固定 jmp esp 跳板，AES-256 解密 shellcode 后经 NOP sled + strcpy 栈溢出控制执行](code-analysis-reverse-windows-jmp-esp-dll-aes-shellcode-stack-overflow-loader.md) | verified | high | 2026-11-09 |
| [入口 jmp 进 .data 的自解码 shellcode 分析：XOR 解码循环、PEB 初始化链表取 kernel32、导出名哈希匹配解析 API 并从 sockaddr 还原 C2](code-analysis-reverse-windows-selfdecoding-shellcode-entry-jmp-peb-hash-c2-analysis.md) | verified | medium | 2026-12-13 |
| [关机窗口投放载荷：轮询 SM_SHUTTINGDOWN 才落地恶意 DLL，配合内存持有与重启前回写](code-analysis-reverse-windows-shutdown-window-payload-drop.md) | verified | medium | 2026-11-09 |
| [内存补丁绕过 Credential Guard：改写 lsass 内 wdigest!g_IsCredGuardEnabled 与 g_fParameter_UseLogonCredential 恢复明文缓存](code-analysis-reverse-windows-wdigest-credential-guard-memory-patch-bypass.md) | verified | medium | 2026-11-14 |
| [内核 rootkit 安装期写 360Safe safemon 注册表：ZwCreateKey 打开 \Registry\Machine\Software\Wow6432Node\360Safe\safemon 后 ZwSetValueKey 把 ATHPJUMP 置 0](code-analysis-reverse-windows-rootkit-safemon-registry-athpjump-zero.md) | verified | high | 2026-12-20 |
| [内核态按名字找进程的四种方式：暴力 PID 枚举、未导出 PsGetNextProcess 特征码定位、手走 ActiveProcessLinks、PspCidTable + ExEnumHandleTable](code-analysis-reverse-windows-kernel-process-enumerate-four-ways.md) | verified | high | 2026-11-08 |
| [内核枚举 NDIS 协议驱动：遍历 ndisProtocolList 链表 dump _NDIS_PROTOCOL_BLOCK 与协议回调地址](code-analysis-reverse-windows-ndis-protocol-driver-list-enumeration.md) | verified | high | 2026-11-12 |
| [内核枚举 NDIS 小端口驱动：遍历 ndisMiniDriverList 链表 dump _NDIS_M_DRIVER_BLOCK 与 MiniportDriverCharacteristics 回调地址](code-analysis-reverse-windows-ndis-miniport-driver-list-enumeration.md) | verified | high | 2026-11-09 |
| [内核枚举 NDIS 轻量级网络过滤驱动（LWF）：遍历 ndisFilterDriverList dump _NDIS_FILTER_DRIVER_BLOCK 与 DefaultFilterCharacteristics 处理函数](code-analysis-reverse-windows-ndis-filter-driver-list-enumeration.md) | verified | high | 2026-11-10 |
| [内核驱动 .cdata 段 4 字节 XOR（key 0x9D802CB0）加密 API 名还原：IDA Python 解段 + 动态解析 Zw*/内核例程地址](code-analysis-reverse-windows-driver-cdata-xor-api-resolution.md) | verified | high | 2026-11-08 |
| [加密导入表的 PE 壳：新增 .unpack 节与自建导入表，stub 解密 .mixed 后用 LoadLibraryA/GetProcAddress 重建原 IAT 再跳 OEP](code-analysis-reverse-windows-pe-import-table-encrypt-unpack-section-iat-rebuild.md) | verified | high | 2026-11-09 |
| [加载器在 tmainCRTStartup 中、wWinMain 前用硬编码 key XOR 解密 .text 存根：100MB 索引表混淆计算地址，存根哈希解析 API 并按 .rsrc 偏移解密内存加载下一阶段](code-analysis-reverse-windows-loader-pre-main-stub-xor-decrypt-hash-api-rsrc.md) | verified | medium | 2026-12-13 |
| [勒索样本加密范围扩展到网络共享：GetDriveTypeW 返回 2/3/4 的盘符（含 DRIVE_REMOTE 网络盘）递归加密 + WNetOpenEnumW/WNetEnumResourceW 枚举已连接共享（类型 3）并对 lpRemoteName 调用 _CryptFile 加密共享内文件](code-analysis-reverse-windows-ransomware-wnetopenenum-share-encrypt-drivetype-loop.md) | verified | medium | 2026-12-21 |
| [勒索样本同源判定（Ryuk 与 HERMES）：加密函数调用流图近乎一致、文件尾 marker 的生成/检查代码相同（HERMES 字面量，>0x4C4B40 字节追加 |uid|HERMES），window.bat/删卷影脚本与 PUBLIC、UNIQUE_ID_DO_NOT_REMOVE 释放物一致](code-analysis-reverse-windows-ryuk-hermes-same-source-callflow-marker-batch-attribution.md) | verified | medium | 2026-12-20 |
| [勒索软件大文件间歇加密：首/中/尾各 128KB AES-CBC 读改写，留下三块高熵密文](code-analysis-reverse-windows-ransomware-large-file-intermittent-encryption-three-128kb.md) | verified | high | 2026-11-08 |
| [卷标绑定注册码：GetVolumeInformationA 取卷名 + 4562-ABEX/L2C-5781 前后缀，前 4 字符两轮各 +1 生成 Serial](code-analysis-reverse-windows-crackme-volume-name-prefix-keygen.md) | verified | high | 2026-11-09 |
| [后门借批处理收集主机信息并加密 multipart 回传，GET 下载下一阶段经按位取反写入 zyx.dll](code-analysis-reverse-windows-bat-recon-encrypted-multipart-c2-downloader.md) | verified | medium | 2026-12-13 |
| [命令文件反取证：删除前写入随机长度无用数据（AppendGarbageAndDelete），实现 bug 在文件尾残留无意义内容](code-analysis-reverse-windows-append-garbage-delete-file-antiforensics.md) | verified | medium | 2026-12-20 |
| [固定密钥 .NET 勒索软件分析与解密（.fucking 后缀）：AES key/IV 取自 SHA512(硬编码串) 的前 0x20 字节与 0x20-0x30 字节，Form2 用字符串表偏移 1124 的固定密码比对，输入密码或按派生 key 即可还原文件](code-analysis-reverse-windows-dotnet-fixed-key-sha512-aes-iv-ransomware-decrypt.md) | verified | high | 2026-12-22 |
| [多阶段 .NET 内存加载链：资源 GetObject 自引用解密 → Assembly.Load/Activator.CreateInstance，dnSpy 模块列表逐阶段 dump](code-analysis-reverse-windows-dotnet-multistage-resource-assembly-load-dump.md) | verified | high | 2026-11-08 |
| [定向勒索 CVE-2015-1641 钓鱼 DOC 链：4 个 OLE 对象分工、activeX52.bin shellcode 与 msvcr71 ret 进 ROP，释放诱饵文档和 vmsk.exe 加载器](code-analysis-reverse-windows-cve-2015-1641-doc-phishing-ole-activex-shellcode-drop-loader.md) | verified | medium | 2026-12-22 |
| [封包缓冲区硬件写入断点：从密文 send 回溯明文缓冲区与加密 call](code-analysis-reverse-windows-game-packet-buffer-encryption-locate.md) | verified | high | 2026-11-05 |
| [尾部全零填充巨型 DLL 的截断恢复：468MB nw_elf.dll 有效内容止于约 0x3E2C0（约 250KB），Exeinfo 报"File too big"、IDA 卡死时按最后非零字节截断即可 F5 DllMain](code-analysis-reverse-windows-trailing-zero-padded-dll-truncate-recovery.md) | verified | high | 2026-12-13 |
| [恶意载荷机器绑定：MachineGuid 的 MD5 作 AES-CFB IV，配置/载荷 MD5 完整性校验](code-analysis-reverse-windows-machineguid-md5-aes-cfb-payload-binding.md) | verified | high | 2026-11-08 |
| [手工修补 Windows 驱动 PE：把 7 字节空操作改回 DriverObject 字段赋值（mov [edi+34h], offset 卸载例程）+ 改写 .reloc 项 0x3192→0x3193 + 修正校验和](code-analysis-reverse-windows-driver-pe-unload-assignment-reloc-checksum-patch.md) | verified | medium | 2026-12-22 |
| [手工压缩 PE 节表腾出可执行空隙并改写 AddressOfEntryPoint 注入调用 MessageBoxA 的补丁指令（白程序劫持）](code-analysis-reverse-windows-pe-section-squeeze-entrypoint-shellcode-patch.md) | verified | medium | 2026-11-09 |
| [手工新增 PE 区段并改写入口点 JMP：msfvenom shellcode 注入白程序后恢复原执行流](code-analysis-reverse-windows-pe-new-section-entrypoint-jmp-shellcode-backdoor.md) | verified | medium | 2026-12-14 |
| [手工构造“最小”PE32：三节合一 + 压缩 DataDirectory + PE Headers 与 Section 重叠（Win10 Loader）](code-analysis-reverse-windows-minimal-pe32-manual-construction.md) | verified | high | 2026-11-09 |
| [手工给已有 PE 添加 TLS 回调：扩节区 + TLS 目录 + IMAGE_TLS_DIRECTORY + PEB 反调试代码](code-analysis-reverse-windows-pe-add-tls-callback-manual-patch.md) | verified | high | 2026-11-14 |
| [批量 .NET 载荷配置抽取：ilspycmd 命令行批量反编译 + 正则抓 URL 与 PcHwid→StartupRegName 配置块，汇总 SMTP/FTP 凭据](code-analysis-reverse-windows-dotnet-batch-ilspycmd-config-regex-extract.md) | verified | high | 2026-11-08 |
| [把闭源程序当 DBMS 逆向私有数据库：打补丁的 Process Monitor 抓 ReadFile 偏移/大小/顺序，定位数据文件并反推表记录结构与索引二分查找](code-analysis-reverse-windows-procmon-readfile-block-offset-size-order.md) | verified | high | 2026-12-19 |
| [投放前用 netsh 逐一禁用全部网络接口、落盘完成后恢复：制造断网窗口规避依赖联网的云端查杀与在线鉴定](code-analysis-reverse-windows-netsh-disable-nic-window-drop-evade-cloud-av.md) | verified | medium | 2026-12-13 |
| [损坏 PE 驱动恢复：MZ 头修复 + 每 4 字节首字节 XOR 0x44 + IOCTL 多层 XOR 逆推](code-analysis-reverse-windows-corrupted-pe-driver-xor-ioctl-backtrack.md) | verified | high | 2026-11-06 |
| [搜狗输入法 .ssf 皮肤包解析逆向：命令行监控定位 SGTool 皮肤安装入口，报错字符串 xref 与 drcov 还原 Skin v3 私有格式（自定义解码→zlib→偏移表归档）](code-analysis-reverse-windows-sogou-ssf-skin-v3-format-parser-locate-reverse.md) | verified | medium | 2026-12-17 |
| [支付二维码实时替换木马：Magnify 截屏 + ZXing 解码 + QRCoder 重生成 + MoveWindow 覆盖](code-analysis-reverse-windows-payment-qr-realtime-substitution-magnifier.md) | verified | high | 2026-11-06 |
| [改 IDT 门描述符段选择子指向自建 GDT 描述符：键盘中断 HOOK 保持 IDT 偏移不变，绕过只查 IDT 的检测](code-analysis-reverse-windows-idt-hook-gdt-descriptor-selector-bypass.md) | verified | medium | 2026-12-14 |
| [无 DOS 头 + 打乱导入表的内存 DLL 加载器：shellcode 尾部内嵌 DLL，loader 补全头、复原导入顺序并 call 入口](code-analysis-reverse-windows-mz-less-scrambled-import-memory-dll-loader.md) | verified | medium | 2026-11-11 |
| [无源码 Go 木马绕 HTTPS 证书校验：定位 crypto/tls verifyServerCertificate 的 InsecureSkipVerify 检查并 jnz→jz 反转](code-analysis-reverse-windows-go-tls-insecureskipverify-jnz-jz-patch.md) | verified | high | 2026-12-13 |
| [最小 PE 异或壳：.code/.data 逐字节异或 0x7F + 节尾代码洞部署解密 stub + 改 AddressOfEntryPoint 与节 Characteristics 可写](code-analysis-reverse-windows-pe-simple-xor-packer-code-cave-stub.md) | verified | high | 2026-11-09 |
| [未文档化 win32u 剪贴板读取：NtUserGetClipboardData 取句柄 + NtUserCreateLocalMemHandle 复制 UNICODETEXT](code-analysis-reverse-windows-ntuser-getclipboarddata-localmemhandle-read.md) | verified | high | 2026-11-07 |
| [未知进程外 DCOM 对象接口逆向：OleViewDotNet 从 LocalServices 定位 COM 类（CLSID）→ Marshal ViewProperties 取 PID/IPID → 进程 IPID 视图读 VTable → WinDBG dqs 列方法 + View Proxy Definition 反编译 NDR 代理还原签名/结构](code-analysis-reverse-windows-oleviewdotnet-out-of-process-dcom-ipid-vtable-ndr-proxy-reverse.md) | verified | high | 2026-12-20 |
| [本地 UI 功能 call 定位：窗口对象坐标搜索与访问断点](code-analysis-reverse-windows-game-call-window-object-access.md) | verified | high | 2026-11-05 |
| [枚举 CmpCallback 回调链表取出 Cookie 并 CmUnRegisterCallback 摘除注册表保护](code-analysis-reverse-windows-cm-callback-list-enum-unregister.md) | verified | medium | 2026-11-08 |
| [样本通过 %COMSPEC% 的 cmd /c del 自删除：GetModuleFileNameW 取自身路径 → GetEnvironmentVariableW(COMSPEC) → 拼接 "/c del <自身> > nul" → ShellExecuteExW 隐藏拉起 cmd](code-analysis-reverse-windows-comspec-shell-executeex-self-delete.md) | verified | high | 2026-12-21 |
| [注册内核回调被 0xc0000022 拒绝：置 LDR_DATA_TABLE_ENTRY->Flags |= 0x20（LDRP_IMAGE_INTEGRITY_FORCED）让 MmVerifyCallbackFunction 通过](code-analysis-reverse-windows-kernel-callback-register-ldr-image-integrity-forced.md) | verified | medium | 2026-11-08 |
| [游戏人物属性定位：沿已知血量指针链遍历相邻偏移找最大蓝/最大血/人物 ID](code-analysis-reverse-windows-game-character-attr-adjacent-enumeration.md) | verified | medium | 2026-11-05 |
| [游戏代码段 CRC32 自校验的定位与绕过：CE「找出是什么访问了这个地址」抓 CRC 读指令→栈回溯到 Calc_Crc32 调用与比较→jmp/NOP/改 cmp ecx,ecx 或 5 字节 jmp hook 替换检测 Call](code-analysis-reverse-windows-game-crc-code-section-selfcheck-bypass.md) | verified | medium | 2026-12-15 |
| [游戏发包架构判定：send 调用栈区分单线程/双线程队列并过滤心跳包](code-analysis-reverse-windows-game-send-architecture-heartbeat.md) | verified | high | 2026-11-05 |
| [游戏对象方法 call 定位：虚表访问断点与槽位分析](code-analysis-reverse-windows-game-call-vtable-access.md) | verified | high | 2026-11-05 |
| [游戏封包链路重建与代码注入：send1→加密 call→send2 顺序判定与参数复原](code-analysis-reverse-windows-game-packet-pipeline-code-injection.md) | verified | high | 2026-11-05 |
| [游戏布尔状态数据定位：0/1 值搜索、候选筛选与访问断点回溯指针链](code-analysis-reverse-windows-game-state-boolean-pointer-chain.md) | verified | high | 2026-11-05 |
| [用户态 Rootkit 进程隐藏：hook ntdll!ZwQuerySystemInformation 后从 SYSTEM_PROCESS_INFORMATION 链表摘除目标进程节点](code-analysis-reverse-windows-zwquerysysteminformation-process-hide.md) | verified | high | 2026-11-14 |
| [白加黑合法 DLL 篡改定位：节区对比 + BinDiff 相似度 + IDA 差异找插入代码](code-analysis-reverse-windows-legit-dll-modification-bindiff.md) | verified | medium | 2026-11-07 |
| [白加黑安装包：伪装 Setup Factory 安装程序落地私有 DLL，借宿主 EXE 加载后经混淆导出函数 XOR 解密同目录数据并在内存执行第二段](code-analysis-reverse-windows-whiteblack-dll-export-obfuscation-xor-inmemory-payload.md) | verified | medium | 2026-11-09 |
| [硬盘卷序列号做 srand 种子生成随机文件名：GetVolumeInformationA 取卷序列号 + srand/rand()%26 拼 6 字符名 + 点 + 3 字符扩展名，用于保存 CC 配置并篡改文件时间](code-analysis-reverse-windows-volume-serial-srand-random-filename.md) | verified | high | 2026-12-22 |
| [硬编码注册序列号定位：GetWindowTextA/lstrcmpA 断点直接在比较参数中读取明文 Serial](code-analysis-reverse-windows-hardcoded-serial-lstrcmp-api-breakpoint.md) | verified | high | 2026-11-09 |
| [签名 EXE 不改、运行时下载被篡改的第三方 DLL：劫持 curl_easy_init 导出作为 loader 入口](code-analysis-reverse-windows-signed-exe-runtime-download-tampered-dll-export-hijack.md) | verified | medium | 2026-11-11 |
| [给已有 EXE 加功能注入：rdata 追加字符串 + 在 .text 尾部造函数跳转桩 + 序言后插入 RIP 相对寻址调用](code-analysis-reverse-windows-pe-exe-add-import-thunk-rdata-string-rip-relative.md) | verified | medium | 2026-11-08 |
| [绝对跳转 inline hook：32 位 mov eax,imm32/jmp eax（7 字节）、64 位 mov r10,imm64/jmp r10（13 字节）避开 E9 rel32 ±2GB 不可达，钩子内先恢复原字节防无限递归](code-analysis-reverse-windows-absolute-jump-inline-hook-detour.md) | verified | high | 2026-11-08 |
| [网络游戏功能 call 定位：send 断点与调用栈回溯](code-analysis-reverse-windows-game-call-send-backtrace.md) | verified | high | 2026-11-05 |
| [脱壳样本 AES 配置静态提取：capa 定位 AES 调用链、交叉引用回溯静态密钥并用 CyberChef 解密](code-analysis-reverse-windows-aes-config-capa-xref-key-cyberchef.md) | verified | medium | 2026-11-07 |
| [自动寻路 call 定位：目标坐标写入断点与参数回溯](code-analysis-reverse-windows-game-call-coordinate-write.md) | verified | high | 2026-11-05 |
| [自定义 key 轮换异或字符串解密：0x20 字节 key 每字符轮换（公式一 key[0]^(key[0xD])^(key[0x7])、公式二 key[0xE]^key[0x1F]^key[0x11]^key[0x19]），密文字节 ^(公式一^公式二) 解出 API 名](code-analysis-reverse-windows-custom-key-rotation-xor-string-decrypt.md) | verified | medium | 2026-12-22 |
| [自签根证书入 Root 存储：CertAddCertificateContextToStore 把攻击者 CA 变成 Windows 受信任根，自签载荷显示为有效签名](code-analysis-reverse-windows-self-signed-root-ca-trusted-store.md) | verified | high | 2026-11-09 |
| [蔓灵花 ORPCBackdoor 样本分析：仿 version.dll 导出白加黑 + ts.dat/$cache.dat 标记 + COM 计划任务 + ncacn_ip_tcp:443 的 NdrClientCall2 RPC 远控](code-analysis-reverse-windows-bitter-orpcbackdoor-rpc-backdoor-analysis.md) | verified | high | 2026-11-11 |
| [蠕虫双层自更新分发：可出网主机从公网拉新归档并用内嵌 mongoose 起局域网 HTTP 服务，主控每次删旧模块后重下实现自愈](code-analysis-reverse-windows-worm-dual-self-update-c2-lan-http-server.md) | verified | high | 2026-12-21 |
| [资源节藏内嵌 PE：Restorator 查 BIN 资源 MZ 头与 DOS stub，导出后用 StudyPE 继续分析 dropper 二阶段](code-analysis-reverse-windows-resource-section-embedded-pe-restorator.md) | verified | high | 2026-11-13 |
| [运行中可执行文件自删除：SetFileInformationByHandle 把自身重命名为 :wtfbbq 备用数据流，再 FileDispositionInfo 删除原路径](code-analysis-reverse-windows-self-delete-ads-wtfbbq.md) | verified | high | 2026-11-09 |
| [运行时自修复 syscall stub：扫描自身内存把 6B 00 00 73 6B 00 00 74 占位字节替换为 syscall;ret](code-analysis-reverse-windows-runtime-syscall-stub-self-patch.md) | verified | high | 2026-11-06 |
| [遍历 fltmgr!_FLT_FILTER.ConnectionList 枚举 MiniFilter CommunicationPort：回调、Cookie、对象名与安全描述符](code-analysis-reverse-windows-minifilter-communication-port-enum.md) | verified | high | 2026-11-09 |
| [遍历 Windows 执行体回调对象：ExpCallbackListHead、CALLBACK_OBJECT/CALLBACK_REGISTRATION 与分版本 PushLock](code-analysis-reverse-windows-ex-callback-object-enum.md) | verified | high | 2026-11-09 |
| [钩取 kernel32!CreateProcessA/W 实现新进程自动注入：进程创建后立即对 hProcess 注入 DLL，使钩子/DLL 随进程树传播](code-analysis-reverse-windows-createprocess-hook-child-process-injection.md) | verified | high | 2026-11-14 |
| [银狐 AutoIt FileInstall 落盘：webprocess.exe 侧加载 libcef.dll → 硬编码数据解密 → 内存映射调 JeffcEn](code-analysis-reverse-windows-silverfox-autoit-fileinstall-libcef-webprocess-sideload.md) | verified | medium | 2026-11-09 |
| [银狐 edge.xml 加载器逆向：MZ 签名被破坏的 PE 伪装 xml，参数触发生成 CreateThread 线程并读取 edge.jpg shellcode 内存执行](code-analysis-reverse-windows-silverfox-edge-xml-loader-mz-strip-jpg-shellcode.md) | verified | medium | 2026-11-13 |
| [银狐 mainframe.dll 侧加载：hpock.png 周期 XOR 解密 → NtProtectVirtualMemory 执行 Shellcode → RtlDecompressBuffer 展开载荷](code-analysis-reverse-windows-silverfox-mainframe-dll-hpock-png-xor-shellcode.md) | verified | medium | 2026-11-09 |
| [银狐 MSI 伪装 Chrome 安装包多级 Loader：Rust 加载器查表解 URL 下载 XOR 壳码 → 腾讯 COS 拉载荷 → Defender 排除 + 便携 Python 计划任务 → code.py 内存执行 PE](silverfox-msi-rust-loader-python-task-chain.md) | verified | medium | 2026-12-09 |
| [银狐 nvgpu/nvml 投递链：TLS 回调前置释放器 + 内存特征扫描 + 动态 XOR 解密 + 手工解析 kernel32 导出表释放白加黑文件](code-analysis-reverse-windows-silverfox-tls-loader-nvgpu-nvml-chain.md) | verified | medium | 2026-11-06 |
| [银狐 UPX 下载器：URLDownloadToFileW 拉取伪装 txt → SysWOW64 落盘执行 → 二次 UPX → 内存解密 Gh0st Server.dll](code-analysis-reverse-windows-silverfox-upx-http-txt-downloader-gh0st-memory.md) | verified | medium | 2026-11-09 |
| [银狐多语言脚本攻击链：BAT 生成 WSF + cscript 改名 js.exe 拉起 jsjiami 混淆 JS 多级解密 → AutoIt 口令 ZIP 解出便携 Python → qd.jpg 经 ctypes 内存执行 codemark ShellCode](code-analysis-reverse-windows-silverfox-bat-js-autoit-python-shellcode-chain.md) | verified | medium | 2026-12-09 |
| [银狐样本 CEF Helper 白加黑：512MB 文件膨胀、导出表伪造与 TLS/CFF 反分析](code-analysis-reverse-windows-silverfox-cef-helper-dll-sideload-inflation.md) | verified | medium | 2026-11-06 |
| [银狐样本配置还原：反转管道串 + denglupeizhi 标记 + IpDates_info 注册表](code-analysis-reverse-windows-silverfox-reversed-config-ipdates-info.md) | verified | medium | 2026-11-06 |
| [银狐母体 C2 取址链：URL 字母位移 -11 还原 OSS 地址 + WinInet 下载 + 4 字节滚动密钥解密](code-analysis-reverse-windows-silverfox-caesar-shift-oss-wininet-rolling-xor.md) | verified | high | 2026-11-08 |
| [键盘过滤驱动加密存储扫描码的还原：IRP_MJ_READ 存储循环的链式异或逆推](code-analysis-reverse-windows-kbd-filter-driver-scancode-chain-xor-recover.md) | verified | high | 2026-12-14 |
| [非 PEB 获取 ntdll/kernel32 基址：线程启动栈回溯定位 RtlUserThreadStart/BaseThreadInitThunk 返回地址，按页回扫 MZ/PE 头推导模块基址](code-analysis-reverse-windows-non-peb-stack-retaddr-module-base.md) | verified | high | 2026-11-08 |
| [驱动 IOCTL 取受保护输出：伪造 OS 版本/CPU 指纹与绕过内核反调试后直接调用设备接口](code-analysis-reverse-windows-driver-ioctl-env-fingerprint-spoof-flag.md) | verified | medium | 2026-12-14 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
