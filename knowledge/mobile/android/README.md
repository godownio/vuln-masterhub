# Android

## 这层是什么

Android 应用与逆向：APK/DEX/SO、加固、Hook、动态分析与漏洞。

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
| [.init_array 阶段反 Frida 的时序绕过：hook linker64 的 soinfo::call_constructors，在检测库构造函数执行前完成检测线程替换](mobile-android-linker-call-constructors-init-array-injection-bypass.md) | verified | high | 2026-12-13 |
| [360 加固 APK 脱壳：PKID 查壳 + FunDex/LSPosed dump（frida-dexdump 被检测时的替代）](mobile-android-360-hardening-fundex-lsposed-dump.md) | verified | high | 2026-11-06 |
| [AhMyth Android RAT 样本静态剖析：ahmyth.mine.king.ahmyth 包结构、IOSocket 设备信息外链与七类 Manager 指令映射](mobile-android-ahmyth-rat-static-command-map.md) | verified | high | 2026-11-09 |
| [Android .so 原生签名校验绕过：Keypatch 把 jnz 改 jz（或 hex 改机器码）重打包过签，IDA 远程 attach 在断点把 ZF 置 1 动态过签](mobile-android-so-native-signature-check-keypatch-jnz-jz-dynamic-zf-bypass.md) | verified | high | 2026-12-16 |
| [Android .so 反调试三件套定位与绕过：.init_array/JNI_OnLoad 里的 IDA 端口 23946、TracerPid 与 *_server 进程扫描，改端口 + Keypatch jz→jnz](mobile-android-so-antidebug-port-tracerpid-process-keypatch-bypass.md) | verified | high | 2026-12-16 |
| [Android 16 证书信任绕过：AlwaysTrustUserCerts 模块 + 重启生效](mobile-android-android16-certificate-trust-alwaystrustusercerts.md) | verified | high | 2026-11-06 |
| [Android 64 位 zygote 启动期 boot.oat 注入：把 /data/dalvik-cache/arm64/system@framework@boot.oat 换成恶意 ELF（__attribute__((constructor))），boot.art/boot.vdex 改为指向 /system 原件的符号链接绕过一致性检查，zygote 启动 dlopen 即执行](mobile-android-zygote-boot-oat-dalvik-cache-injection.md) | verified | high | 2026-12-20 |
| [Android 7+ 手工把 Burp CA 注入系统证书目录：openssl subject_hash_old 命名 + adb push cacerts](mobile-android-system-cacerts-openssl-subject-hash-push.md) | verified | high | 2026-11-12 |
| [Android allowBackup=true + adb backup/restore：导出应用数据并恢复登录态](mobile-android-allowbackup-adb-backup-restore-account-takeover.md) | verified | high | 2026-11-06 |
| [Android API sign 逆向：SHA-256 hex 重排 + AES-CBC 生成请求头签名](mobile-android-aes-cbc-sign-header-hash-rotate.md) | verified | high | 2026-11-06 |
| [Android APK 内 so/dex CRC 自校验的边界：参考值取自 APK 自身，重打包后两侧同步更新导致校验失效](mobile-android-apk-so-dex-crc-selfcheck-repack-bypass.md) | verified | medium | 2026-12-14 |
| [Android APK 字符串异或混淆批量还原：JADX 反编译 + 同构解密脚本正则替换](mobile-android-apk-xor-string-batch-deobfuscation.md) | verified | high | 2026-11-05 |
| [Android APK 手工植入 Meterpreter：apktool 反汇编宿主与 msf payload → 复制 smali → 入口 Activity onCreate 插 invoke-static Payload;->start → 合并 Manifest 权限 → apktool b 重打包 → keytool/jarsigner 重签](mobile-android-apk-manual-meterpreter-smali-inject-oncreate-repack.md) | verified | high | 2026-12-20 |
| [Android APK 源码级免杀：自建工程重实现 meterpreter loader、改写启动与代码风格并裁剪 Manifest 元数据绕过静态查杀](mobile-android-apk-source-level-av-evasion-meterpreter-loader.md) | verified | medium | 2026-11-13 |
| [Android APK 请求协议逆向：硬编码 AES/CBC/PKCS5 密钥 + 随机 16 字节 IV 前置密文再 Base64（表单 d 参数），还原 buildPayload 后重写客户端发加密 JSON 直连后端接口](mobile-android-apk-aes-cbc-random-iv-prepend-request-protocol-replay.md) | verified | medium | 2026-12-16 |
| [Android APK 静态定位链路：Manifest launcher 入口 → onCreate → setContentView 资源 ID → 布局 onClick → 事件常量逆运算](mobile-android-apk-static-entry-layout-resource-locate.md) | verified | high | 2026-11-08 |
| [Android App SharedPreferences 明文存储敏感信息：drozer 定位 /data/data 数据目录 + adb pull 拖库读 shared_prefs XML](mobile-android-sharedprefs-plaintext-pii-drozer-adb-pull.md) | verified | medium | 2026-12-17 |
| [Android APP 代理/VPN 检测对抗：Proxy.NO_PROXY 用 VPN 模式代理，tun0/ppp0 检测用 iptables 透明转发](mobile-android-app-proxy-vpn-detection-bypass-transparent-proxy.md) | verified | high | 2026-11-15 |
| [Android APP 反检测环境：Shamiko/HideMyApplist/PlayIntegrityFork 与 iptables 透明代理绕过](mobile-android-anti-detection-root-emulator-proxy.md) | verified | high | 2026-11-05 |
| [Android APP 防重放报文透明化改包：Java 层 hook 逆向 AES 体加密与 HMAC(body+timestamp+nonce) 签名，每次改包重生成 nonce/时间戳并重签后再加密](mobile-android-encrypted-body-sign-nonce-timestamp-replay-bypass.md) | verified | high | 2026-12-13 |
| [Android ARM32 Inline Hook 实现：shellcode 桩保存/恢复寄存器（含 CPSR）+ 原指令函数回跳 + LDR PC,[PC,#-4] 8 字节覆盖，回调改 r0 立刻过关](mobile-android-arm32-inline-hook-shellcode-stub-register-modify.md) | verified | high | 2026-12-15 |
| [Android C2 模块化下发：登录响应 JSON 给 libpath/class/method/parameters，DexClassLoader 动态加载 SDK 模块并反射调用，exp 控制刷新间隔](mobile-android-c2-sdk-module-dexclassloader-reflection-invoke.md) | verified | high | 2026-12-19 |
| [Android Content Provider projection/selection SQL 注入：Drozer 扫描后用 SQLITE_MASTER 枚举表并读取数据库](mobile-android-content-provider-projection-sql-injection-sqlite-master.md) | verified | high | 2026-11-08 |
| [Android Content Provider 目录遍历：FileBackupProvider 任意文件读取与私有数据库下载](mobile-android-content-provider-path-traversal-file-read-db-download.md) | verified | medium | 2026-11-08 |
| [Android ContentProvider openFile 符号链接 TOCTOU：canonical 校验通过后 ParcelFileDescriptor.open 按未规范化路径打开，%2F 绕过 getLastPathSegment 读私有文件](mobile-android-contentprovider-openfile-symlink-toctou-canonical-bypass.md) | verified | medium | 2026-11-14 |
| [Android crackme 同形字符方法名陷阱：Java 视图的 getKey（U+212A）与诱饵 getKey 视觉相同，实为父类继承的真方法，需看 smali invoke 描述符](mobile-android-jadx-smali-homoglyph-method-name-decoy.md) | verified | medium | 2026-12-15 |
| [Android deeplink 拉起 H5 且 Cookie 同步不校验 HTTPS：恶意 Wi-Fi DNS 劫持窃取全域名 Cookie](mobile-android-deeplink-http-cookie-sync-dns-hijack-cookie-theft.md) | verified | high | 2026-11-18 |
| [Android Intent Scheme URL：网页经浏览器 intent: 链接构造任意 Intent 调起 App（action/data/type 语法）](mobile-android-intent-scheme-url-browser-bridge.md) | verified | medium | 2026-12-20 |
| [Android Java 层 socket hook 点：Frida hook socketWrite0/socketRead0 与 libcore.io.Linux.sendtoBytes/recvfromBytes 抓取 TCP/UDP 数据并打印 Java 栈](mobile-android-java-layer-socket-jni-hook-traffic-capture.md) | verified | high | 2026-12-13 |
| [Android JNI native 校验链模拟执行：ARM64 机器码常量提取 + Unicorn hook 调用](mobile-android-jni-native-unicorn-emulation-constant-extraction.md) | verified | high | 2026-11-06 |
| [Android JNI 多层自定义加密逆向：运行时提取 XXTEA key + Block-TEA 变体 + AES S-box 8 轮白化](mobile-android-jni-xxtea-blocktea-aes-sbox-multilayer.md) | verified | medium | 2026-11-07 |
| [Android libnesec.so Frida 反调试定位与线程替换绕过：dlopen/路径监控 + pthread_create 精准替换第一条线程](mobile-android-native-frida-antidebug-thread-bypass.md) | verified | high | 2026-11-08 |
| [Android Man-in-the-Disk：外部存储不受沙箱保护且被应用当作下载/更新数据的中转站，低权限恶意应用监控并覆写其中的运行时数据或升级代码 → 崩溃/代码注入/替换升级包安装任意应用](mobile-android-man-in-the-disk-external-storage-shared-tamper-code-injection.md) | verified | high | 2026-12-20 |
| [Android mTLS BKS 客户端证书抓包：Hook KeyStore.load 导出密码与真实密钥流十六进制，BKS 转 PKCS#12 导入 Burp](mobile-android-mtls-bks-keystore-load-hex-dump-keystore-explorer.md) | verified | high | 2026-11-13 |
| [Android mTLS 双向认证抓包：r0capture 从应用层导出客户端 p12 并导入 Burp/Reqable](mobile-android-mtls-r0capture-client-cert-export.md) | verified | high | 2026-11-06 |
| [Android mTLS 静态客户端证书提取：APK assets 内置 p12 + 逆向 native getStorePassword 取口令导入代理](mobile-android-mtls-assets-p12-native-password-extract.md) | verified | high | 2026-12-14 |
| [Android native .so 字符串异或加密批量还原：BinaryNinja 枚举解密函数引用 + Unicorn 模拟执行并回写明文](mobile-android-native-xor-string-unicorn-emulation-bn-patch.md) | verified | high | 2026-12-11 |
| [Android native 反调试执行计数自校验：各反调试例程累加全局计数，业务校验要求计数达标，patch 反调试时必须同步伪造计数](mobile-android-native-antidebug-counter-selfcheck-patch.md) | verified | high | 2026-12-14 |
| [Android native 基于返回地址的间接跳转还原：BinaryNinja 定位跳板 + Unicorn 模拟计算目标并 patch 为相对 b](mobile-android-native-return-indirect-jump-unicorn-patch.md) | verified | high | 2026-12-11 |
| [Android Native 手动栈回溯：__builtin_frame_address 沿 FP 链遍历 + dladdr 符号化，及 ART/JNI 帧 FP/LR 对位于 SP+0x20 与 -fomit-frame-pointer 断链](mobile-android-native-fp-chain-manual-backtrace-dladdr.md) | verified | high | 2026-11-13 |
| [Android OkHttp 自定义请求头定位：hook addHeader 堆栈 + native calSign 的路径/时间戳/JSON/key 拼接 MD5](mobile-android-okhttp-addheader-stack-native-sign-locate.md) | verified | high | 2026-11-06 |
| [Android Parcelable 读写类型不匹配（writeLong 写 / readInt 读）：Bundle 二次序列化产生 4 字节错位，2017-2018 年一批系统框架提权 CVE 的共同根因](mobile-android-parcelable-read-write-mismatch-bundle-shift.md) | verified | high | 2026-12-21 |
| [Android ptrace 远程函数调用注入 SO：ptrace_call 劫持 PC 远程执行 mmap/dlopen/dlsym 并调入口函数（无 shellcode，LR=0 捕获返回）](mobile-android-ptrace-remotecall-dlopen-dlsym-inject-so.md) | verified | high | 2026-12-15 |
| [Android sign 参数定位：jadx 交叉引用失效时改搜参数键 sign_method，复现 MD5(固定盐+request_data+长度) 重签](mobile-android-sign-method-key-literal-md5-salt-data-length.md) | verified | high | 2026-11-14 |
| [Android SO 壳 JNI_OnLoad 自解密分析：init_array 内按页回扫 ELF magic 定位模块基址 + 解析程序头 mprotect 后流密码逐字节解密 + cacheflush](mobile-android-so-shell-init-array-jni-onload-decrypt.md) | verified | medium | 2026-12-15 |
| [Android SO 壳反 IDA 节头破坏的修复：抹空/非法 section header 让 IDA 报错回退程序头，用 FixElfSection 恢复节头或把 .dynsym s_size 置 0](mobile-android-elf-anti-ida-section-header-repair.md) | verified | high | 2026-12-15 |
| [Android SO 壳尾部附加段解密分析：0x58 字节配置 + 24 字节段表驱动 raw deflate(inflateInit2 -15) 分块解密、固定地址 mmap 恢复与 cacheflush](mobile-android-so-shell-tail-config-inflate-block-decrypt.md) | verified | medium | 2026-12-15 |
| [Android SO 自定义节取反加密加固：__attribute__((section(".mytext"))) 放核心代码，长度/页数藏 e_entry(>>16)、节偏移藏 e_shoff 让 IDA 报错回退，constructor 在 .init_array 用 /proc/self/maps 取基址 + mprotect 逐字节取反解密](mobile-android-so-section-encrypt-hardening-init-array-constructor-mprotect-decrypt.md) | verified | high | 2026-12-15 |
| [Android SSL Pinning 绕过：系统证书迁移 + TrustMe/objection/自定义 Frida 脚本](mobile-android-ssl-pinning-bypass-cert-frida.md) | verified | high | 2026-11-05 |
| [Android SyncAdapter 拉活：exported SyncService 绑定 android.content.SyncAdapter + ContentResolver.addPeriodicSync，C2 下发 sync 间隔（如 180s）让被强停的应用 3 分钟内重启](mobile-android-syncadapter-periodic-sync-force-stop-revive.md) | verified | medium | 2026-12-19 |
| [Android vold PrivateVolume 密钥预置：把 dm-crypt 密钥放进 /data/misc/vold/expand_{partGuid}.key，再提供 GPT 分区类型 kGptAndroidExpand(193D1EA4-B3CA-11E4-B075-10604B889DCF) 的第二块 USB 存储，vold 解密挂载攻击者自控 ext4，获得任意 DAC 权限与 SELinux 标签的可执行文件](mobile-android-privatevolume-dmcrypt-key-prepopulate-ext4.md) | verified | high | 2026-12-20 |
| [Android vold 的 blkid 输出解析注入（CVE-2018-9445）：blkid 不转义 LABEL，vold 只取首次出现的 UUID="，分区标签写成 UUID="../## 即可让 PublicVolume 挂载路径 /mnt/media_rw/<UUID> 目录穿越到 /mnt/##（FAT 11 字节标签不够时用变色龙 USB gadget 绕过）](mobile-android-vold-blkid-label-uuid-mount-path-traversal-cve-2018-9445.md) | verified | high | 2026-12-20 |
| [Android WebView addJavascriptInterface 反射 Runtime.exec：远程页面遍历 window 找到 Java 映射对象执行命令，及 searchBoxJavaBridge_/accessibility 默认桥 CVE](mobile-android-webview-addjavascriptinterface-reflection-runtime-exec.md) | verified | high | 2026-11-15 |
| [Android WebView JSBridge 任意页面凭证窃取：exported ProxyActivity 路由 + 无域名校验 WebView + 全局 handler 注册表](mobile-android-webview-jsbridge-arbitrary-origin-credential-theft.md) | verified | high | 2026-11-06 |
| [Android WebView 开启 file 协议通用访问：恶意 file:// 页面跨域读取私有目录与本地文件](mobile-android-webview-file-universal-access-local-read.md) | verified | medium | 2026-11-06 |
| [Android Zygote ptrace 注入：ARM32 shellcode dlopen SO，fork 后全应用继承](mobile-android-zygote-ptrace-dlopen-injection.md) | verified | high | 2026-11-06 |
| [Android 二代壳静态脱壳：从 libshell.so 按偏移 carve 内嵌 ELF，恢复 JNI setData/ihk/test 实现](mobile-android-shell-so-embedded-elf-carve-extract-dat.md) | verified | medium | 2026-11-07 |
| [Android 供应链妥协：低价机固件 /system/priv-app 预装合法应用被注入恶意模块（SoundRecorder.apk + com.android.prize），以系统权限 BOOT_COMPLETED 自启、收集设备与位置信息、隐藏收发短信并接受 HTTP C2 指令](mobile-android-preinstalled-priv-app-supply-chain-trojan-soundrecorder-prize.md) | verified | medium | 2026-12-20 |
| [Android 免费影视应用借 bandwidth monetizer SDK 将设备变为住宅代理节点](mobile-android-bandwidth-monetizer-sdk-residential-proxy.md) | verified | high | 2026-11-05 |
| [Android 内核源码级反调试绕过：改 fs/proc/array.c 的 task_state_array（T/t→S）与 TracerPid=0、fs/proc/base.c 的 proc_pid_wchan（symname 含 trace 返回 sys_epoll_wait），重编内核重打 boot.img 刷入](mobile-android-kernel-source-tracerpid-state-wchan-antidebug-bypass.md) | verified | medium | 2026-12-16 |
| [Android 加固 APK 查壳与脱壳：APKiD 识别 + frida-dexdump 内存 dump + jadx/apktool 审计](mobile-android-packer-apkid-frida-dexdump-jadx.md) | verified | high | 2026-11-05 |
| [Android 加密 so 运行时解密/dlopen：从 /data/data 提取解密后的 .so 逆向 TEA 校验](mobile-android-encrypted-so-runtime-dlopen-extraction.md) | verified | high | 2026-11-06 |
| [Android 加密参数由 JNI 函数生成时用 Frida hook 取密钥材料与预计算字符映射，跳过 so 静态逆向](mobile-android-frida-hook-native-key-material-precomputed-mapping.md) | verified | high | 2026-11-08 |
| [Android 即时通讯聊天库解密：密钥为 MD5(IMEI+uin) 前 7 位小写 hex，IMEI/uin 取自应用 shared_prefs（免 READ_PHONE_STATE、免双卡混淆），数据库从厂商备份 file_index/8192 字节 BLOB 分块按 data_index 重组](mobile-android-chat-db-md5-imei-uin-reassemble-decrypt.md) | verified | medium | 2026-12-21 |
| [Android 后门激活门控：通话记录累计时长与已安装应用 firstInstallTime 去重天数分别同 C2 下发阈值比较，任一达标才置位 pf_ky_ulk_tms 激活后门](mobile-android-backdoor-real-user-gate-call-duration-install-time-days.md) | verified | medium | 2026-12-20 |
| [Android 国密流量解密：patch so 将 SM2 包裹的 SM4 随机 key 固定为 32 个 A 后 ECB 解密](mobile-android-sm2-sm4-sm3-native-key-patch-fixed-traffic-decrypt.md) | verified | high | 2026-11-12 |
| [Android 多关卡校验逆向：Frida dump 8 关 target + 逐关自定义变换/流水线逆运算](mobile-android-multilevel-checker-frida-transform-chain.md) | verified | high | 2026-11-07 |
| [Android 子进程 ptrace 占坑反 Frida：spawn 模式先注入再 %resume 绕过](mobile-android-frida-ptrace-slot-antidebug-spawn-resume.md) | verified | high | 2026-11-12 |
| [Android 导出 Activity setResult 回传 Intent：FileProvider grantUriPermissions + root-path 借授权读取受害者私有文件](mobile-android-exported-activity-setresult-fileprovider-grant-uri-private-file-read.md) | verified | high | 2026-11-14 |
| [Android 导出 Activity 调用方校验绕过：getCallingPackage 对 startActivity 返回 null，Intent.EXTRA_REFERRER/EXTRA_REFERRER_NAME/onProvideReferrer 可伪造 getReferrer，反射 mReferrer 亦源自调用者上报的 getBasePackageName](mobile-android-exported-activity-referrer-caller-verification-bypass.md) | verified | high | 2026-12-21 |
| [Android 导出 WVWebViewActivity + assistant:// 自定义 scheme（host h5_web_view，direct_address=url）：WebView 开 JS/file 访问与 setAllowUniversalAccessFromFileURLs(true) → 先加载 http 页下载恶意 html，再 load file:// 窃取私有目录身份信息](mobile-android-exported-wvwebviewactivity-custom-scheme-universal-access-file-url-private-dir-leak.md) | verified | medium | 2026-12-20 |
| [Android 导出深链 Activity 加载任意 URL：homeassistant://navigate 进入 WebView，externalApp.getExternalAuth 的 callback 被拼进 evaluateJavascript 窃取令牌](mobile-android-exported-deeplink-webview-externalauth-callback-xss.md) | verified | high | 2026-11-11 |
| [Android 嵌套 WASM 校验逆向链：JNI 假 check_key 迷惑、隐藏 WebView 加载 JNI 本地 socket 返回的 XOR 加密 HTML（内嵌 WebAssembly），抽 wasm 经 wasm2c/IDA 定位 set_input_flag→4 字节组 XOR 一重加密→32 元线性方程组 z3 求解](mobile-android-apk-hidden-webview-jni-local-http-wasm-linear-equation-z3.md) | verified | medium | 2026-12-15 |
| [Android 应用 Runtime.exec 拼接 wget 与用户可控 URL：空格参数注入 --post-file 外带应用私有目录文件](mobile-android-runtime-exec-wget-url-argument-injection-post-file-exfil.md) | verified | medium | 2026-12-14 |
| [Android 应用 SQLCipher 数据库静态密钥还原：逆向 keyBase（MD5 前 6 位）解密应用数据库](mobile-android-sqlcipher-static-key-derivation.md) | verified | high | 2026-11-06 |
| [Android 恶意 APK 加密载荷离线提取：assets 密文 + loader（dex / 硬编码密钥的 native 库），zlib+base64 或 AES 解密](mobile-android-apk-assets-encrypted-payload-zlib-aes-extract.md) | verified | medium | 2026-12-20 |
| [Android 恶意 APK 硬编码 AES 配置解密：弱 key=MD5(123456)、IV 取 key 前 16 字节，还原收/发件邮箱与口令](mobile-android-apk-aes-hardcoded-config-mail-decrypt.md) | verified | medium | 2026-12-13 |
| [Android 扫一扫 → WebViewActivity 的 URL 校验用 loadurl.contains("***") 子串判断可绕：让 WebView 加载含白名单子串的攻击者页面，调用 @JavascriptInterface 身份接口远程读账号](mobile-android-webview-javascriptinterface-url-contains-check-scan-identity-leak.md) | verified | medium | 2026-12-20 |
| [Android 接口查询参数时间戳签名逆向与 Burp 扩展自动重算：addSnToParams 添加 appid + t（秒级时间戳）+ sn=MD5(appid+固定盐+t)，Java 扩展在 processHttpMessage 里按 Host 过滤并重写 t/sn，重放不再手算签名](mobile-android-query-sn-md5-timestamp-burp-auto-resign.md) | verified | medium | 2026-12-21 |
| [Android 支付结果客户端校验绕过：jadx 定位 PayTask 返回码 9000 判断，smali 赋值 9000 或反转 if-eqz 免支付购买](mobile-android-payment-result-code-client-check-bypass.md) | verified | high | 2026-11-13 |
| [Android 无障碍模拟点击劫持：用目标 App 的 URI scheme 拉起其导出页面，遍历 AccessibilityNodeInfo 按文案/资源 id 找到关注/点赞控件并 performAction(ACTION_CLICK) 自动操作](mobile-android-accessibility-clickjacking-deeplink-auto-operation.md) | verified | high | 2026-12-21 |
| [Android 无障碍模拟点击驱动手机厂商本地备份：检测 sdcard 未加密备份目录、空闲/传感器规避感知、静默完成备份后从外置存储读取全机数据（Wi-Fi 密码、通讯录、短信、应用数据）](mobile-android-accessibility-simulated-click-local-backup-theft.md) | verified | medium | 2026-12-21 |
| [Android 木马 WebView SP 订阅页响应劫持：拦截运营商/SP 页面资源，old→new 字段替换短信接收号码把扣费收益转向攻击者](mobile-android-webview-sp-billing-response-hijack-old-new.md) | verified | high | 2026-11-21 |
| [Android 木马两阶段投放：服务端代码混淆的 dropper 运行时解密并启动加密 DAT 第二阶段载荷，增加静态查杀与分析难度](mobile-android-obfuscated-dropper-encrypted-dat-second-stage.md) | verified | medium | 2026-12-22 |
| [Android 木马按已安装包名定向投放伪装更新 APK：检测 jp.auone.wallet 后从 C2 下载 /images/au.apk 并弹日文更新框诱导安装](mobile-android-installed-package-check-fake-update-apk-download.md) | verified | high | 2026-12-20 |
| [Android 本地 equals 校验的 smali 改写：把 JNI 校验函数返回值直接 setText 到界面 TextView，让 App 自己显示正确 key](mobile-android-smali-jni-return-display-textview.md) | verified | medium | 2026-12-22 |
| [Android 本地 SQLite 存档篡改：拷出 test.db 改通关奖励与解锁标志后替换回应用目录](mobile-android-sqlite-local-save-file-patch.md) | verified | high | 2026-11-17 |
| [Android 混淆协议字段定位：hook HashMap/JSONObject.put 打印 key 与调用栈，按 signature/header 字段名回溯生产者](mobile-android-collection-put-stack-trace-field-locate.md) | verified | high | 2026-12-11 |
| [Android 点击欺诈：C2 下发伪造 iPhone 机型与 UA 的广告配置，0 宽 0 高透明 WindowManager 窗口藏广告并模拟点击](mobile-android-clickfraud-fake-ios-ua-zero-size-window-ad-click.md) | verified | high | 2026-12-19 |
| [Android 登录 codeSign 签名逆向与 Burp 自动重签：MD5(body+nonce+固定串+timestamp) 支撑账号爆破](mobile-android-login-codesign-md5-burp-auto-resign.md) | verified | high | 2026-11-06 |
| [Android 登录 credential 加密参数复现：jadx 按参数名定位 CipherUtil + Frida 替换 implementation 直接调用原方法生成任意凭证](mobile-android-credential-param-desede-md5-key-frida-reproduce.md) | verified | high | 2026-11-14 |
| [Android 短信木马痕迹清理：监听 SMS_RECEIVED/SMS_SENT 广播后按 content URI 删除 sms/failed、mms/drafts、sms/sent、mms/inbox、sms/outbox 五处短彩信记录，并向硬编码号码列表随机发设备信息短信、经短信接收 RAT 指令](mobile-android-sms-broadcast-delete-five-uri-random-number-deviceinfo-command.md) | verified | medium | 2026-12-20 |
| [Android 系统 WiFi 广播泄漏敏感数据（CVE-2018-9489）：任意应用注册 BroadcastReceiver 免权限拿真实 MAC、SSID/BSSID、本地 IP 与 DNS，绕过 Android 6+ 的 API 限制](mobile-android-wifi-state-broadcast-sensitive-data-leak.md) | verified | high | 2026-12-20 |
| [Android 组件导出：未登录启动 ChangePasswordActivity 用于钓鱼/未授权页面](mobile-android-exported-activity-unauth-changepassword-phishing.md) | verified | high | 2026-11-06 |
| [Android 自定义 TCP 协议加密定位：Burp 抓不到登录包时用热点 + Wireshark 抓 Base64 密文，smali 搜端口号（十进制 8866 / 十六进制 0x22a2）定位 ServerConfig/PushManager.sendMessage → MyTimeUtils.data_encrypt 的 RC4（硬编码 key）+ Base64，写解密工具并用 nc 重放验证](mobile-android-tcp-port-search-rc4-base64-decrypt.md) | verified | high | 2026-12-21 |
| [Android 自定义加固：assets 中 dex 被改 magic（naga→dex\n），运行时修复落盘 .cache 后直接拉取](mobile-android-assets-dex-magic-naga-repatch-cache-dump.md) | verified | high | 2026-11-12 |
| [Android 蓝牙 CVE-2017-0781 堆溢出利用优化：蓝牙适配器名把 payload 注入 bluetooth.default.so 的 btm_cb.acl_db.remote_name，再溢出 list_node_t 走 0x1700 回调（system）反弹 shell](mobile-android-bluetooth-cve-2017-0781-btname-remote-name-heap-overflow-callback-hijack.md) | verified | high | 2026-12-22 |
| [Android 蓝牙 CVE-2017-0785 SDP 栈信息泄露：L2CAP PSM 1 连续回送 continuation state 读回栈内存，用 pthread_start / sdp_conn_timer_timeout 算 libc 与 bluetooth.default.so 基址](mobile-android-bluetooth-cve-2017-0785-sdp-continuation-state-stack-leak-base.md) | verified | medium | 2026-12-22 |
| [Android 设备管理器锁屏勒索样本手动查杀：定位 /data/app 样本并用 jd-gui 从密码生成函数反推解锁密码（序号 + 固定值 8985），设置-安全-设备管理器取消激活（第二重密码）后卸载](mobile-android-lockscreen-ransomware-manual-cleanup-static-password.md) | verified | low | 2026-12-22 |
| [Android 设备管理器锁屏病毒：MyAdmin 在 onEnabled/onPasswordChanged/onDisableRequested 里 resetPassword+lockNow 强制锁屏，BOOT_COMPLETED（priority 2147483647）拉起 Service 加 type=2010 全屏悬浮窗，来电号码与 res/raw 解密值匹配后经 ITelephony 反射挂断解锁](mobile-android-device-admin-lockscreen-overlay-call-unlock.md) | verified | medium | 2026-12-17 |
| [Android 请求/响应 AES 解密：hook CryptoHelper.getKey 固定随机 key + 固定 IV 的 CBC/PKCS7+Base64](mobile-android-aes-random-key-hook-fixed-iv-decrypt.md) | verified | high | 2026-11-06 |
| [Android 请求体 AES/CBC/PKCS5 加密逆向：Hook RequestCrypto 自吐明文与 key，IDA 还原 native 静态注册函数取 release key](mobile-android-okhttp-requestcrypto-aes-cbc-hook-native-static-key-ida.md) | verified | high | 2026-12-12 |
| [Android 请求参数加密逆向：DES/ECB + MD5(str2+salt+时间窗) 密钥 + Base64](mobile-android-param-encryption-des-md5-timewindow.md) | verified | high | 2026-11-06 |
| [Android 请求头 App-Info 协议逆向：Base64 JSON + visitor_sign=MD5("visiter="+Client.p()+"&y-device="+Client.o())，objection 挂方法 dump 返回值](mobile-android-appinfo-header-visitor-sign-objection-method-trace.md) | verified | high | 2026-11-14 |
| [Android 运行时密文提取与多层解密：frida-dexdump 脱壳 + Frida Hook 静态字段 + 复用应用内 RC4/AES](mobile-android-runtime-ciphertext-frida-dexdump-java-char-rc4-aes.md) | verified | high | 2026-11-07 |
| [Android 远程协助 APK 的高权限远控链路识别：无障碍操控 + MediaProjection 录屏 + WebRTC 实时通道](mobile-android-remote-assistance-apk-accessibility-mediaprojection-webrtc.md) | verified | high | 2026-11-05 |
| [Android 远程广告去除：抓包定位广告接口后改 smali URL 常量（同步 .locals）或移除 ACCESS_WIFI_STATE/ACCESS_NETWORK_STATE 权限](mobile-android-ad-url-const-string-permission-removal.md) | verified | high | 2026-11-17 |
| [Android 银行木马应用覆盖钓鱼：监控目标应用启动后瞬间覆盖同色假界面诱导输入银行卡数据，专挑需绑卡的支付/出行/订票类应用](mobile-android-banker-overlay-fake-ui-card-binding-apps.md) | verified | medium | 2026-12-22 |
| [Android 银行木马按指定号码录音：监视全部呼叫，命中预设号码的来电/去电即开始记录会话，通话结束后不久把录音内容回传攻击者](mobile-android-specific-number-call-recording-post-call-exfil.md) | verified | medium | 2026-12-22 |
| [Android 银行木马短信拦截双通道外传：SMS_RECEIVED 广播解析 PDU，C2 下发转发号码用 SmsManager 转发并 JSON POST 回传](mobile-android-sms-received-forward-c2-number-banking-trojan.md) | verified | medium | 2026-11-09 |
| [Android 间谍软件前后摄拍照外传：Camera.getNumberOfCameras + CameraInfo.facing 枚举（0 后置/1 前置），takePicture 回调 onPictureTaken 把 JPEG 存到 files/prefix/<id>-yyyy-MM-dd-hh-mm-ss，再由 HttpURLConnection 手工 multipart（boundary --******）POST /pps.php](mobile-android-spyware-camera-facing-enum-takepicture-onpicturetaken-multipart-pps-upload.md) | verified | medium | 2026-12-20 |
| [Android 间谍软件应用内伪造 Facebook/Google 登录页：输入凭据先存 login/password 字段，再弹 Failed 提示掩盖](mobile-android-spyware-inapp-fake-facebook-google-login-phishing.md) | verified | high | 2026-12-18 |
| [Android 间谍软件用 Firebase Cloud Messaging 作 C2 指令通道：设备注册带 topic/regId，FCM 推送下发窃密命令并按命令回传](mobile-android-spyware-fcm-topic-c2-command-channel.md) | verified | medium | 2026-12-18 |
| [Android 间谍软件远程 XML 配置驱动窃密：include/exclude 国家过滤、folder_path 目录清单与 upload_server_url 文件外传](mobile-android-spyware-remote-xml-config-file-exfil.md) | verified | high | 2026-12-18 |
| [Android 间谍软件通话录音：MediaRecorder（setAudioSource(1) MIC、setOutputFormat(1)、setAudioEncoder(1)）录制到 files/prefix/<id>-<h>-<时间>.db2，通话事件另以 pid+callid POST /outcall3.php 与 /incall3.php](mobile-android-spyware-mediarecorder-call-recording-prefix-db2-post-callid.md) | verified | medium | 2026-12-20 |
| [Android 防录屏绕过：LSPosed DisableFlagSecure 解除 FLAG_SECURE](mobile-android-disable-flag-secure-lsposed-screen-capture.md) | verified | high | 2026-11-06 |
| [Android 风控 /proc/cpuinfo 检测与 Hook 对抗：伪造 CPU 型号/核心数绕过模拟器识别](mobile-android-cpuinfo-emulator-detection-hook-bypass.md) | verified | high | 2026-11-06 |
| [AndroidManifest 二进制 AXML 加固修复：魔改 magic/stylesStart/stringCount 后用 010Editor 模板与 AXMLPrinter2 报错逐字段还原](mobile-android-axml-manifest-hardening-repair.md) | verified | medium | 2026-11-13 |
| [AndroRAT（karma9874）木马取证：伪装 Google Service Framework 的 reverseshell2 样本配置、JobScheduler 持久化与 C2 证据](mobile-android-androrat-karma9874-config-jobscheduler-forensics.md) | verified | medium | 2026-12-10 |
| [Anubis Android 银行木马命令映射：del_sws/Send_GO_SMS/startaccessibility/startrat/startforward 等指令与 /olo/a1.php、/olo/a2.php C2 协议](mobile-android-anubis-banker-command-map.md) | verified | high | 2026-11-13 |
| [AOSP 8 源码级 root 隐藏：su 改名（fs_config/file_contexts 同步）+ 构建指纹 test-keys/userdebug 去除 + adb root 固化](mobile-android-aosp-root-detection-evasion-su-rename-build-fingerprint-adb-root.md) | verified | medium | 2026-11-13 |
| [APatch/KPM SyscallHook：sys_call_table 函数指针替换 + transit 链 before/after 回调](mobile-android-kpm-syscall-function-pointer-hook-transit.md) | verified | high | 2026-11-06 |
| [APatch/KPM 内核 InlineHook：ARM64 trampoline、PC 相对重定位与页表改权限](mobile-android-kpm-inline-hook-arm64-trampoline-relocation.md) | verified | high | 2026-11-06 |
| [APK native eq 登录校验逆向：改版 RC4 子密钥序列 + 魔改 Base64 表比对，动态 dump keystream 后逆解密码并用 AES/CFB 零 IV 解密](mobile-android-apk-native-modified-rc4-custom-base64-eq-reverse.md) | verified | high | 2026-12-17 |
| [APK 伪装 so 藏 dex：protobuf 登录伪造 + LCG XOR/RSA-AES 封装](mobile-android-apk-hidden-dex-protobuf-login-forge.md) | verified | high | 2026-11-06 |
| [APK 改 versionName/versionCode 绕过强制更新：jadx 定位两处版本字段 + apktool 重打包 + keytool/jarsigner/zipalign 重签](mobile-android-apk-version-spoof-bypass-forced-update.md) | verified | high | 2026-11-09 |
| [APK 登录校验诱饵：子类 MainActivity.onCreate 的点击监听器被父类 AppCompiatActivity.onStart 重新 setOnClickListener 覆盖，真实校验藏在拼错类名的父类里](mobile-android-apk-superclass-onstart-override-listener-decoy.md) | verified | high | 2026-12-17 |
| [APK 签名校验逆向：用应用签名 SHA1 作为 XOR key 解密内置密文](mobile-android-apk-signature-sha1-xor-key-decrypt.md) | verified | high | 2026-11-06 |
| [APK 补 android:debuggable="true" 重打包重签 + jadx/JDWP 附加：让依赖调试状态的应用输出隐藏逻辑](mobile-android-apk-debuggable-repack-jadx-attach.md) | verified | high | 2026-11-08 |
| [APK 长按隐藏 Activity + JNI 本地门校验与静态可逆解密](mobile-android-apk-native-gate-hidden-activity-decrypt.md) | verified | high | 2026-11-06 |
| [APK 静态反编译提取硬编码后端域名与管理员 JWT：直接以 Admin 身份调用管理接口](mobile-android-apk-hardcoded-admin-jwt-api-takeover.md) | verified | high | 2026-12-13 |
| [APK 静态多位置排查隐藏数据：Manifest 组件名、resources.arsc 字符串、布局属性、res/raw 与 native so](mobile-android-apk-static-multi-location-hidden-data-hunt.md) | verified | high | 2026-12-13 |
| [APKiD 壳检测机制：is_apk 通用规则 + 壳特征文件 Yara 规则 + zip 成员二次扫描，可自写规则扩充加固识别](mobile-android-apkid-yara-rule-packer-detection-mechanism.md) | verified | high | 2026-11-13 |
| [App _sign 逆向：TreeMap 参数 key+value 字典序拼接 + 固定 KEY_V2 首尾包裹 + MD5 大写](mobile-android-sign-treemap-salts-both-ends-md5-uppercase.md) | verified | high | 2026-11-10 |
| [App udid 逆向：IMEI|nanoTime|deviceId 拼接后 3DES-CBC（JNI 返回固定 key + 固定 IV appapich）Base64](mobile-android-udid-3des-jni-key-hook-fixed-iv.md) | verified | high | 2026-11-10 |
| [APP 内置固定代理的抓包重定向：改 smali 代理 IP/端口常量或 hook System.setProperty 指向抓包机，并 nop isWifiProxy 检测](mobile-android-builtin-proxy-smali-constant-systemproperty-hook-capture.md) | verified | medium | 2026-12-14 |
| [App 内置接口域名失效：Burp Hostname Resolution/本机 hosts 绑定目标 IP 恢复通信抓包](mobile-android-app-stale-api-domain-hosts-rebind-capture.md) | verified | high | 2026-11-20 |
| [App 启动即杀 Frida 的两条绕过：Florida 替换 frida-server，或 dlopen Hook 定位 libmsaoaidsec.so 后删除检测库](mobile-android-frida-detection-florida-dlopen-delete-detector-so.md) | verified | high | 2026-12-12 |
| [APP 强制更新弹窗绕过：jadx 按文案定位 UpdateDialog.show() 并用 Frida 覆盖实现](mobile-android-frida-hook-update-dialog-bypass.md) | verified | high | 2026-11-09 |
| [APP 白盒加密 + 请求体绑定签名：Xposed RPC 复用 APP 自身加解密与签名，双代理接入 Burp 明文改包](mobile-android-xposed-rpc-reuse-app-crypto-signer-burp-plaintext.md) | verified | medium | 2026-12-13 |
| [App 请求 sig 在 native SO 内做 MD5：JEB 追 generatorSig→System.loadLibrary("release_sig")→IDA 搜 JNI 导出 nativeGeneratorSig→GeneratorSIG→MD5_Calculate，动态断点取 R0 明文与返回值密文验证](mobile-android-sign-so-native-md5-calculate-generator-sig-dynamic-break.md) | verified | high | 2026-12-15 |
| [App 请求 sign 逆向：Java 算法自吐定位签名入口 + Hook 重载方法取明文 + IDA 修正 JNIEnv* 分析 so + native offset hook 验证 base64/SHA1 链](mobile-android-sign-java-autodump-jni-env-fix-native-base64-sha1.md) | verified | high | 2026-12-13 |
| [App 请求 token 签名逆向：MD5(account+timestamp+sign) 与时间戳单位坑](mobile-android-token-md5-account-timestamp-sign-reverse.md) | verified | high | 2026-11-06 |
| [APP 请求签名算法定位：全局搜 sign= + Hook SecretKeySpec 构造器识别算法/密钥 + so 内 sign 字符串交叉引用定位 getSignFromJni](mobile-android-sign-secretkeyspec-hook-native-getsignfromjni-locate.md) | verified | high | 2026-11-14 |
| [App 通信加密定位：hook 包名下全部类的方法观察参数/返回值定位加解密与签名函数，再导出到 Burp 透明加解密](mobile-android-package-hook-locate-crypto-burp-transparent.md) | verified | medium | 2026-12-14 |
| [AXML 单字节 fuzz 反编译对抗：改 String Offsets 为越界下标，apktool/jadx 崩在 ArrayIndexOutOfBounds 而 APK 仍可安装运行](mobile-android-axml-byte-fuzz-antidecompile.md) | verified | high | 2026-11-13 |
| [BB/SecShell 加固 APK 脱壳后修复重打包：BlackDex 取真实 dex + NP 修复 + 改回 MyApplication 入口 + 删 appComponentFactory + 去 SecShell 特征重签](mobile-android-blackdex-secshell-unpack-entry-repair-repack.md) | verified | high | 2026-11-12 |
| [Bitter APT Android 远控样本 photos.apk 分析：无图标隐藏、伪装弹框、九类数据收集写入 systemservice 并 POST 上传](mobile-android-bitter-photos-apk-rat-multisource-exfil.md) | verified | high | 2026-11-11 |
| [BLE 智能锁共享次数/时间限制经 MitM 篡改服务端响应绕过：App 无证书固定，共享用户次数用完被服务端拒绝后把返回信息改成任意内容（如提高共享次数）即可继续开锁](mobile-android-ble-lock-share-limit-response-tamper.md) | verified | low | 2026-12-22 |
| [Cherry X（icitic）移动平台加密流量逆向：SecurityParams 解密入口与 SessionManager 随机会话密钥 Hook](mobile-android-cherry-x-securityparams-encryptflag-hook-decrypt.md) | verified | medium | 2026-11-13 |
| [Cocos2d-lua 游戏 APK 脚本 xxtea 还原：从 luac 取 sign、从 so 取 key 解密出硬编码密钥与 HTTP 签名算法](mobile-android-cocos2d-lua-xxtea-http-sign-forge.md) | verified | high | 2026-12-13 |
| [Cocos2d-x 手游 Native 外挂：IDA 定位出牌逻辑后 ptrace 注入 + ARM Inline Hook 改函数参数寄存器生成任意牌面](mobile-android-cocos2dx-ptrace-inline-hook-modify-arg-cheat.md) | verified | high | 2026-12-15 |
| [Conscrypt 客户端私钥内存提取：Hook libconscrypt_jni.so 的 EVP_parse_private_key 与 Java 证书读取，导出 mTLS p12](mobile-android-conscrypt-native-client-key-extract.md) | verified | high | 2026-11-08 |
| [Content Provider SQL 注入修复绕过：setProjectionMap 白名单只作用于 ROOT_DIRECTORY 分支，改用 /file/ URI 路径继续 projection 注入](mobile-android-content-provider-sql-injection-fix-bypass-uri-branch.md) | verified | high | 2026-12-12 |
| [createPackageContext(CONTEXT_INCLUDE_CODE|CONTEXT_IGNORE_SECURITY) 加载同前缀包代码：恶意插件应用以宿主 UID 在宿主进程内执行任意代码](mobile-android-create-package-context-include-code-plugin-execution.md) | verified | high | 2026-12-12 |
| [CVE-2017-0601 Android 蓝牙 OPP 未保护广播 ACCEPT：本地 App 向 BluetoothOppReceiver 发 android.btopp.intent.action.ACCEPT 并枚举 content://com.android.bluetooth.opp/btopp/<id>，把传入文件 USER_CONFIRMATION 改成已确认，无交互强制接收蓝牙文件](mobile-android-bluetooth-opp-accept-broadcast-btopp-uri-brute-force-auto-accept.md) | verified | high | 2026-12-22 |
| [CVE-2017-0639 Android 蓝牙 OPP 信息泄露：显式启动导出的 BluetoothOppLauncherActivity 并传 ACTION_SEND/EXTRA_STREAM 指向 bluetooth 用户私有文件的 file:// URI，targetSdkVersion 降到 23 避开 FileUriExposedException 后把 btopp.db、bt_config.conf 经蓝牙发出](mobile-android-bluetooth-opp-launcher-send-private-file-uri-disclosure.md) | verified | high | 2026-12-22 |
| [CVE-2017-0645 Android 蓝牙 OPP 提权：导出 BluetoothOppLauncherActivity 的 ACTION_OPEN 转发攻击者 URI → 伪造 ContentProvider 给可控 transInfo → openReceivedFile 把 FileProvider URI 读写权限授给任意 mimeType 处理 App，无存储权限即可删改 /sdcard 文件](mobile-android-bluetooth-opp-launcher-action-open-fake-provider-grant-uri-escalation.md) | verified | high | 2026-12-22 |
| [CVE-2018-9411：HIDL hidl_memory 的 64 位 mSize 在 32 位 HAL 服务中传给 mmap 被 size_t 截断——AshmemMapper 只映射低 32 位，DescramblerImpl 却用 (uint64_t)srcMem->getSize() 做范围校验，偏移任意可越界读写约 4GB 窗口](mobile-android-hidl-memory-size-truncation-descrambler-oob-rw.md) | verified | high | 2026-12-20 |
| [DEX 壳拉起原始 Application：反射替换 ActivityThread/LoadedApk 的 mApplication、mInitialApplication、className 与 mProviderMap 后 makeApplication/onCreate](mobile-android-dex-shell-application-replace-activitythread-makeapplication.md) | verified | medium | 2026-12-15 |
| [DEX 结构手工解析：按 header 偏移定位 string/type/proto/field/method 与 class_defs](mobile-android-dex-format-manual-parse.md) | verified | medium | 2026-11-07 |
| [DroidJack/SandroRat Android RAT（net.droidjack.server）静态命令映射：Controller 模块覆盖短信、通讯录、通话记录、WhatsApp 数据库 su 拷贝、应用列表与屏幕开关](mobile-android-droidjack-sandrorat-controller-module-command-map.md) | verified | medium | 2026-11-11 |
| [Ermak（Ermac）Android 银行木马命令分发与能力映射：无障碍操控、录屏 VNC、USSD/短信/电话、凭据与 OTP 窃取](mobile-android-ermak-banking-trojan-command-dispatch-map.md) | verified | medium | 2026-11-09 |
| [Firebase Realtime Database 安全规则配置不当：从 APK 资源提取数据库 URL 后经 REST 接口未授权读取全部数据](mobile-android-firebase-rtdb-insecure-rules-public-read.md) | verified | high | 2026-12-12 |
| [Flutter + flutter_rust_bridge 应用逆向：blutter 恢复 Dart 符号定位入口，对 librust_lib 导出表布断点守 frb_pde_ffi_dispatcher_sync 跟入 Rust 校验逻辑](mobile-android-flutter-rust-bridge-frb-dispatcher-reverse.md) | verified | high | 2026-12-13 |
| [Flutter App 抓包：hook libflutter.so session_verify_cert_chain 绕过证书校验 + blutter/IDA 恢复符号并 hook 自定义 PEM 函数 dump RSA 私钥解 AES 流量](mobile-android-flutter-ssl-unpin-rsa-aes-traffic-decrypt.md) | verified | high | 2026-12-10 |
| [Flutter App 请求 sign 逆向：blutter 恢复 libapp.so 符号 + Frida hook Allocate_MD5SinkStub dump Dart 字符串参数，还原「渠道码+参数 JSON+固定盐」MD5 拼接式](mobile-android-flutter-sign-blutter-md5-sink-hook.md) | verified | high | 2026-12-10 |
| [Flutter ssl_pinning_plugin 证书固定绕过：Frida hook Java 插件 checkConnexion 恒返回 true](mobile-android-flutter-ssl-pinning-plugin-checkconnexion-hook.md) | verified | medium | 2026-12-14 |
| [Frida Hook Kotlin 协程 DelayKt.delay 绕过 96 小时时间锁](mobile-android-frida-kotlin-coroutine-delay-bypass.md) | verified | high | 2026-11-06 |
| [Frida hook 本地密码校验方法：提取用户输入的明文口令](mobile-android-frida-hook-local-password-check-plaintext.md) | verified | medium | 2026-12-10 |
| [Frida hook/主动调用 JNI String 方法必闪退：native NewStringUTF 收到非法 UTF-8 字节触发 abort，hook 入参定位并改用 unidbg/objection 直调取返回值](mobile-android-frida-jni-string-hook-crash-newstringutf-invalid-utf8-unidbg-bypass.md) | verified | high | 2026-12-12 |
| [Frida 直接启动未导出 Activity：加固 APP 隐藏功能与接口发现](mobile-android-frida-jump-internal-activity.md) | verified | high | 2026-11-07 |
| [Frida 绕过 App 强制更新：hook 版本判断接口的实现类 NikeConfigurationDataImpl.isAppVersionLowerThanMin 返回 false](mobile-android-frida-hook-version-check-impl-interface-bypass.md) | verified | high | 2026-12-11 |
| [Frida 还原 APK 本地 HTTP 二阶段校验：精确 URI 与尾部 0x0a](mobile-android-frida-local-http-uri-check-recover.md) | verified | high | 2026-11-06 |
| [Frida 重写会员模型构造函数 $init：伪造 isVip/expireTime 字符串解锁客户端 VIP 状态](mobile-android-frida-vipinfo-constructor-forge-membership.md) | verified | high | 2026-11-08 |
| [HeroRAT Android RAT 样本分析：Xamarin/Mono C# 打包（assemblies 目录 TeleSharp.dll、Mono.Android.dll、android.os.dll，Java 层只是壳），安装后演 "Uninstalling..." 假卸载并用 setComponentEnabledSetting(Disabled, DontKillApp) 移除图标后台驻留，32 项权限声明与 30+ 命令功能面，Yara 以 TeleSharp.dll/Mono.Android.dll 加 get_MyManager、set_ChatId 字节串匹配](mobile-android-herorat-xamarin-mono-fake-uninstall-disable-icon-yara.md) | verified | high | 2026-12-20 |
| [Hook 私有协议开关强制 Android App 从 SPDY 降级到 HTTP，绕过 Charles/Fiddler 抓不到的限制](mobile-android-frida-spdy-switch-disable-force-http-capture.md) | verified | high | 2026-11-08 |
| [HttpCanary 静态注入改 /inner/user/member 响应：is_vip 等字段改 true 解锁客户端会员状态](mobile-android-httpcanary-static-injection-member-response.md) | verified | high | 2026-11-12 |
| [Hybrid APK assets/www H5 资源泄露 AES-CBC 密钥与隐藏 method 接口：篡改 method + org_id 遍历员工 PII](mobile-android-hybrid-apk-assets-www-js-aes-key-method-idor-enumeration.md) | verified | high | 2026-11-11 |
| [IDA 远程调试 Android .so：android_x86_server + adb forward + JEB 启动调试 + attach 进程](mobile-android-ida-remote-debug-so-x86-server.md) | verified | high | 2026-11-08 |
| [init 域 → modprobe 域 → 内核代码执行：domain_trans(init, toolbox_exec, modprobe) 允许执行带标签文件转入 modprobe，modprobe 持 CAP_SYS_MODULE 且 Android 未开 CONFIG_MODULE_SIG，可加载未签名恶意内核模块（CVE-2018-9488 链终点）](mobile-android-init-modprobe-domain-trans-unsigned-kernel-module.md) | verified | high | 2026-12-20 |
| [JNI native 校验定位与逆运算：IDA Exports 找 Java_ 导出函数、提取 strcmp 目标串并按字符交换逆序还原](mobile-android-jni-native-strcmp-target-inverse.md) | verified | high | 2026-11-08 |
| [JNI RegisterNatives 静态定位真实 native 函数：JNI_OnLoad → JNINativeMethod{name,signature,fnPtr}](mobile-android-jni-registernatives-static-real-function-locate.md) | verified | high | 2026-11-08 |
| [Joker 家族 Beauty Wallpaper HD 与其 DEX 衍生物剖析：远程指令驱动 WebView 自动订阅，JavascriptInterface 暴露短信收发删与自定义 HTTP](mobile-android-joker-beauty-wallpaper-dex-webview-sms.md) | verified | high | 2026-11-13 |
| [Joker 家族 Pioneer SMS 样本剖析：midi→png 两阶段 Dex 投放、自定义+DES 双重加密 C2 门控与泰国 AIS 定向订阅/短信窃取](mobile-android-joker-pioneer-sms-two-stage-dex-des-c2-ais-subscription.md) | verified | high | 2026-11-21 |
| [JustTrustMe 失效时用 Frida 重钉：Hook SSLContext.init 替换 TrustManager 信任代理 CA](mobile-android-frida-sslcontext-repinning-custom-ca.md) | verified | high | 2026-12-14 |
| [MCP 辅助 Android App 验签逆向：ida-pro-mcp 还原排序拼接 + hooker 取 AES key + Flask autoDecoder 自动重签](mobile-android-mcp-assisted-sign-reverse-autodecoder.md) | verified | high | 2026-11-06 |
| [MediaCasService 越界读写升级为 ROP：≤2 页共享内存固定落在 linker_alloc 前 0x2000 最高间隙并从相邻 linker 指针泄漏地址；sendEvent→onEvent 同步回调阻塞服务线程、多监听器填充线程栈，读 pthread 元数据与栈上 libc 返回地址，覆盖栈执行 open("/dev/qseecom")+ioctl 访问 TEE](mobile-android-mediacas-linker-gap-thread-stack-hijack-rop-tee.md) | verified | medium | 2026-12-20 |
| [mPaaS RPC 签名抓取：hook RpcSignUtil.signature 打印待签明文，配合 RpcInvoker.a 取 Request-Data 并 Base64 解码](mobile-android-mpaas-rpcsignutil-signature-request-data-hook.md) | verified | medium | 2026-11-12 |
| [MultiDex APK 静态反编译只还原首个 dex：dex2jar ≥2.1 / JEB ≥2.2 自动 merge 全部 dex，旧版手工合并 jar 或 smali 瘦身回编](mobile-android-multidex-merge-dex-static-analysis.md) | verified | medium | 2026-12-22 |
| [Native 层 socket 流量抓取：Frida hook libc.so 的 sendto/recvfrom 并打印 native 调用栈，绕过 Java 层抓包盲区](mobile-android-frida-libc-sendto-recvfrom-native-socket-capture.md) | verified | high | 2026-12-13 |
| [Pixel 8 Android 16 APatch Root：按 Build 取 boot.img 修补、核对 slot 后 fastboot 刷入](mobile-android-pixel-apatch-root-boot-img-slot.md) | verified | high | 2026-11-06 |
| [queryBroadcastReceivers 枚举后逐条显式 sendBroadcast：应用把敏感数据投递给所有匹配 action 的接收器，第三方应用注册同名 action 即可窃取](mobile-android-broadcast-query-receivers-explicit-send-data-leak.md) | verified | medium | 2026-12-12 |
| [React Native App 请求签名逆向：解包 index.android.bundle 定位签名函数、补丁回显中间值并复现 HMAC-SHA256](mobile-android-react-native-bundle-signature-patch-hmac.md) | verified | high | 2026-12-11 |
| [React Native 混合 App 协议 data/key 信封加密：Method Profiling 判定加密层并从 assets JS 提取时间戳派生 AES-ECB 密钥与 RSA 密钥解密流量](mobile-android-react-native-hybrid-aes-ecb-rsa-envelope-key-extract.md) | verified | medium | 2026-12-14 |
| [rootAVD 给 Android Studio 模拟器 ramdisk 打入 Magisk：adb 推送补丁、冷启动授权 shell，并用 AVD 快照持久化 root 环境](mobile-android-rootavd-magisk-avd-snapshot-persist.md) | verified | high | 2026-11-14 |
| [Rotexy 银行木马 bank.html 钓鱼覆盖页：C2 下发 {text} 话术加自带虚拟键盘，并用拦截短信中的银行卡后四位反向校验输入（“请输入尾号为 1234 的银行卡”）直到一致才上传](mobile-android-rotexy-bank-overlay-last4-card-crosscheck.md) | verified | medium | 2026-12-19 |
| [Rotexy 银行木马 C2 下发短信拦截模板 patterns：type=phone/regex/text 匹配规则加 answer/answer_to/answer_text/delete 字段驱动自动回复、转发与删短信，收信即静音熄屏](mobile-android-rotexy-c2-sms-patterns-autoreply-delete.md) | verified | high | 2026-12-19 |
| [Rotexy 银行木马动态 C2 子域名与随机路径：每次请求在 host 前插入 5-7 位随机字母子域标签并追加区间随机数字，规避域名封禁](mobile-android-rotexy-c2-dynamic-subdomain-random-path.md) | verified | high | 2026-12-19 |
| [Rotexy 银行木马命令面与三命令源（GCM/C&C/SMS）：START/STOP/RESTART/URL/MESSAGE/UPDATE_PATTERNS/UNBLOCK/UPDATE/CONTACTS/CONTACTS_PRO/PAGE/ALLMSG/ALLCONTACTS/ONLINE/NEWMSG/CHANGE_GCM_ID/BLOCKER_* 等指令静态映射](mobile-android-rotexy-command-map-gcm-c2-sms.md) | verified | medium | 2026-12-19 |
| [Rotexy 银行木马短信带外命令通道：任意能发短信的设备可下发口令码 3458/hi/ask/privet/ru/check/stop_blocker/393838 控制受害机（撤管理员、开停移动数据与 Wi-Fi、回 IMEI、停拦截页、改 C2 地址）](mobile-android-rotexy-sms-command-codes-channel.md) | verified | high | 2026-12-19 |
| [Rotexy 银行木马设备管理员持久化：SuperService 每秒检查管理员权限并无限循环请求激活，onDisableRequested 广播 ReceiveAdminRequest 触发立即熄屏阻止撤销，获批后隐藏图标](mobile-android-rotexy-device-admin-poll-revoke-lockscreen.md) | verified | medium | 2026-12-19 |
| [SagerNet 规则代理：禁用 IPv6/远程 DNS 后按域名/IP 分流，规避系统代理检测](mobile-android-sagernet-rule-proxy-avoid-system-proxy-detection.md) | verified | high | 2026-11-06 |
| [smali 反转 SharedPreferences 登录标志判断：if-nez 改 if-eqz 批量改点跳过客户端登录门禁](mobile-android-smali-isuserlogin-flag-branch-invert-bypass.md) | verified | high | 2026-11-13 |
| [smali 改 VIP 字段 vip_grade="1" 解锁会员：setter 参数寄存器 p1 与 const-string p/v 陷阱](mobile-android-smali-vip-grade-field-setter-patch-register.md) | verified | medium | 2026-11-13 |
| [smali 改比较分支并给寄存器赋期望常量：if-ne 改 if-eq 绕过客户端输入相等校验](mobile-android-smali-branch-invert-expected-constant-bypass.md) | verified | high | 2026-11-12 |
| [smali 静态 Log 插桩：插入 Log.d 打印关键寄存器值并用 logcat 过滤观察（注意寄存器冲突）](mobile-android-smali-log-instrumentation-register-logcat.md) | verified | high | 2026-11-12 |
| [smali 静态改会员判断 u()/a() 返回 true：重打包绕过客户端 VIP 校验解锁付费功能](mobile-android-smali-vip-check-force-true-repack.md) | verified | high | 2026-11-10 |
| [SO .init_array 构造函数 XOR 解密数据段：JNI RegisterNatives 表项 name/signature 指针静态看似乱码，JNI_OnLoad 运行时已解出 eq 与 (Ljava/lang/String;)Z](mobile-android-so-init-array-xor-decode-registernatives-name-sig.md) | verified | high | 2026-12-17 |
| [SO 壳 JNI_OnLoad 加密的绕过：加载后从内存 dump 已解密代码段，回填原 so 让 IDA 解析 PLT/GOT 重定位](mobile-android-so-shell-memory-dump-decrypted-segment-repatch.md) | verified | medium | 2026-12-15 |
| [SpyMax Android RAT：仿冒 Telegram 投递 + 无障碍服务键盘记录 + gzip over TCP 7771 下发命令/APK](mobile-android-spymax-telegram-phishing-accessibility-keylogger-gzip-c2.md) | verified | high | 2026-11-08 |
| [Telegram Bot API 作 Android RAT 的 C2：样本硬编码 MainToken（<bot_id>:<secret>），getMe 查 bot 身份，仅接受 sender ID == Manager ChatId 的指令（其他用户回复 "You Cant Use Of Bot Before Register In This Bot"），三变种只差 Manager ID 与 MainToken](mobile-android-telegram-bot-api-c2-manager-chatid-sender-auth.md) | verified | high | 2026-12-20 |
| [Triout Android 间谍软件框架：重打包正常 App，硬编码 IP + 分功能 PHP 端点（outcall3/incall3/calllog/script3/gps3/upcc/pps/upcal）HTTP 外传通话/SMS/通话记录/照片/GPS，未混淆 + Google 调试证书签名](mobile-android-triout-spyware-repackaged-php-endpoint-c2-profile.md) | verified | high | 2026-12-20 |
| [UE4 手游外挂静态定位：ue4dumper dump SDK/Actor，字符串锚点定 GWorld/GUObject，虚表偏移比对锁定作弊 Actor 与作弊偏移](mobile-android-ue4-sdk-dump-vtable-locate-cheat.md) | verified | high | 2026-12-10 |
| [UE4 自瞄/弹道外挂动态定位与瘫痪：差分坐标枚举锁定自瞄目标 + 硬件断点回溯 FRotator 写入点 + Frida NOP patch 与 MuzzleRotation 覆写](mobile-android-ue4-aimbot-differential-hwbp-neutralize.md) | verified | medium | 2026-12-10 |
| [uni-app 应用抓包：WWW 资源识别框架，Frida Hook OkHttp RequestBody/RealCall 打印明文报文，JS 侧定位 app-config/app-service 加密或 Chrome USB 调试 H5](mobile-android-uniapp-traffic-capture-okhttp-hook-encryption-locate.md) | verified | medium | 2026-11-13 |
| [uni-app 应用签名逆向：Frida 强制开启 WebView 调试，从 app-service.js 还原 secret=md5(路径+uid+期数+时间戳+uid) 并复算伪造请求](mobile-android-uniapp-webview-debug-force-sign-recovery.md) | verified | high | 2026-12-11 |
| [Unidbg 调用动态注册 JNI：Frida hook RegisterNatives 定位 so + AbstractJni 补环境（getAndroidId/getSafeDeviceId/Build.MODEL）](mobile-android-unidbg-dynamic-jni-registernatives-abstractjni.md) | verified | medium | 2026-11-12 |
| [unidbg 还原 so 签名 __ns_sig3：trace 反查缓冲 + CRC32 + 白盒 AES DFA + HMAC-SHA256](mobile-android-sig3-unidbg-trace-crc32-whitebox-aes-hmac.md) | verified | medium | 2026-11-08 |
| [Unidbg 黑盒复现 App 请求 sig：Frida 定位 native getSigValue 入口与 int 参数来源，AbstractJni 代理 java.util.TreeMap 迭代补环境](mobile-android-unidbg-jni-map-argument-abstractjni-proxy-sig.md) | verified | high | 2026-12-11 |
| [Unidbg 黑盒调用 JNI 静态注册方法解 CTF：resolveClass + callJniMethod 直接跑 j/p/init 求 flag](mobile-android-unidbg-jni-static-method-blackbox-call.md) | verified | high | 2026-11-12 |
| [Unity IL2CPP 手游免死改包：Frida-Gadget 脱机注入与 RestartStage→AutoRevival 重定向](mobile-android-unity-il2cpp-frida-gadget-infinite-revival.md) | verified | high | 2026-11-05 |
| [Unity IL2CPP 游戏 App 抓包见接口但包内无关键字时，用 Il2CppDumper 从 global-metadata.dat 还原 Web API 路由与参数字段](mobile-android-unity-il2cpp-metadata-api-route-recovery.md) | verified | high | 2026-12-13 |
| [Unity IL2CPP 运行时汇编 patch 绕过数值校验：dump.cs 取函数 RVA + GG 偏移量计算器把 CMP 立即数改为 0（内存生效、退出即恢复）](mobile-android-unity-il2cpp-gg-offset-calculator-cmp-opcode-patch.md) | verified | high | 2026-12-10 |
| [VirtualApp 类容器无 root 欺骗 Android Framework 的机制与检测缺口](android-virtualapp-container-deception-and-detection-gaps.md) | verified | medium | 2026-12-22 |
| [vold→init 上下文：把自控 ext4（无 MS_NOSUID）挂到 /sbin 并放上 /sbin/request-key，调用 request_key() 触发内核 usermode helper，借 domain_auto_trans(kernel, init_exec, init) 以 init 域执行攻击者文件（CVE-2018-9488 链）](mobile-android-vold-sbin-request-key-usermode-helper-init.md) | verified | high | 2026-12-20 |
| [WebView JSB 鉴权条件竞争绕过：loadUrl 浏览器启动导航的 pending_entry 让 getUrl 提前返回白名单 URL，桥方法拼接 evaluateJavascript 实现跨域 UXSS](mobile-android-webview-jsb-auth-race-pending-entry-uxss.md) | verified | medium | 2026-12-13 |
| [Windows 热点 + Netch TUN 网卡共享 + Reqable SOCKS 透明代理：连接设备无感抓包、规避 APP 代理/VPN 检测并兼作 WiFi 近源流量嗅探](mobile-android-windows-hotspot-netch-tun-reqable-transparent-proxy.md) | verified | high | 2026-11-08 |
| [Xposed findAndHookMethod 复杂参数类型给定：反射打印参数描述符，用 XposedHelpers.findClass 在目标 classLoader 下加载 Class 对象传参，数组用 [[Ljava.lang.String; 描述符](mobile-android-xposed-findandhookmethod-complex-param-types-findclass.md) | verified | medium | 2026-12-22 |
| [Xposed hook MultiDex 分包类报类找不到：hook android.app.Application.attach(Context)，afterHookedMethod 里用 context.getClassLoader() 取已注入分包 dex 的 ClassLoader 再注册 hook](mobile-android-xposed-multidex-application-attach-classloader.md) | verified | high | 2026-12-22 |
| [Xposed 模块 hook 客户端登录校验方法：beforeHookedMethod 把入参改写为正确凭据，任意输入均可登录](mobile-android-xposed-before-hooked-method-login-param-rewrite.md) | verified | medium | 2026-12-22 |
| [zygote→vold 提权（CVE-2018-9488 链）：zygote 持初始 namespace CAP_SYS_ADMIN，unshare 新 mount namespace + pivot_root 绕过 mount 的 SELinux 检查，执行 crash_dump64 自动转入 crash_dump 域（新根下自供 /system/bin/linker64 的 ELF 解释器），其策略允许 ptrace 除 TCB 外几乎所有域且不含 vold → ptrace 接管 vold](mobile-android-zygote-cap-sys-admin-pivot-root-crash-dump-vold.md) | verified | high | 2026-12-20 |
| [严格 SSL pinning 下改用旧版 APK 并重写版本检测 API 抓包](mobile-android-ssl-pinning-downgrade-version-check-rewrite.md) | verified | medium | 2026-11-06 |
| [从 JNI getSign 还原请求签名：设备 ID 与入参异或混淆后拼固定串再做标准 MD5，签名库不校验则本地可复算](mobile-android-native-so-getsign-xor-devid-smiletozz-md5.md) | verified | medium | 2026-11-08 |
| [从内存 ODEX 还原 DEX：dex magic 定位 + dump 0xE0 DEX 头 + ODEX 基址/dex 偏移计算 + 010 Editor 拼接替换头部](mobile-android-odex-memory-dump-dex-reconstruct.md) | verified | medium | 2026-12-15 |
| [仿冒公安网站投递 SpyNote RAT：无障碍服务窃取锁屏/金融/钱包凭据并阻止卸载](mobile-android-spynote-fake-police-accessibility-credential-theft.md) | verified | high | 2026-11-05 |
| [伪装云盘 Android 间谍 APP 静态分析：随机包名 + 通讯录/短信/相册权限组合与 ContentResolver 窃取](mobile-android-spyware-clouddisk-contact-sms-photo-exfil.md) | verified | high | 2026-11-06 |
| [免 root 用 Frida：apktool 重打包把 libfrida-gadget.so 装进 APK，smali 注入 System.loadLibrary("frida-gadget") 并补 INTERNET 权限，重签名后启动即监听 27042（或 objection patchapk）](mobile-android-frida-gadget-repack-apk-loadlibrary-no-root.md) | verified | medium | 2026-12-21 |
| [全导出 Activity 遍历：objection 拉起无鉴权业务页直接查询/新增服务端数据](mobile-android-exported-activity-enumerate-unauth-business-function.md) | verified | medium | 2026-12-10 |
| [冒充中国移动的 Android 短信拦截木马：设备管理器抗卸载 + 隐藏图标 + SMS_RECEIVED abort 转发 + ContentObserver 删短信 + AES 加密控制号码](mobile-android-sms-interceptor-device-admin-hide-observer-sms-command.md) | verified | high | 2026-11-17 |
| [利用 Parcelable 不匹配在 Bundle 第二次反序列化中“变出” KEY_INTENT：绕过 AccountManager 的 checkKeyIntent 补丁，以 Settings（uid 1000）启动隐藏 Activity 重设锁屏 PIN](mobile-android-bundle-desync-bypass-checkkeyintent-settings-choose-lock-password.md) | verified | high | 2026-12-21 |
| [加固 APK 脱壳：改 dex2oat 源码在 dex_file 处按加固特征名（jiagu/cache/files/tx_shell/app_dex/nagain）或 dumpall_apk 开关把 DexFile 写盘（<路径>_<长度>_dump_by_<nick>），改名 .dex 交 JEB 分析](mobile-android-dex2oat-source-patch-dump-dex.md) | verified | medium | 2026-12-21 |
| [加固 App 免重打包开调试：mprop 改 ro.debuggable=1 替代改 Manifest 重打包（避开 signal 11 崩溃），再绕过 Java 层 Debug.isDebuggerConnected](mobile-android-mprop-ro-debuggable-avoid-repack-antidebug-bypass.md) | verified | medium | 2026-12-15 |
| [加固 App 的 Frida 检测绕过的两条互补手法：Hook dlsym 把 pthread_create 换成空壳函数（让反调试线程根本不启动），或按 so 基址+固定偏移直接替换检测子函数](mobile-android-frida-antidebug-dlsym-fake-pthread-create-offset-patch.md) | verified | medium | 2026-11-08 |
| [加固 SO 反 Frida 定位与绕过：init_proc 内 __system_property_get 作锚点、pthread_create 枚举检测线程，在调用点 patch 避开 NOP 完整性检测](mobile-android-so-antifrida-initproc-anchor-callsite-patch.md) | verified | medium | 2026-12-13 |
| [加固新闻 App sign 逆向：脱壳定位 JNI 后二次 MD5 以 APK 应用签名（getAppSign）为盐，hook 原生 md5::update 验证拼接](mobile-android-sign-appcert-double-md5-jni-native-md5-hook.md) | verified | high | 2026-12-11 |
| [加密文件 App 用户密文取证：反编译 APK 从调用点硬编码常量取口令，解密用户文件还原信息](mobile-android-encrypted-files-app-hardcoded-password-buildconfig.md) | verified | medium | 2026-12-13 |
| [反射大师 + Xposed 脱第一代壳：夜神 Android 7.1.2 上从运行中 APP dump classes.dex 再用 jadx 审计](mobile-android-reflection-master-xposed-dex-dump.md) | verified | high | 2026-11-08 |
| [反编译定位 isRootPhone() 并 Frida 覆盖 isRooted()/isSimulator() 绕过 root/模拟器检测弹窗](mobile-android-frida-hook-isrooted-issimulator-bypass.md) | verified | high | 2026-11-09 |
| [变色龙 USB 大容量存储 gadget：f_mass_storage + FUSE direct_io 后备文件，同一偏移的多次读取返回不同内容（Linux __blkdev_put 关最后一个 fd 即清块设备页缓存），让 blkid 看到长标签文件系统而 fsck/vfat 看到正常 FAT](mobile-android-chameleonic-usb-mass-storage-gadget-differential.md) | verified | high | 2026-12-20 |
| [启动广告去除：SplashAdActivity 组合布尔导航条件短路验证 + smali 双条件改真直入主界面](mobile-android-splash-ad-navigation-boolean-gate-shortcircuit-repack.md) | verified | high | 2026-11-12 |
| [多广告 Activity 跳过：把 position >= data.size() 播放结束判断取反，首条广告即跳转 MainActivity](mobile-android-ad-activity-bounds-check-invert-skip.md) | verified | medium | 2026-11-13 |
| [客户端 API 签名 = 排序参数串 + &key= + native .so 固定密钥的 MD5 大写：IDA 取 key 后离线复算调用接口](mobile-android-native-fixed-key-sorted-params-md5-sign-replay.md) | verified | high | 2026-11-18 |
| [导出 Activity 的 Intent 重定向 + WebView 未导出页 file:// 加载：Cookie 持久化存储型 XSS 借软链接外带](mobile-android-intent-redirect-webview-cookie-stored-xss-file-symlink.md) | verified | high | 2026-11-08 |
| [导出 BroadcastReceiver 消息伪造：SOCIAL_SMS 广播经 extras 控制号码与正文，驱动应用向任意号码发送短信](mobile-android-exported-broadcast-receiver-sms-send-forge.md) | verified | medium | 2026-11-14 |
| [导出 Service 权限再委托：第三方应用显式 startService 触发受害者应用的录音 Service，无 RECORD_AUDIO 权限也能以受害者身份录音](mobile-android-exported-service-record-audio-permission-redelegation.md) | verified | high | 2026-12-12 |
| [嵌套 Intent 重定向 + FileProvider grantUriPermissions：借助受害者应用身份读取其私有目录文件](mobile-android-intent-redirection-fileprovider-grant-uri-private-file-read.md) | verified | high | 2026-11-08 |
| [广告 Fragment 自动弹窗去除：布局查看器反查资源 id + smali onViewCreated/onCreate 插入 return-void](mobile-android-apk-ad-fragment-return-void-disable.md) | verified | high | 2026-11-12 |
| [强制更新弹窗取消按钮禁用绕过：定位 UpdateAppDialog 布尔设置函数 + Frida 强制 true / smali 去 xor 取反](mobile-android-update-dialog-cancel-button-boolean-bypass.md) | verified | high | 2026-11-12 |
| [恶意 APK 同源家族溯源：硬编码 C2 路径复用 + 签名证书指纹比对（thumbprint/序列号/有效期/DN）+ 日志 TAG 聚类](mobile-android-apk-family-attribution-cert-c2-reuse.md) | verified | medium | 2026-11-09 |
| [恶意 APP C2 接口逆向：MD5(时间戳+硬编码盐) 签名 + 注册 userId + multipart 上传复现](mobile-android-c2-api-md5-salt-signature-replay.md) | verified | high | 2026-11-06 |
| [手游实名认证客户端门禁绕过：改 isVerified 分支与 RidCheck 回调布尔值后重打包](mobile-android-realname-antiaddiction-smali-bypass.md) | verified | medium | 2026-11-12 |
| [手游购买数量经内存改值传入服务端：单价×数量 32 位回绕成负总额，刷出约 2^31 货币](mobile-android-game-purchase-quantity-memory-edit-int32-overflow-currency.md) | verified | medium | 2026-12-13 |
| [按抓包特征字符串定位 Android 加密调用链并用 Frida hook 打印明文（multipart jsonstr → CipherUtil → DES）](mobile-android-frida-locate-cipher-by-packet-string-log-plaintext.md) | verified | medium | 2026-11-14 |
| [新上线资产的 Android App 逆向 + Genymotion 动态抓包 → 猜解 /api/v1.1/users?page= 端点与分页参数，Intruder 枚举批量拉取用户资料](mobile-android-app-reverse-api-endpoint-guess-pagination-enumeration.md) | verified | medium | 2026-12-18 |
| [暴露的 ADB 调试端口 5555：adb connect + adb shell 未授权命令执行，Android 4.4 模拟器 shell 用户无密码 su 提权 root](mobile-android-adb-5555-exposed-shell-su-root.md) | verified | high | 2026-12-20 |
| [木马化正常 APK：520apkhook 注入 MSF meterpreter payload + DEX 加固重打包，宿主应用可正常使用并规避手机管家安装查杀](mobile-android-apk-inject-msf-payload-host-app-hardening-bypass.md) | verified | medium | 2026-11-17 |
| [未知 native 签名逆向：hook 逐层收窄到哈希函数后与本地 MD5 对拍确认，再定位「仅一个时间戳变量 + 固定后缀」的 auth 生成式](mobile-android-native-sign-hash-identify-differential-md5-fixed-suffix.md) | verified | medium | 2026-11-08 |
| [本地存档型手游金币/钻石修改：改 getCoins 返回值或 loadStore 赋值后重打包重签](mobile-android-local-save-currency-smali-patch-repack.md) | verified | high | 2026-11-12 |
| [某 Android 商业监控软件本地 TCP 12512 未鉴权指令服务：Java 序列化 TcpSocketCmd 调 RemoteFunction 实现远程控制](mobile-android-spyware-local-tcp-12512-unauth-command-server.md) | verified | high | 2026-12-22 |
| [用 objection 追 Activity 触摸与启动日志定位开屏广告入口，再以 frida 伪造 MotionEvent 或强改广告请求开关布尔值跳过广告](mobile-android-objection-method-trace-frida-forged-motionevent-splash-ad-skip.md) | verified | medium | 2026-11-09 |
| [短信验证码登录账户接管：双 MD5 手机号 token 伪造 + 无次数限制爆破 + 验证码重放](mobile-android-sms-login-code-bruteforce-replay.md) | verified | high | 2026-11-06 |
| [硬编码 DES 密钥 + 静态复刻 encrypt 方法：离线解密 APP 数据包（无 sign 可爆破）](mobile-android-hardcoded-des-key-static-decrypt-traffic.md) | verified | high | 2026-12-10 |
| [租房 App 蓝牙门锁协议逆向：Frida hook AESUtil 取共享密钥与挑战值，AutoJS GATT 脚本重实现 010101→02010501 握手实现一键开锁](mobile-android-ble-lock-aes-challenge-frida-autojs-unlock.md) | verified | high | 2026-12-11 |
| [第一代 DEX 加固：attachBaseContext 解密 assets dex 并反射替换 mClassLoader（脱壳点）](mobile-android-first-gen-dex-packer-attachbasecontext-classloader.md) | verified | high | 2026-11-06 |
| [第一代 DEX 落地壳变体：加密 APK 附加到 classes.dex 尾部（末 4 字节长度）并修正 checksum/signature/file_size，运行时解密加载](mobile-android-first-gen-dex-shell-apk-tail-append-header-fix.md) | verified | medium | 2026-11-12 |
| [算法助手（Xposed）隐藏 WiFi 代理/VPN 状态 + 关键词屏蔽检测弹窗，绕过手游反抓包并抓到实名请求](mobile-android-algorithm-aide-hide-proxy-vpn-dialog-block.md) | verified | medium | 2026-11-12 |
| [网易易盾等整体壳无 Frida 检测时：hook ART ClassLinker::DefineClass 逐类加载内存 dump dex 供 jadx 审计](mobile-android-frida-defineclass-hook-dex-memory-dump.md) | verified | high | 2026-12-11 |
| [腾讯加固新闻类 App 的 st/sn 风控参数逆向：BlackDex 脱壳 + jadx 搜「sn=」定位混淆类 + hook bmz$a.a 打印闭包字段 + IDA 从 so 取出 readMD5Key 硬编码盐后复现 MD5 拼接](mobile-android-blackdex-tencent-packer-hook-bmz-native-md5-key-sign.md) | verified | high | 2026-11-09 |
| [腾讯御安全（StubShell）加固 APK 脱壳回填：BlackDex dump + dex 修复改名 + WrapperProxyApplication 真实入口替换 + 壳特征清理](mobile-android-blackdex-tencent-yushan-stubshell-unpack-repack.md) | verified | high | 2026-11-12 |
| [苏e行（com.bwton.szfreego）登录协议逆向：signature=RSA-ECB(MD5(body))、random=RSA-ECB(headerAesKey)、password=AES-ECB/PKCS5(headerAesKey)](mobile-android-szfreego-login-rsa-md5-aes-ecb-header-aes-key.md) | verified | high | 2026-12-11 |
| [调试 Android SO 的 .init_array / JNI_OnLoad 时机：am start -D 后先 IDA attach 停在 libc，再用 monitor 选进程 + jdb SocketAttach 8700 恢复运行](mobile-android-so-jni-onload-ida-attach-jdb-socketattach-8700-resume.md) | verified | high | 2026-12-17 |
| [调试日志把请求报文写进 Logcat：adb logcat 按 TAG 抓账号密码明文](mobile-android-logcat-request-plaintext-credential-leak.md) | verified | medium | 2026-12-10 |
| [车联网 APK 蓝牙 VIN 加密逆向：Java 预变换 + native 变种 RC4 + BLE 流量解密](mobile-android-apk-ble-native-modified-rc4-vin.md) | verified | high | 2026-11-06 |
| [逐字符独立加密的 Frida DFS 爆破：hook 结果对象 getter 按调用计数取中间值](mobile-android-frida-result-getter-callcount-dfs-char-bruteforce.md) | verified | medium | 2026-11-08 |
| [重打包后「请使用官方APP」检测绕过：jadx 定位 MainActivity.checkPackage，注释调用或对 if 取反](mobile-android-repackage-signature-package-check-bypass.md) | verified | high | 2026-11-13 |
| [重打包改 AndroidManifest 启动 Activity：跳过会员开通引导页直入主界面](mobile-android-apk-manifest-launcher-vip-charge-bypass.md) | verified | high | 2026-11-10 |
| [锁屏状态下逼 Android system_server 崩溃以重启用户空间：NetworkStats 无法写盘且自上次成功写盘起流量≥2MiB（mPersistThresholdBytes）即抛致命异常；锁屏连 WiFi（Android 9 前）或 USB 以太网发 ≥2MiB ping 触发，重启后 zygote 注入生效而解密密钥仍在内存](mobile-android-system-server-crash-network-stats-2mb-reboot.md) | verified | medium | 2026-12-20 |
| [随身 WiFi 暴露 adbd TCP 7628 + userdebug 构建免授权 root](mobile-android-adbd-tcp-userdebug-root.md) | verified | high | 2026-11-05 |
| [静态重打包绕过 Android 证书固定：删除 X509TrustManager.checkServerTrusted 校验 smali 后重签名抓包](mobile-android-ssl-pinning-smali-check-servertrusted-remove-repack.md) | verified | medium | 2026-11-21 |
| [预装安全 App（小米安全中心 Guard Provider）多 SDK 共享沙箱组合链：HTTP MITM 改 AVL 更新 conf + ZIP 解压路径遍历覆写 Avast 更新 APK 执行](mobile-android-xiaomi-guardprovider-mitm-avl-zip-traversal-overwrite-avast-update-apk.md) | verified | high | 2026-12-16 |
| [马甲包共用后端：用 A 包恢复的接口清单跨包碰撞 B 包，发现隐藏高价值接口并无限获取资源](mobile-android-shell-app-shared-backend-hidden-api-collision.md) | verified | medium | 2026-12-13 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
