# 固件逆向

## 这层是什么

固件提取、文件系统、启动链、模拟/仿真与漏洞分析（含 IoT 固件）。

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
| [8051 + EEPROM 固件逆向：逐指令模拟还原 AUTH/MAC 状态机，暴力 nonce 后解密 EEPROM 记录](code-analysis-reverse-firmware-8051-eeprom-protocol-mac.md) | verified | high | 2026-11-05 |
| [ARM32 固件双环境仿真：qemu-arm-static chroot 跑 boa httpd（补 boa.conf/hosts 修 gethostbyname）+ qemu-system-arm versatile 桥接网络](code-analysis-reverse-firmware-arm32-qemu-user-and-system-dual-env-boa-hosts.md) | verified | high | 2026-11-08 |
| [ARM32 路由器固件 qemu-user chroot 模拟：patch 网络等待死循环 + br0 绑定 httpd](code-analysis-reverse-firmware-arm32-qemu-user-chroot-patch-br0.md) | verified | high | 2026-11-07 |
| [ARM32 路由器固件完整系统仿真：strings 识别 Buildroot 2012.02/内核 2.6.36 后按同版本重编译 versatilepb zImage+dtb+ext2，qemu-system-arm 启动登录页调试](code-analysis-reverse-firmware-buildroot-arm32-qemu-system-full-emulation.md) | verified | medium | 2026-11-14 |
| [AudioCodes decryption_tool 配置文件加密硬编码口令：EVP_BytesToKey 派生 3DES 密钥解密 .cfx（CVE-2023-22956）](code-analysis-reverse-firmware-audiocodes-config-evp-bytestokey-decrypt.md) | verified | high | 2026-11-11 |
| [AudioCodes 固件 libac_des3.so 硬编码 3DES 密钥/IV：逆向 decrypt_string 解密设备存储口令（CVE-2023-22957）](code-analysis-reverse-firmware-audiocodes-hardcoded-des3-password-decrypt.md) | verified | high | 2026-11-11 |
| [AudioCodes 桌面电话固件仅校验和、无可信根：拆镜像改 rootfs 后重算 section 校验和即可刷入恶意固件（CVE-2023-22955）](code-analysis-reverse-firmware-audiocodes-checksum-firmware-patch.md) | verified | medium | 2026-11-11 |
| [D-Link DIR-816 goahead 固件仿真：binwalk 解包 + qemu-mipsel chroot，补 pid 文件与 libnvram/patch 启动 Web](code-analysis-reverse-firmware-dlink-dir816-goahead-qemu-mipsel-emulation.md) | verified | high | 2026-11-08 |
| [D-Link DIR-850L REVB 加密固件解密：逐字节位置相关 XOR (pos%0xFB+1) 叠加循环密钥 wrgac25_dlink.2013gui_dir850l，binwalk 还原 DLOB 头/LZMA/Squashfs](code-analysis-reverse-firmware-dlink-dir850l-revb-position-xor-decrypt.md) | verified | high | 2026-12-15 |
| [DA14531 BLE 固件收包链路定位：REMAP 向量表取 rwble_isr，沿 lld_evt](code-analysis-reverse-firmware-da14531-ble-rx-path-tracing.md) | verified | high | 2026-11-18 |
| [DA14531 固件逆向自动化：ROM dump + 厂商符号文件 + Unicorn 参数追踪，还原 RTOS 任务与消息回调网络](code-analysis-reverse-firmware-da14531-symbol-task-msghandler-automation.md) | verified | high | 2026-11-18 |
| [DrayTek Vigor3910 固件解密：THUNDER 分段定位 FIP、bl33 ChaCha20 与 LZ4/cpio 解包](code-analysis-reverse-firmware-draytek-vigor3910-fip-chacha20-lz4-cpio.md) | verified | high | 2026-11-07 |
| [FortiGate 固件提取、patch init 绕过校验并借 diagnose smartctl 挂 shell](fortigate-firmware-patch-smartctl-shell.md) | draft | high | 2026-11-08 |
| [GoAhead 固件 Web 自定义回调定位与审计：按 websUrlHandlerDefine/websAspDefine/websFormDefine 注册点找 /goform/<name> 处理函数，websGetVar 取值 + sprintf 入定长缓冲的栈溢出](code-analysis-reverse-firmware-goahead-custom-handler-registration-audit-sprintf.md) | verified | medium | 2026-12-20 |
| [Guardzilla 摄像机固件硬编码 AWS S3 凭证（CVE-2018-5560）：binwalk 解包 + IDA 定位 accessKeyId/secretAccessKey，boto3 列桶与 PACU 验证后接管账号 S3](code-analysis-reverse-firmware-hardcoded-aws-s3-credentials-boto3.md) | verified | medium | 2026-12-18 |
| [Ivanti coreboot.img initrd 解密：内核 populate_rootfs 内 XOR 派生 AES key + 扇区号 IV 的链式分组解密](code-analysis-reverse-firmware-ivanti-coreboot-initrd-xor-key-sector-iv-decrypt.md) | verified | high | 2026-11-07 |
| [jhttpd CGI 路由表提取：IDAPython 按 0x14 步长遍历 httpd_cgi_all_fun，解析路径字符串与 handler 函数建立路由映射](code-analysis-reverse-firmware-jhttpd-cgi-table-idapython-dump.md) | verified | high | 2026-11-08 |
| [MIPS 路由器固件系统级仿真：QEMU malta + binwalk rootfs + 桥接网络 + httpd](code-analysis-reverse-firmware-qemu-system-mipsel-router-httpd.md) | verified | high | 2026-11-06 |
| [MIPSEL 路由器固件轻量模拟：debootstrap+schroot 建 qemu-user 环境，binwalk 解包后 chroot 直接跑 lighttpd](code-analysis-reverse-firmware-mipsel-schroot-chroot-lighttpd-emulation.md) | verified | medium | 2026-11-11 |
| [OpenSSL 加密 IoT 固件的提取与字典爆破：binwalk 定位 offset/salt，openssl enc -d -aes-256-cbc -pbkdf2 逐字典试解，成功后再 binwalk 提取](code-analysis-reverse-firmware-openssl-salted-extract-dictionary-bruteforce.md) | verified | high | 2026-11-09 |
| [OpenWrt 固件取证：binwalk 拆 SquashFS + JFFS2 overlay/sysupgrade.tgz 恢复 /etc 配置](code-analysis-reverse-firmware-openwrt-squashfs-jffs2-overlay.md) | verified | high | 2026-11-07 |
| [QEMU gdbstub 运行时补丁路由器系统：经 12353 读固件全局指针/handler/端口表，只读校验 gate 后写 flags 与 local_ip 打通本地投递](code-analysis-reverse-firmware-qemu-gdbstub-runtime-patch-globals-port-table.md) | verified | medium | 2026-12-25 |
| [QEMU user-mode MIPS 固件仿真：LD_PRELOAD 伪造 apmib 依赖 + gdb 远程调试](code-analysis-reverse-firmware-qemu-user-mips-ldpreload-gdb.md) | verified | high | 2026-11-06 |
| [qemu-system MIPS 仿真 ER605 固件：brctl/tunctl 搭 tap 桥接 + chroot 启动 dhcp6c，patch setsockopt(SO_REUSEPORT) 失败分支绕过旧内核限制](code-analysis-reverse-firmware-qemu-system-mips-tap-chroot-soreuseport-patch-dhcp6c.md) | verified | medium | 2026-11-10 |
| [Qiling 仿真 MIPS CGI 漏洞利用：hook fork(0xfa2)/execve(0xfab) 让 system() 链跑通，show_mapinfo 定位 uClibc 基址](code-analysis-reverse-firmware-qiling-mips-cgi-fork-execve-exploit-emulation.md) | verified | high | 2026-11-18 |
| [RouterOS Nova Message IPC 格式与进程逆向调试环境：x3 命名空间、JS/Winbox 入口、execute_milo 取 root 与 gdbserver attach](code-analysis-reverse-firmware-routeros-nova-message-ipc-debug.md) | verified | high | 2026-11-13 |
| [SHRS 加密固件容器解析：分段 dd + SHA512 校验 + AES-128-CBC 解密与尾部 key 追加重组](code-analysis-reverse-firmware-shrs-container-aes-cbc-sha512-repack.md) | verified | high | 2026-11-13 |
| [STM32 HAL 固件函数识别：RCC 系统时钟计算与 GPIO BSRR digitalWrite](code-analysis-reverse-firmware-stm32-hal-function-identification.md) | verified | high | 2026-11-06 |
| [Synology TC500 .sa.bin 固件解包与 QEMU user-mode 仿真：construct 头解析 + UBI/SquashFS 提取 + webd 运行](code-analysis-reverse-firmware-synology-sa-bin-construct-ubi-qemu-user.md) | verified | high | 2026-11-07 |
| [TVT 固件魔改 XZ 解包与重打包：内核解压器 tvt 头/尾校验逆向、Qiling 模拟解压取 vmlinux、patch mksquashfs 重打包](code-analysis-reverse-firmware-tvt-custom-xz-header-qiling-repack.md) | verified | medium | 2026-11-13 |
| [UEFI BIOS 镜像内嵌加密 PE 提取：解包 EFI 模块定位 11 字节循环异或载荷，按固定密钥解密并 dump 二阶段 PE](code-analysis-reverse-firmware-uefi-bios-efi-embedded-pe-xor-key-dump.md) | verified | high | 2026-12-13 |
| [veth 嗅探重算并注回 TCP 校验和：两层 QEMU 仿真 guest 出向包在 tap 上被重写 IP/L4 checksum 后经 veth 对端进桥，解决 ping 通但 TCP 不完整](code-analysis-reverse-firmware-veth-sniff-reinject-tcp-checksum-guest-egress.md) | verified | medium | 2026-12-25 |
| [VMware 挂起内存 vmem 等长字符串补丁：替换控制台脚本路径获取加密设备 Shell](code-analysis-reverse-firmware-vmem-patch-console-script-shell.md) | verified | high | 2026-11-06 |
| [VxWorks 初始化结构恢复基址：_sysInit 初始栈指针与 usrInit BSS 清零](code-analysis-reverse-firmware-vxworks-base-sp-bss.md) | verified | high | 2026-11-06 |
| [VxWorks 固件主程序手动提取：binwalk 签名表按段大小挑最大 LZMA，dd 按偏移切出并裁掉尾部冗余后解压](code-analysis-reverse-firmware-vxworks-lzma-largest-segment-dd-carve.md) | verified | medium | 2026-12-13 |
| [VxWorks 固件加载基址定位：MyFirmware 标记段起始 +0x18 处的双 4 字节 RAM_LOW/RAM_HIGH 地址](code-analysis-reverse-firmware-vxworks-base-myfirmware-header-dword.md) | verified | high | 2026-12-11 |
| [VxWorks 固件加载基址恢复：switch 跳转表绝对地址减文件偏移](code-analysis-reverse-firmware-vxworks-base-jump-table.md) | verified | high | 2026-11-06 |
| [VxWorks 符号表/字符串表恢复加载基址：符号名地址减字符串偏移 + IDA 脚本恢复函数名](code-analysis-reverse-firmware-vxworks-symbol-table-base.md) | verified | high | 2026-11-06 |
| [ZKTeco 固件更新包静态还原：DataX 十六进制转字节 + zkfp_ExtractPackage 以包尾/包长派生 XOR 密钥解密](code-analysis-reverse-firmware-zkteco-updatepackage-xor-keysize-decrypt.md) | verified | medium | 2026-11-08 |
| [三星 TEEgris 可信小程序提取与逆向：/system/tee 的 UUID 文件是 SEC2 头 + ARM32 ELF，startup.tzar 藏 TEE 用户空间](code-analysis-reverse-firmware-samsung-teegris-ta-extraction.md) | verified | high | 2026-11-11 |
| [两层 QEMU 固件仿真：Debian ARM64 里用固件 rootfs 自带 qemu-system-aarch64 跑路由器系统，-dtb 虚名触发内部 FDT、-icount shift=auto 与 -device loader 注入 fw 参数、ivshmem 与 chroot recvCmd](code-analysis-reverse-firmware-two-layer-qemu-vendor-qemu-system-aarch64-emulation.md) | verified | medium | 2026-12-25 |
| [从三星固件 BL_ 的 sboot.bin 提取安全世界：扁平二进制中按 0x800 对齐识别 ARM64 异常向量表，顺藤摸到 EL3 引导与 TEEgris 安全内核](code-analysis-reverse-firmware-samsung-sboot-arm64-exception-vector-extract.md) | verified | medium | 2026-11-11 |
| [利用嵌入式设备内置 node 执行 js 下载 busybox 赋权并恢复反弹 shell](embedded-nodejs-busybox-shell-recovery.md) | draft | high | 2026-11-08 |
| [剥离符号 U-Boot 固件逆向：同版本源码编译 + BinDiff 恢复 main_loop 符号，逆 XOR 0x72 与自定义 Base58 表](code-analysis-reverse-firmware-uboot-bindiff-symbol-custom-base58.md) | verified | high | 2026-11-07 |
| [加密固件密钥获取：逆向固件内 imgdecrypt 的 AES 常量，或用 qemu-mipsel chroot 直接执行取 key](code-analysis-reverse-firmware-imgdecrypt-aes-key-rsa-qemu-recover.md) | verified | high | 2026-11-13 |
| [加密固件尾部成片 0x80 反推单字节 XOR 密钥（0x7F）：解出后 binwalk 可正常解包，并定位刷机程序 rg-upgrade-crypto 验证](code-analysis-reverse-firmware-tail-0x80-single-byte-xor-decrypt.md) | verified | medium | 2026-11-09 |
| [华为魔改 SquashFS 固件解包与 MIPS 服务仿真](code-analysis-reverse-firmware-huawei-squashfs-mips-emulation.md) | verified | high | 2026-11-04 |
| [厂商加密固件 ZIP 包处理：zip -FF 修复损坏结构后用 fcrackzip 爆破口令再解包](code-analysis-reverse-firmware-vendor-zip-repair-fcrackzip-password.md) | verified | high | 2026-12-10 |
| [固件 CGI 跨进程转发逆向：薄 CGI 经 Unix socket 转发到后端 daemon 时用 socket 文件名 grep 找对端二进制，Ghidra 还原模块查表分发（stride 0x44 + 函数指针表）并对照 ARM 汇编找回反编译器丢弃的 snprintf vararg](code-analysis-reverse-firmware-cgi-unix-socket-forward-lookup-table-vararg.md) | verified | medium | 2026-12-15 |
| [固件 FPKG 签名容器解析与 UBIFS 提取：magic fpkg + product_name + firmware_type/version/size + checksum(20B)/signature(128B)，firmware_data 偏移 0x1C 起即 UBIFS，binwalk 定位后 ubireader_extract_files 还原根文件系统](code-analysis-reverse-firmware-fpkg-signed-container-ubifs-extract.md) | verified | medium | 2026-12-22 |
| [固件 httpd 攻击面枚举：netstat 定位监听服务后读 alias/rewrite 配置与统一鉴权分发器，圈出 pre-auth CGI 白名单](code-analysis-reverse-firmware-httpd-conf-preauth-cgi-surface.md) | verified | high | 2026-11-18 |
| [固件 rootfs 的 /etc/shadow 提取与爆破：无 $id$ 前缀的 DES crypt 哈希用 john + rockyou 还原 root 弱口令](code-analysis-reverse-firmware-rootfs-shadow-descrypt-john-crack.md) | verified | high | 2026-12-10 |
| [固件仿真挖掘硬编码 telnet 后门：WayOS mqtt_ai 的 mqtt_ai_sw_telnet_login 与 /etc_ro/rcS 自启](code-analysis-reverse-firmware-wayos-mqtt-ai-hardcoded-telnet-backdoor.md) | verified | medium | 2026-11-08 |
| [固件升级包 AES-128-ECB 解密：16 字节 passwd 与 4 字节 xor_key 派生密钥](code-analysis-reverse-firmware-aes-ecb-key-xor-header-decrypt.md) | verified | high | 2026-11-06 |
| [固件反编译后以独特函数名与断言字符串做 GitHub 代码搜索，定位闭源 WiFi 驱动的开源上游](code-analysis-reverse-firmware-github-code-search-open-source-attribution.md) | verified | high | 2026-11-11 |
| [固件更新包中的 .pyc 后门：反编译 Python 2.7 字节码还原 socket 回连循环与 subprocess.check_output(shell=True) 远程命令执行，提取硬编码 C2](code-analysis-reverse-firmware-pyc-backdoor-socket-subprocess-c2.md) | verified | high | 2026-12-13 |
| [固件里定位后门程序并取硬编码 C2：文件系统提取 → 关键字扫 backdoor/password → UPX 脱壳 → 追 connect 参数](code-analysis-reverse-firmware-backdoor-binary-upx-c2-extraction.md) | verified | medium | 2026-11-08 |
| [大型固件反编译的定量范围评估：函数行数统计、模块分类与抽样源码匹配](code-analysis-reverse-firmware-quantitative-scope-assessment.md) | verified | high | 2026-11-11 |
| [小米 AX9000（AArch64）UBI 固件解包、Lua 反编译与 QEMU 系统级仿真](code-analysis-reverse-firmware-xiaomi-ax9000-ubi-aarch64-qemu-emulation.md) | verified | high | 2026-11-06 |
| [嵌入式固件 1-day 挖掘：用固件字符串与厂商开源许可页定位开源组件，再按库版本匹配 CVE（gSOAP → CVE-2017-9765 实例）](code-analysis-reverse-firmware-1day-open-source-fingerprint-cve-match.md) | verified | medium | 2026-12-20 |
| [嵌入式固件手工重打包 uImage：cpio+lzma 同字典重压、拼接 64 字节 uImage 头并重算 header/data CRC32（或 mkimage 生成），U-Boot TFTP 仅载入 SDRAM 验证](code-analysis-reverse-firmware-uimage-manual-repack-crc32-recompute-mkimage-sdram-test.md) | verified | high | 2026-12-15 |
| [某企业级路由器 `.all` 固件解包：qemu-aarch64 跑厂商 fw_unpacker 与 chacha20 解密，扫描 LZ4 legacy 块解出 cpio rootfs](code-analysis-reverse-firmware-arm64-router-fw-unpacker-chacha20-lz4-legacy-cpio.md) | verified | high | 2026-12-25 |
| [用 qiling 定制 TEEgris 系统调用模拟安全世界：从 libtzsl.so 提取 syscall 表、映射 Linux 实现、伪造 /sys/proc 与快照回放](code-analysis-reverse-firmware-qiling-teegris-syscall-emulation.md) | verified | high | 2026-11-11 |
| [自定义固件包 NOE-FWP 逆向：updater KDF 解 AES-256-CBC 载荷，恢复 Feistel/Digest/校验和三处被抹字段](code-analysis-reverse-firmware-custom-package-aes-kdf-field-recovery.md) | verified | high | 2026-11-05 |
| [路由器 goahead 固件 Web 漏洞挖掘流程：binwalk 拆包 → rcS 找服务 → QEMU 模拟 → 字符串交叉引用 websUrlHandlerDefine 定位自定义 handler 与 HNAP 函数表](code-analysis-reverse-firmware-goahead-websurlhandlerdefine-hnap-table-audit.md) | verified | high | 2026-12-20 |
| [车机/Android 固件 sparse system.img 拆包：解析 magic 与分块表取出镜像后 loop 挂载读取文件系统](code-analysis-reverse-firmware-android-sparse-system-img-split-loop-mount.md) | verified | medium | 2026-12-13 |
| [锐捷 EW 固件 QEMU mipsel 系统级仿真跑起 unifyframe-sgi：bind proc/dev + chroot 启 ubusd/lighttpd，再 gdbserver --attach 远程跟 Lua→libuflua→ufm_popen 链路](code-analysis-reverse-firmware-ruijie-ew-ex-qemu-mipsel-gdbserver-attach.md) | verified | medium | 2026-11-09 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
