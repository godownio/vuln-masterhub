# CTF Forensics

## 这层是什么

取证与流量分析。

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
| [1.2 MS/s 原始 PCM 转 WAV：频谱图 Morse 解出 Base32，掩码爆破频谱中的 RAR 密码](ctf-forensics-raw-pcm-spectrogram-morse-base32-rar.md) | verified | high | 2026-11-07 |
| [1bpp 帧缓冲二维码还原：88x88 位图逐行左移 2y 再整体左移 24 像素](ctf-forensics-1bpp-qr-row-shift-frame-recovery.md) | verified | high | 2026-11-06 |
| [4×4 打乱二维码按顺序重排并解码](ctf-forensics-qr-4x4-tile-reorder.md) | verified | high | 2026-11-06 |
| [ADS-B 报文 pcap 解码：pyModeS 提取 ICAO 与速度找最快飞机](ctf-forensics-adsb-pcap-pymodes-fastest-icao-md5.md) | verified | high | 2026-11-12 |
| [ANSI 终端控制序列模拟：从终端录像恢复被清屏/覆盖隐藏的 flag](ctf-forensics-ansi-terminal-emulator-screen-recovery.md) | verified | high | 2026-11-06 |
| [Arnold 猫脸变换逆变换：矩阵求逆 + 多轮还原 + a/b 参数爆破](ctf-forensics-arnold-cat-map-inverse-parameter-brute-force.md) | verified | high | 2026-11-06 |
| [BitLocker VHD 取证链 + RDP 位图缓存恢复：bitlocker2john/hashcat 哈希爆破解 VHD，bmc 缓存还原远程桌面画面取证](ctf-forensics-bitlocker-vhd-hashcat-rdp-bmc-cache-recovery.md) | verified | high | 2026-11-16 |
| [BitLocker 内存取证：Volatility 提取 FVEK + dislocker 离线挂载解密卷](ctf-forensics-bitlocker-fvek-memory-dislocker-mount.md) | verified | high | 2026-11-07 |
| [bkcrack -d 解出的条目仍是 raw deflate：Raw Inflate 还原内层 ZIP 后再处理口令](ctf-forensics-bkcrack-d-raw-inflate-nested-zip.md) | verified | high | 2026-11-06 |
| [BLE 流量取证：EIR 设备名/MAC 伪装识别与 HID 键盘注入命令还原（伪装耳机+影子管理员）](ctf-forensics-ble-eir-name-spoof-hid-injection-reconstruct.md) | verified | medium | 2026-12-10 |
| [C++ language server 索引 cache 文件还原源码：用 ccls::Deserialize 加载 cache 并以 ToString 导出 JSON，按 usr2func 的 spell/extent/comments 还原文本，借 int b 的 // flag is here 注释定位并从还原的 int 局部变量声明序列拼出 flag](ctf-forensics-cpp-langserver-cache-deserialize-tostring-source-comment-recover.md) | verified | medium | 2026-12-21 |
| [C/C++ language server 索引 cache 原始字节扫描：按 0x00 边界取前置可打印串，筛出 `int <字母>` 局部变量声明并按偏移排序，补全遗漏声明拼出 flag](ctf-forensics-langserver-cache-nul-scan-int-varname-reorder.md) | verified | medium | 2026-12-21 |
| [CAN pcap 干扰帧过滤 + 物理量解析：按 payload 唯一率找真实车速并哈希峰值帧号](ctf-forensics-can-signal-id-filter-speed-peak-frame-hash.md) | verified | high | 2026-11-06 |
| [CAN 重复帧末字节隐蔽信道：按 ID 过滤 pcap 提取隐藏数据还原 flag](ctf-forensics-can-repeated-frame-trailing-byte-covert-channel.md) | verified | high | 2026-11-06 |
| [candump 日志里成对提取 UDS 0x2E（WriteDataByIdentifier）请求与 0x6E 正响应，把请求帧第 4 字节起的负载按 UTF-8 解码即还原被写入的数据](ctf-forensics-can-uds-wdbi-request-response-pair-extract.md) | verified | high | 2026-11-08 |
| [Chrome DevTools 堆快照中搜索泄漏的 flag](ctf-forensics-chrome-heap-snapshot-flag-search.md) | verified | high | 2026-11-06 |
| [Cobalt Strike 流量解密（无 beacon_keys）：弱 RSA 公钥分解私钥，解 Cookie 元数据与任务](ctf-forensics-cobaltstrike-weak-rsa-metadata-task-decrypt.md) | verified | high | 2026-12-11 |
| [CS 任务回传中的嵌套 pcap 提取与 GoldSrc/CS1.6 mungify 流量还原](ctf-forensics-goldsrc-cs16-mungify-pcap-decode.md) | verified | medium | 2026-12-11 |
| [DeepSound 音频隐写：WAV 载体中提取隐藏文档与密码链](ctf-forensics-deepsound-audio-stego-extract.md) | verified | high | 2026-11-06 |
| [DNS A 查询子域携带 Base64 分片：固定偏移提取、去重拼接后还原命令会话与 flag](ctf-forensics-dns-a-base64-label-dedup-reassemble.md) | verified | medium | 2026-11-08 |
| [DNS TXT 两位编号分片重组 JAR：Java 校验器异或逆推](ctf-forensics-dns-txt-chunk-reassembly-jar-validator.md) | verified | high | 2026-11-06 |
| [DNS 隧道隐写：二进制子域名还原二维码口令 + 按事务 ID 分流 zip/PGP，私钥 rev+hex+rev 修复后解密](ctf-forensics-dns-binary-label-qr-password-transactionid-pgp.md) | verified | medium | 2026-11-09 |
| [Docker 容器配置 config.v2.json 的 Env 数组取证：镜像/磁盘中直接读容器环境变量里的密码与秘密](ctf-forensics-docker-container-config-v2-env-secret.md) | verified | high | 2026-12-10 |
| [DOCM 宏提取与去混淆：vbaProject.bin 中 Base64+XOR 0x23 还原 PowerShell 下载 URL](ctf-forensics-docm-vba-base64-xor-powershell-download-url.md) | verified | high | 2026-11-06 |
| [docx 当 ZIP 解压找包内隐藏文件：file 看出 Zip archive，7z x file.docx -oout 列出 word/… 之外的 flag.txt 直接读取](ctf-forensics-docx-zip-extract-extra-hidden-file.md) | verified | high | 2026-12-21 |
| [DOCX 解压取 customXml/item1.xml 注释中的 Base64 隐藏数据](ctf-forensics-docx-customxml-base64-comment.md) | verified | high | 2026-11-06 |
| [ext2 镜像损坏修复：file 认作 data、debugfs 报 Bad magic number in super-block 时，在超级块偏移 56 插入小端 0xEF53（53 EF）后识别为 ext2，挂载或 debugfs 取出文件](ctf-forensics-ext2-superblock-magic-insert-repair-mount.md) | verified | high | 2026-12-20 |
| [ext4 镜像未分配块 strings 残留：恢复口令、密钥与明文 flag](ctf-forensics-ext4-image-unallocated-strings-residual.md) | verified | high | 2026-11-06 |
| [FAT16 删除文件非连续簇恢复：按接口连续性拼接 4 段并 CRC32 校验，提取 Lua 状态机常量](ctf-forensics-fat16-deleted-noncontiguous-extent-recovery.md) | verified | high | 2026-11-05 |
| [FHIR Observation 生命体征隐写：血压四档编码四元符号 + GF(2) 仿射映射还原 flag](ctf-forensics-fhir-observation-base4-affine-stego.md) | verified | high | 2026-11-05 |
| [GOOSE 流量题：按 frame.len 筛异常帧长，取 goose.integer 字段 chr 拼接还原 Base32/Base64](ctf-forensics-goose-frame-len-integer-char-extraction.md) | verified | medium | 2026-12-10 |
| [HTA 多层 unescape 嵌套 + 大小写空格规避 → VBS 垃圾串注入 base64 → XSLT CDATA 字符位移：四层静态还原](ctf-forensics-hta-layered-unescape-to-vbs-charshift-defiller.md) | draft | medium | 2026-11-08 |
| [HTTP beacon gate.php + DNS A 记录定位 C2：从 pcap 提取目的 IP、Host 域名与端口](ctf-forensics-http-beacon-gate-php-dns-c2-extraction.md) | verified | high | 2026-11-06 |
| [HTTP C2 初始化 JSON 的 AES key/IV 与 PNG tEXt 命令通道取证](ctf-forensics-http-c2-aes-init-png-text-command-channel.md) | verified | high | 2026-11-06 |
| [HTTP Range 分片重组取证：Content-Range 回填 + MD5 校验 + 邮件线索恢复 SQLCipher 口令](ctf-forensics-http-range-fragment-reassembly-sqlcipher.md) | verified | high | 2026-11-06 |
| [HTTP 内嵌 pyc + 自定义 Base64 TCP 协议：tshark 提取 3333 流量还原命令输出](ctf-forensics-pcap-custom-base64-tcp-protocol.md) | verified | high | 2026-11-06 |
| [HTTP 单字节 Range 乱序下载重组：缺失字节用压缩包口令正确性爆破修复](ctf-forensics-http-single-byte-range-random-order-missing-byte-repair.md) | verified | high | 2026-11-16 |
| [HTTP 流量导出 zip → 已知前缀掩码爆破口令 → JPEG 尾部追加 docx(zip) → foremost 分离 → 伪加密修复 → Word 隐藏文字](ctf-forensics-pcap-http-zip-mask-brute-appended-docx-hidden-text.md) | verified | high | 2026-12-17 |
| [HTTP 流量未授权 API 审计：无认证头 + 200 + 业务数据，GET 405/POST 200 也算](ctf-forensics-http-unauth-api-audit.md) | verified | high | 2026-11-06 |
| [I/Q 文件 NBFM 解调 + Morse 数字密码：从 192kHz 采样恢复压缩包口令](ctf-forensics-nbfm-iq-morse-digit-password-zip.md) | verified | high | 2026-11-06 |
| [ICMP Echo Request payload 顺序拼接还原隐蔽文本](ctf-forensics-icmp-echo-payload-concatenation.md) | verified | high | 2026-11-06 |
| [ICMP Echo 数据长度隐写：按抓包顺序把每个包的 data_len 转成字符，拼出 Base64 串再解码](ctf-forensics-icmp-data-length-ascii-base64.md) | verified | high | 2026-12-14 |
| [ICMP TTL 隐写：64/65 映射二进制位还原 ASCII](ctf-forensics-icmp-ttl-bit-stego.md) | verified | high | 2026-11-06 |
| [ICMP Tunnel 解包：剥掉 ICMP payload 前 4 字节后写回以太网帧，dpkt 重写 pcap 还原内层流量（内层下载图片得 flag）](ctf-forensics-icmp-tunnel-strip-header-inner-ethernet-pcap.md) | verified | medium | 2026-12-19 |
| [ICMP 载荷坐标散点图：tshark -e data 导出 ICMP data 字段的 hex 解码成 (x,y)，直接 scatter 画点读出文字（DBSCAN 脚本只是干扰）](ctf-forensics-icmp-data-field-coordinates-scatter-plot-text.md) | verified | low | 2026-12-20 |
| [ICMP 隐蔽外带双层加密：EX1L 元数据 + PBKDF2 派生 + ChaCha20/AES-GCM + ScrambleSeed 乱序](ctf-forensics-icmp-double-layer-pbkdf2-shuffle-exfil.md) | verified | high | 2026-11-06 |
| [IEC 104 流量题：ASDU normval 中 Base64 相邻字符交换与按流/类型过滤还原 flag](ctf-forensics-iec104-asdu-normval-base64-adjacent-swap.md) | verified | high | 2026-12-10 |
| [IoT 入侵流量取证：从 HTTP 对象定位命令注入的 RCE 接口，抽取 TCP 流中的 ELF 载荷经沙箱定位回连地址](ctf-forensics-iot-pcap-rce-evidence-elf-sandbox-c2.md) | verified | high | 2026-12-12 |
| [ISO 启动层 isolinux.bin 偏移处隐藏 Base58 字符串](ctf-forensics-iso-isolinux-base58-hidden.md) | verified | high | 2026-11-06 |
| [JA3 与目的 IP 过滤日志分片：按时间戳拼接 5 字符载荷](ctf-forensics-ja3-flow-fragment-timestamp-reassembly.md) | verified | medium | 2026-11-06 |
| [JS 水印把 flag 编码成 29×29 二维码（841 = 29² 个 bool）：浏览器按 span 的 getBoundingClientRect 坐标裁 bmp 读每个字母的 RGB (a,b,c) 位拼回二维码，4 组候选取 OR 后 zxing 解码](ctf-forensics-js-watermark-qr-rgb-span-bmp-reconstruct.md) | verified | high | 2026-12-16 |
| [KeePass kdbx 密码库离线爆破：hashcat -m 13400 恢复主密码并读取横向凭据](ctf-forensics-keepass-kdbx-hashcat-master-crack.md) | verified | high | 2026-11-07 |
| [Kerberos keytab + GSSAPI subkey 手动解密 DCE/RPC Packet Privacy 分片，提取计划任务 XML](ctf-forensics-kerberos-dcerpc-packet-privacy-subkey-decrypt.md) | verified | high | 2026-11-06 |
| [Linux input_event 键盘记录还原：24 字节 struct + Shift 状态还原按键序列](ctf-forensics-linux-input-event-keylogger-decode.md) | verified | high | 2026-11-07 |
| [Linux 内存镜像 rootkit 排查：Volatility 自定义 Ubuntu profile + linux_lsmod 定位、linux_moddump 导出可疑内核模块逆向](ctf-forensics-linux-memory-rootkit-module-lsmod-moddump.md) | verified | medium | 2026-12-14 |
| [Linux 内存镜像恢复 RC4 加密文件：linux_find_file 导出为空时搜源码取硬编码双密钥，两层 RC4 解密](ctf-forensics-linux-memory-rc4-encrypted-file-source-key-recovery.md) | verified | medium | 2026-11-11 |
| [LSB 截图水印提取：时间戳种子 AES-CTR + 置换索引 + 3 次重复，暴力时间戳还原姓名工号](ctf-forensics-lsb-watermark-timestamp-aesctr-permutation.md) | verified | high | 2026-11-07 |
| [MIDI 多轨共享时钟隐写：note 事件异或寄存器 + 时间网格偏移还原隐藏消息](ctf-forensics-midi-shared-tick-register-stego.md) | verified | high | 2026-11-05 |
| [MMS/IEC 61850 流量题：fileOpen/fileRead 句柄关联提取 Base64 文件与 nameList 变量拼接](ctf-forensics-mms-iec61850-fileopen-fileread-invokeid-extract.md) | verified | high | 2026-12-10 |
| [Modbus 流量题：修复被篡改的 pcap 文件头尾，按功能码 3 逐帧取寄存器值转 ASCII 拼串解 MD5](ctf-forensics-modbus-register-ascii-md5-pcap-repair.md) | verified | high | 2026-12-14 |
| [Modbus/TCP 异常写寄存器定位：0x10 多寄存器写入 + IEEE754 浮点还原](ctf-forensics-modbus-write-register-ieee754-abnormal-value.md) | verified | high | 2026-11-06 |
| [Modbus/TCP 读保持寄存器载荷重建 PDF：口令爆破后提取隐藏文字](ctf-forensics-modbus-read-register-pdf-carve-password-hidden-text.md) | verified | high | 2026-11-07 |
| [MP3 尾部附加两色图 + 像素位流还原 ZIP + MP3Stego 空口令 + ROT47 转 JSFuck](ctf-forensics-mp3-appended-image-bitstream-mp3stego-jsfuck.md) | verified | high | 2026-11-14 |
| [Neo-reGeorg 换表 Base64 隧道流量解密：用已知 HTTP 请求头还原自定义字母表](ctf-forensics-neoreg-custom-base64-known-plaintext-alphabet-recovery.md) | verified | high | 2026-11-16 |
| [NTFS $LogFile 重命名时间线：从 USN/RENAME 记录恢复分段 flag](ctf-forensics-ntfs-logfile-rename-timeline-recovery.md) | verified | high | 2026-11-07 |
| [NTFS 镜像元数据取证：UTF-16LE 文件名残留 + MFT slack + ADS 恢复分段 flag](ctf-forensics-ntfs-mft-slack-ads-flag-segments.md) | verified | high | 2026-11-06 |
| [OOXML 隐藏文字藏 DES 密钥：docx 解压后在 word/document.xml 的白色字体与 w:vanish run 中读出 key/iv，解密同包加密附件](ctf-forensics-docx-hidden-text-run-des-key-iv.md) | verified | high | 2026-12-13 |
| [OPC UA 流量中分段 Base64 C2 结果重组：String 节点提取 + JSON 命令还原](ctf-forensics-opcua-string-segmented-base64-c2-results.md) | verified | high | 2026-11-06 |
| [OpenIGTLink POSITION 轨迹还原：剔除失真点后按 z 分层栅格化成 5×7 像素字体](ctf-forensics-openigtlink-position-trajectory-pixel-font.md) | verified | high | 2026-11-05 |
| [PCAP HTTP 上传攻击溯源：用 POST 并集 2xx 过滤定位 webshell 落地与使用，锁定攻击者 IP](ctf-forensics-pcap-post-2xx-upload-webshell-attacker-ip.md) | verified | high | 2026-12-13 |
| [PCAP HTTP 外传取证：从下载脚本提取 XOR key，解密 multipart 上传的 hex 数据](ctf-forensics-pcap-http-xor-exfil-key-recover.md) | verified | high | 2026-11-06 |
| [pcap shell 历史还原 base64 外传图片：nc 传输与 JPG 尾部 flag](ctf-forensics-pcap-shell-history-base64-nc-image-exfil.md) | verified | high | 2026-11-06 |
| [pcap 与 PHP session 文件关联审计：非管理员用他人 search_id 查询的水平越权](ctf-forensics-pcap-php-session-search-id-idor-audit.md) | verified | high | 2026-11-07 |
| [PCAP 中 IRC DCC 传输加密 7z：Base64 口令 + 嵌套 pcap 追踪 TCP 流](ctf-forensics-pcap-irc-dcc-nested-archive-password.md) | verified | high | 2026-11-06 |
| [PCAP 中 RTP 语音导出与 Whisper 转写：八进制数字串还原 7z 密码](ctf-forensics-rtp-pcap-audio-whisper-octal-7z.md) | verified | high | 2026-11-07 |
| [PCAP 噪声分层取口令：组播 Base64 口令 + HTTP JSON AES ZIP + RGB-LSB 位流](ctf-forensics-pcap-multicast-base64-password-aes-zip-rgb-lsb.md) | verified | high | 2026-11-06 |
| [PCAP 导出 HTTP 上传的加密 webshell：用脚本内置 SM4 实现、key 与密文解密还原 flag](ctf-forensics-pcap-http-sm4-webshell-decrypt.md) | verified | medium | 2026-11-07 |
| [PCAP 流量取证 grep 关键字/文件魔数找回隐藏编码文件：MMS fileOpen flag.txt 拿不到内容时 grep -a 搜 .png 命中 base64 PNG 码解码得 flag](ctf-forensics-pcap-grep-keyword-file-magic-base64-png-mms.md) | verified | medium | 2026-12-15 |
| [PCAP 还原 WiFi 入侵链：EAPOL 握手、LuCI 后台爆破、DNS 劫持与反弹 shell](ctf-forensics-pcap-wifi-router-takeover-chain.md) | verified | high | 2026-11-06 |
| [PCAP 里 HTTP 上传字段的 base64 密码解不开：按上传报文格式定位真实起始偏移，去掉前 N 字符再解](ctf-forensics-pcap-http-upload-field-offset-base64-password.md) | verified | medium | 2026-11-08 |
| [PDF 扫描件嵌入图像批处理：contact sheet 定位竖排低对比 flag 条带](ctf-forensics-pdf-embedded-images-contact-sheet-vertical-strip.md) | verified | high | 2026-11-06 |
| [PKZIP 传统加密密钥调度逆向：由 Key0/Key1/Key2 反推密码（bkcrack -r）](ctf-forensics-pkzip-key-schedule-reverse-password.md) | verified | high | 2026-11-06 |
| [PLC 固件容器与 OT 流量取证：段熵筛真段、CRC-16 剔除伪造密钥帧、槽位状态三重裁决](ctf-forensics-plc-firmware-container-nwlp-crc-slot-adjudication.md) | verified | high | 2026-11-06 |
| [PNG IHDR 宽高 CRC32 爆破：文件头整体减一还原 + 正确宽高恢复](ctf-forensics-png-ihdr-width-height-crc32-brute-force.md) | verified | high | 2026-11-06 |
| [PNG LSB 内嵌 FAT12 软盘镜像：zsteg b8 平面提取磁盘 + testdisk/FTK 恢复 _LAG.ICO 取 flag](ctf-forensics-png-lsb-embedded-fat12-disk-testdisk.md) | verified | medium | 2026-11-12 |
| [PNG LSB 进阶隐写：行优先无结果时改用列优先 yx 扫描，短载荷用编码特征而非可打印率判定](ctf-forensics-png-lsb-column-major-scan-order.md) | verified | high | 2026-11-06 |
| [PNG LSB 隐写提取下载 URL 与 OpenPGP 公钥：zsteg 多通道扫描并按大小比对释放载荷](ctf-forensics-png-lsb-zsteg-download-url-openpgp-payload.md) | verified | medium | 2026-11-08 |
| [PNG 双水印提取：G 通道 DWT-QIM + B 通道 DCT-SVD，用明文图作参照差分还原隐藏消息](ctf-forensics-dwt-qim-gchannel-dct-svd-bchannel-dual-watermark.md) | verified | medium | 2026-12-10 |
| [PNG 尾部 IEND 之后附加一句话木马/脚本的识别：末 8 字节校验与尾部载荷提取](ctf-forensics-png-iend-appended-webshell-audit.md) | verified | high | 2026-11-07 |
| [PNG 条形码多通道取数重建 21×21 QR：Comment/首行红通道 LSB 与 6 位 hex 低 21 位](ctf-forensics-barcode-png-multichannel-qr-row-rebuild.md) | verified | high | 2026-11-06 |
| [PNG 蓝通道 8×8 DCT QIM 提取隐藏 pyc，再按 alpha LSB 与循环 XOR 还原明文](ctf-forensics-png-dct-qim-blue-channel-pyc-alpha-lsb.md) | verified | high | 2026-11-06 |
| [S7/COTP 流量题：按 COTP PDU 类型分布定位异常连接请求，在 TSAP 参数中找隐藏字符串](ctf-forensics-s7comm-cotp-pdu-type-tsap-hidden-string.md) | verified | high | 2026-12-14 |
| [S7COMM pcap 按 TCP 校验和筛出未篡改分组：拼接有效载荷 hex→base32 还原 flag](ctf-forensics-s7comm-tcp-checksum-valid-packet-filter.md) | verified | medium | 2026-11-08 |
| [S7comm 流量题：resp.data 二进制/十六进制提取与按 ROSCTR/返回码过滤异常指令](ctf-forensics-s7comm-resp-data-binary-hex-abnormal-filter.md) | verified | high | 2026-12-10 |
| [Shadowsocks 流量解密：按 8388 默认端口识别 Shadowsocks，导出 TCP 流加密 Data，用已知密码与加密方式调源码 encrypt.py 的 Encryptor.decrypt 还原明文](ctf-forensics-shadowsocks-pcap-known-password-encryptor-decrypt.md) | verified | high | 2026-12-22 |
| [SMTP pcap 取证：提取 MIME 附件 Base64、口令与分段 PDF 重组](ctf-forensics-smtp-pcap-mime-attachment-reassembly.md) | verified | high | 2026-11-07 |
| [SNOW 空白隐写 + binwalk 尾随 ZIP + ZipCrypto 明文攻击](ctf-forensics-snow-whitespace-binwalk-known-plaintext-zip.md) | verified | high | 2026-11-06 |
| [SOC 编排日志取证：DNS 隧道 + base32 分片外泄 PAT 与 git 配置劫持链](ctf-forensics-soc-dns-tunnel-base32-pat-exfil.md) | verified | high | 2026-11-06 |
| [SQLite Freeblock 链表隐写：sys_config 入口指针 + 大端节点 + 页号 XOR 还原隐藏 SQL](ctf-forensics-sqlite-freeblock-linked-list-page-xor.md) | verified | high | 2026-11-06 |
| [SQLite WAL 旧 frame 恢复被删记录：不要用 sqlite3 直接打开（会 checkpoint 截断 WAL）；解析 WAL 头/frame 取 frame0 旧 leaf 页（type 0x0D）cell → 78 DA zlib 流 → canonical JSON，按 session_tag 与 prev_hash→self_hash 串链](ctf-forensics-sqlite-wal-old-frame-deleted-record-zlib-json-chain.md) | draft | high | 2026-12-25 |
| [SQLite 外壳内嵌 GZIP/TAR/LevelDB：伪装数据库的递归解包](ctf-forensics-fake-sqlite-embedded-gzip-tar-leveldb.md) | verified | high | 2026-11-06 |
| [SSTV 慢扫描电视音频解码：从 WAV 还原图片与密码](ctf-forensics-sstv-audio-image-decode.md) | verified | high | 2026-11-06 |
| [Task Scheduler RPC 流量提取计划任务：Description 字段承载 Base64 外带文件](ctf-forensics-task-scheduler-rpc-description-exfil.md) | verified | high | 2026-11-06 |
| [TCP payload 序号化 8-bit 记录取最低位：按嵌入序号重排 392 bit 还原隐藏文本](ctf-forensics-tcp-payload-indexed-lsb-bitstream.md) | verified | high | 2026-11-07 |
| [TCP 流量中明文口令作 key + 服务端魔改 RC4（PRGA 密钥流后再逐字节异或常量）解密 0x22 字节密文取 flag](ctf-forensics-tcp-plaintext-password-key-custom-rc4-xor-decrypt.md) | verified | high | 2026-12-13 |
| [TCP 紧急指针隐写：URG 标志与 16 位 urgent_pointer 一一对应，ASCII 拼 base64](ctf-forensics-tcp-urgent-pointer-covert-channel.md) | verified | high | 2026-11-06 |
| [TCP 载荷末两字节十六进制拼接重建 ZIP：另一条流量里的明文口令解压取 flag](ctf-forensics-tcp-payload-tail-two-bytes-zip-rebuild.md) | verified | high | 2026-11-07 |
| [Thumbs.db 缩略图缓存恢复已删除图片：从磁盘镜像提取 Explorer 缩略图流](ctf-forensics-thumbs-db-deleted-image-thumbnail-recovery.md) | verified | high | 2026-11-07 |
| [TLS keylog 解密 pcap：从流量中提取 SSLKEYLOGFILE 并导入 Wireshark 还原 HTTP](ctf-forensics-tls-keylog-pcap-decrypt.md) | verified | high | 2026-11-07 |
| [Tomcat 管理面板入侵 pcap 还原：nmap SYN 扫描 → gobuster → /admin Basic 认证 → WAR 上传 → 反弹 shell/计划任务](ctf-forensics-tomcat-manager-pcap-scan-basic-war-reverse-shell.md) | verified | high | 2026-11-11 |
| [TrueCrypt 内存镜像主密钥提取：进程/命令行定位 + 密钥搜索 + 挂载加密卷](ctf-forensics-truecrypt-memory-key-mount.md) | verified | high | 2026-11-06 |
| [UDP 流量题：统计 payload 长度出现频次找只出现一次的异常包（12/89/104/105/131/137），检查 131/137 包内 hex 串转 ASCII 得 flag](ctf-forensics-udp-payload-length-frequency-anomaly.md) | verified | medium | 2026-12-15 |
| [UDP 载荷 AES-ECB：16 字节帧头异或 0xFF 作 key，解密 OLE2 宏 hex 再 XOR 爆破](ctf-forensics-udp-aes-ecb-key-header-xor-ole2-macro.md) | verified | high | 2026-11-08 |
| [USB HID 键盘流量还原击键：参考 pcap 建立 Shift/非 Shift 键位映射](ctf-forensics-usb-hid-keyboard-reference-mapping.md) | verified | high | 2026-11-07 |
| [USB 抓包还原 TSC 标签打印机输出：Wireshark 找超大的 URB_BULK 数据，解析 TSPL 的 BAR x,y,w,h 与 BITMAP x,y,w,h,mode,<hex>，用 PIL 按矩形 + 26×48 位图（每字节按 8 bit 展开、镜像翻转）还原 flag](ctf-forensics-tspl-printer-usb-capture-bar-bitmap-reconstruct.md) | verified | high | 2026-12-16 |
| [USB 数位板（digitizer）流量还原手绘图案：usbdata 中 x/y 各为 2 字节小端坐标 + 压力字节，按压力阈值用 turtle 控制抬笔/落笔重绘出隐藏 flag](ctf-forensics-usb-digitizer-coordinates-pressure-turtle-draw.md) | verified | medium | 2026-12-19 |
| [VeraCrypt AES-XTS 数据区手动解密：已知 master key 按扇区还原裸盘](ctf-forensics-veracrypt-aes-xts-manual-sector-decrypt.md) | verified | high | 2026-11-06 |
| [VeraCrypt 卷伪装为 flag.txt + key.jpg 作 keyfile 挂载，提取流量包取 flag](ctf-forensics-veracrypt-keyfile-mislabeled-container.md) | verified | high | 2026-11-12 |
| [VeraCrypt 隐藏卷取证：vmdk 用 7z 提取 FAT 容器、主/备用双密码分别进入外层与隐藏卷、WinHex 扇区级读已解锁卷](ctf-forensics-veracrypt-hidden-volume-vmdk-7z-winhex.md) | verified | medium | 2026-11-12 |
| [VMware 加密虚拟机 vmx 字典爆破：pyvmx-cracker 解加密 VM，encryptedVM.guid 残留行导致失败的修复](ctf-forensics-vmware-vmx-encrypted-vm-dictionary-crack.md) | verified | medium | 2026-11-12 |
| [VMware 加密虚拟机文件组修复：vmss 改名配 vmem、vmdk 密钥头移植后移除加密取明文内存镜像](ctf-forensics-vmware-encrypted-vm-vmss-vmdk-key-header-transplant.md) | verified | medium | 2026-11-17 |
| [Volatility clipboard 插件恢复剪贴板明文：CF_UNICODETEXT 内容作为古典/中文编码密钥解出 flag](ctf-forensics-volatility-clipboard-plugin-key-recovery.md) | verified | high | 2026-12-12 |
| [Volatility filescan 定位用户壁纸文件，按 cmdscan 提示做 Atbash 解码](ctf-forensics-volatility-filescan-wallpaper-atbash-cmdscan.md) | verified | medium | 2026-11-08 |
| [Volatility memdump 记事本进程提取 Edit 控件明文：从 notepad.exe 内存 dump 搜链接/提取码/flag](ctf-forensics-memdump-notepad-edit-control-plaintext.md) | verified | medium | 2026-11-12 |
| [Volatility volshell 恢复进程 PoolTag：psxview 取物理偏移后按 _OBJECT_HEADER/可选头/对齐偏移回溯 _POOL_HEADER](ctf-forensics-volatility-pooltag-object-header-offset.md) | verified | medium | 2026-12-10 |
| [Volatility windows 插件定位窗口所属进程：explorer.exe memdump 后 foremost 按签名分离已打开图片（缩略图缓存取证）](ctf-forensics-volatility-windows-plugin-explorer-memdump-foremost.md) | verified | medium | 2026-11-12 |
| [Volatility 发现 sys_read hook 后从 sftp-server 进程堆恢复已删除内核模块：linux_proc_maps + linux_dump_map 挖出 .ko 复现加载](ctf-forensics-volatility-deleted-lkm-heap-recovery.md) | verified | medium | 2026-12-14 |
| [Volatility2 cmdline/cmdscan/consoles 三件套：从内存恢复命令行输入与控制台输出，dump 恶意脚本定位 base64 秘密](ctf-forensics-volatility-cmdscan-consoles-command-history.md) | verified | high | 2026-11-13 |
| [Volatility2 iehistory/chromehistory 提取浏览器历史：file:// 访问记录、下载链接与 pastebin/邮箱线索链](ctf-forensics-volatility-iehistory-chromehistory-browser-clues.md) | verified | high | 2026-11-13 |
| [Volatility2 imageinfo 无 profile 建议时用 Volatility3 windows.info 读内核版本回退选择 profile](ctf-forensics-volatility2-imageinfo-no-profile-windows-info-fallback.md) | verified | medium | 2026-11-17 |
| [Volatility2 lsadump 从内存镜像恢复 Winlogon 自动登录明文密码与 LSA secret](ctf-forensics-volatility2-lsadump-defaultpassword-autologon.md) | verified | high | 2026-11-17 |
| [Volatility2 mftparser 从内存镜像恢复已删除文件：$MFT 记录常驻 $DATA 直接读出删除文本 flag](ctf-forensics-volatility-mftparser-deleted-file-recover.md) | verified | high | 2026-11-13 |
| [Volatility2 screenshot 插件从内存镜像恢复桌面截图：多 GDI 会话 WinSta0 位图 dump 读窗口内 flag 与线索](ctf-forensics-volatility-screenshot-desktop-recover.md) | verified | medium | 2026-11-12 |
| [WAV 未知 RIFF 块 ID 9E 97 BA 2A 识别 OurSecret 隐写，用密码提取隐藏文件](ctf-forensics-wav-oursecret-unknown-riff-chunk.md) | verified | medium | 2026-12-10 |
| [WAV 第二位 LSB 取出反转 pcap：ICMP TTL 高 2 位每包 2bit 拼出 ASCII](ctf-forensics-wav-lsb-reversed-pcap-icmp-ttl-top2bit.md) | verified | high | 2026-12-10 |
| [WAV 频域 8 频点并行 FSK 隐写：每 0.1s 用 8 个频率的开关还原 1 字节](ctf-forensics-wav-multifrequency-8bit-block-fsk-stego.md) | verified | high | 2026-11-06 |
| [wbStego4open PDF 隐写提取：用 wbStego4open 载入 stego.pdf → Decode → 选目标文件 → 密码（可空）→ 保存出 flag.txt](ctf-forensics-wbstego4open-pdf-decode-extract.md) | verified | medium | 2026-12-21 |
| [Web 开放目录泄露 .bash_history：从命令历史还原攻击者 TTP 并取出 base64 编码的 C2 凭据](ctf-forensics-web-open-dir-bash-history-ttp-replay.md) | verified | medium | 2026-11-08 |
| [Web 日志取证还原 base64 eval webshell 通信：mod_dumpio 提取请求体中的图片与加密压缩包，盲水印解码得口令](ctf-forensics-dumpio-webshell-log-blindwatermark-zip-password.md) | verified | medium | 2026-12-12 |
| [WebP RIFF 自定义 chunk 隐写提取：按 chunk 遍历与奇数字节对齐取出 ECH0 载荷](ctf-forensics-webp-riff-custom-chunk-ech0-extraction.md) | verified | high | 2026-11-06 |
| [WebShell 流量取证：由 ViewMore.php 写出的 d00r.php 后门 + POST 中 base64 加密 ZIP 与同流密码还原攻击者写入文件](ctf-forensics-webshell-generated-backdoor-base64-zip-in-http-stream.md) | verified | high | 2026-11-13 |
| [Windows 便签取证：volatility filescan 提取 .snt 文件 + 磁盘找密钥文件 + OpenSSL Salted AES 解密](ctf-forensics-windows-sticky-notes-snt-memory-openssl-aes.md) | verified | medium | 2026-11-12 |
| [Windows 内存镜像 RDP 入侵取证：netscan 定位 3389 跳板地址 + rdpclip 启动时间按时区还原登录时刻](ctf-forensics-memory-rdp-netscan-jump-rdpclip-login-time.md) | verified | high | 2026-12-12 |
| [Windows 镜像取证链：VMDK 头 KDMV 修复 + Windows Ink 便签 Sketchpad 泄露 BitLocker 密码 + 启动脚本自删 VeraCrypt 容器 + NTFS ADS 藏 zip 密码 + MySQL auth_secret base64 藏 flag](ctf-forensics-windows-image-vmdk-bitlocker-veracrypt-selfdelete-ads-mysql-chain.md) | verified | medium | 2026-12-15 |
| [Windows 镜像离线 SAM/SYSTEM 蜂巢提取 NTLM 并掩码爆破：6 位纯数字口令秒破](ctf-forensics-windows-sam-system-offline-ntlm-mask-crack.md) | verified | high | 2026-11-06 |
| [Wine Foxmail 邮件取证：移植 Storage/FMStorage.list 到本地 Foxmail 读邮件，每日字符串+四位掩码爆破附件密码](ctf-forensics-wine-foxmail-storage-transplant-mail-password.md) | verified | high | 2026-12-10 |
| [Wireshark FTP 流量取证：控制通道(FTP/21)与数据通道(FTP-DATA)分离，PORT 主动模式下服务端从 20 端口回连客户端数据端口，RETR/LIST 走 FTP-DATA，在 FTP-DATA 包导出分组字节流还原传输文件](ctf-forensics-wireshark-ftp-port-active-ftpdata-export-file.md) | verified | medium | 2026-12-21 |
| [Wireshark 分析 FTP 爆破流量：ftp.response.code==230 定位成功登录并追踪 TCP 流读出 USER/PASS 明文；ftp.request.command=="PASS" + 捕获文件统计计数得尝试次数](ctf-forensics-wireshark-ftp-brute-230-stream-pass-count.md) | verified | high | 2026-12-21 |
| [Wireshark 解密 WPA2 无线抓包：口令+SSID 经 WPA-PSK (Raw Key) Generator 派生 256 位 PSK 后填进 IEEE 802.11 Decryption Keys（wpa-psk），并用 EAPOL Key Message 1/4–4/4 定位四次握手与完成时间](ctf-forensics-wireshark-wpa2-psk-decryption-keys-eapol-handshake.md) | verified | high | 2026-12-21 |
| [Wireshark 还原端口扫描流量：大量 SYN 后对端回 SYN/ACK 即端口开放（21/22/80），http 过滤看有无 200 判断目录扫描结果，FTP banner/SSH 版本串佐证](ctf-forensics-wireshark-syn-scan-open-port-http-200.md) | verified | high | 2026-12-21 |
| [Word DOCM VBA 工程密码保护绕过：篡改 DPB 标记 + olevba 提取并改写 Decode 调用取明文](ctf-forensics-docm-vba-project-password-dpb-bypass.md) | verified | high | 2026-11-06 |
| [Word 宏三段载荷：VBA XOR+Base64 解出 PowerShell，-EncodedCommand 解码后再 Deflate 解压取出最终脚本](ctf-forensics-docm-vba-xor-powershell-encodedcommand-deflate.md) | verified | high | 2026-11-07 |
| [Word/WPS 隐藏文字显示：文档打开只见提示语时，在「选项 → 视图 → 格式标记」勾选「隐藏文字」，被设为隐藏属性的文字（OOXML 的 w:vanish run）即显出](ctf-forensics-word-wps-hidden-text-view-option-reveal.md) | verified | high | 2026-12-21 |
| [WSL ext4.vhdx 离线取证：挂载虚拟磁盘读取 bash_history 与模型部署配置](ctf-forensics-wsl-ext4-vhdx-offline-inspect.md) | verified | medium | 2026-11-06 |
| [XM 模块音乐渲染 WAV 后按窗口峰值还原比特流](ctf-forensics-xm-module-peak-window-bitstream-stego.md) | verified | medium | 2026-11-06 |
| [zip2john $pkzip$ 哈希 + 已知密码：直接解密 ZipCrypto 流恢复压缩包内容](ctf-forensics-zip2john-pkzip-hash-zipcrypto-stream-decrypt.md) | verified | high | 2026-11-06 |
| [ZipCrypto 已知明文攻击：用 PNG 文件头 16 字节 bkcrack 恢复密钥](ctf-forensics-zipcrypto-png-header-known-plaintext-bkcrack.md) | verified | high | 2026-11-07 |
| [从 exim4 mainlog/rejectlog 识别 CVE-2010-4344 利用：message too big + 超长 Header 中重复 ${run{...}} 展开 wget/perl 命令](ctf-forensics-exim-mainlog-rejectlog-cve-2010-4344-run-expansion.md) | verified | medium | 2026-12-17 |
| [从 pcap 判断服务器已被入侵：回放大 HTTP 响应页面识别某文件共享 Web 服务 7.2，乱码超长 GET（4 段重组 4503 字节）即溢出 payload，随后服务器主动反连攻击机 8888 端口并接收大量 1514 字节数据](ctf-forensics-pcap-http-malformed-payload-reverse-connection-compromise.md) | verified | medium | 2026-12-21 |
| [从 pcap 按业务请求顺序还原栈式 VM 后门指令并解密 payload](ctf-forensics-pcap-http-order-vm-opcode-reconstruction.md) | verified | high | 2026-11-06 |
| [从 Windows 内存镜像恢复 WiFi 配置文件与 PSK：Wlansvc keyMaterial + GUID 压缩包口令，airdecap-ng 解密 WPA 抓包](ctf-forensics-wifi-wlansvc-profile-psk-airdecap.md) | verified | high | 2026-11-17 |
| [从窗口对象恢复口令：calc 进程 memdump+GIMP 读显示值，windows 插件按值检索窗口名 hex 串转 ASCII](ctf-forensics-window-title-hex-credential-recovery.md) | verified | medium | 2026-12-12 |
| [修改 JPEG SOF 段高度字段恢复被裁切的下半部分：图中藏口令解压取 flag](ctf-forensics-jpeg-sof-height-increase-cropped-content.md) | verified | medium | 2026-12-12 |
| [像素 R/B 通道拼 16 位码元：还原 UTF-16/Unicode 隐藏文本](ctf-forensics-pixel-rb-channel-utf16-codepoint.md) | verified | high | 2026-11-06 |
| [光棱坦克隐写：灰度分段 + 对角线交错像素分离（支持多图与彩色）](ctf-forensics-prism-tank-grayscale-band-diagonal-interleave.md) | verified | medium | 2026-11-06 |
| [内存取证：dump 运行中的 DumpIt 进程内存恢复未完成镜像，carve 压缩包后用图片文字掩码爆破口令](ctf-forensics-memory-dumpit-running-process-image-carve-mask-brute.md) | verified | medium | 2026-12-14 |
| [内存镜像关键词搜索：按 UTF-8/UTF-16 编码定位明文 flag](ctf-forensics-memory-image-flag-keyword-search.md) | verified | medium | 2026-11-07 |
| [内存镜像取环境变量密钥与加密脚本：volatility envars/filescan 复原 AES-EAX+OAEP 数据链并按口令列 RC4 解密](ctf-forensics-memory-envars-key-aes-eax-oaep-recover.md) | verified | medium | 2026-12-12 |
| [内存镜像恢复容器身份三要素：dumpregistry 导出 hive + WRR 读主机名/系统版本 + filescan 取登录用户名](ctf-forensics-memory-dumpregistry-wrr-host-version-user.md) | verified | medium | 2026-11-17 |
| [内存镜像按「flag 前缀的 Base64」搜索：Win10 浏览器搜索历史把 base64(flag{...) 当查询词留在内存，grep 即得整段](ctf-forensics-memory-base64-prefix-browser-history-flag.md) | verified | high | 2026-11-08 |
| [内存镜像按进程内存块提取客户端登录凭据：邮箱正则定位 + accountname/password 字段搜索](ctf-forensics-memory-process-block-credential-email-field-search.md) | verified | medium | 2026-11-17 |
| [内存镜像识别同名伪装木马：pstree 子进程树/创建时间差异 + netscan 回连端口 + 样本 dump 动态验证](ctf-forensics-memory-same-name-process-wow64-child-c2-masquerade.md) | verified | medium | 2026-11-17 |
| [内存镜像跨证据口令链：hashdump NTLM/envars/图片文字/前序 flag 的 SHA1 作为压缩包与 KeePass 口令](ctf-forensics-memory-cross-artifact-password-chain.md) | verified | high | 2026-11-13 |
| [加密 Office 文档离线破解：office2john 提取校验哈希后字典/掩码爆破](ctf-forensics-office-doc-password-office2john-hashcat.md) | verified | medium | 2026-11-06 |
| [加密 VirtualBox 虚拟机与 LUKS 磁盘离线破解：pyvboxdie-cracker 爆破 VDI KeyStore + bruteforce-luks 爆破 /dev/sda](ctf-forensics-vbox-vdi-keystore-luks-dictionary-crack.md) | verified | medium | 2026-11-12 |
| [十六进制 PNG 流重组：QR 码链与 base64 解码](ctf-forensics-hex-png-stream-qr-chain-base64.md) | verified | high | 2026-11-06 |
| [华为手机备份解密：内存镜像定位自解压备份包，kobackupdec 用改造后的口令解 images0.tar.enc 取图片 flag](ctf-forensics-huawei-backup-images0-enc-kobackupdec.md) | verified | high | 2026-11-17 |
| [单频正弦波逐字符音频：按 0.12s 分段 FFT 主频还原字符](ctf-forensics-audio-per-char-single-frequency-fft.md) | verified | high | 2026-11-06 |
| [双灰度像素二值隐写：128/129 映射 0/1 还原 flag](ctf-forensics-two-tone-gray-128-129-binary.md) | verified | high | 2026-11-06 |
| [图片 R 通道 mod 10 特征 + 给定 MLP 推理：从隐写图恢复 ASCII flag](ctf-forensics-image-r-channel-mod10-mlp-decode.md) | verified | high | 2026-11-06 |
| [图片隐写多阶段链：EXIF ROT13 提示 → steghide 取加密 zip → john 爆破 → 二进制 leet 口令](ctf-forensics-cinnamon-image-steghide-zip-binary-leet-chain.md) | verified | medium | 2026-11-06 |
| [图片题三段链：Aztec 条码读出压缩包口令 → 解包后图片尾部叠加 PNG/TIFF/Zlib → 分离出 PNG 并按 CRC 重算修复被改的宽高](ctf-forensics-aztec-barcode-password-appended-image-carve-png-ihdr-height-fix.md) | verified | medium | 2026-11-07 |
| [坐标文本重绘点阵图：gnuplot 或 PIL 按 (x,y) 逐点画白恢复二维码/flag 图](ctf-forensics-coordinate-points-replot-qr-image.md) | verified | high | 2026-12-12 |
| [多块等大磁盘镜像按条带重组：R-Studio 虚拟 RAID 拼阵列恢复 ext4，取 key 图与 VeraCrypt 容器](ctf-forensics-multi-image-virtual-raid-veracrypt-key.md) | verified | medium | 2026-12-12 |
| [多层 PNG/WAV 隐写链：XMP 掩码口令 + 尾部逆序 nibble 交换 ZIP + 频谱字符表 + 伪造 IHDR 高度与 G^A 低位迷宫](ctf-forensics-multilayer-png-wav-spectrogram-maze-stego.md) | verified | high | 2026-11-06 |
| [多层隐写串联：foremost 从图片拆出多个文件，加密 zip 爆破得 outguess 口令 → outguess -k 解图得下一把钥匙 → MP3Stego 解 mp3 得 flag](ctf-forensics-foremost-zip-outguess-mp3stego-key-chain.md) | verified | high | 2026-12-15 |
| [多接口脱敏数据关联还原身份链：手机号爆破 + 姓名/生日/身份证/邮箱/IP 交叉匹配](ctf-forensics-multi-api-masked-pii-correlation.md) | verified | high | 2026-11-06 |
| [多证书 TLS 流量解密：RSA 参数 n 匹配证书、tshark 导入私钥、JWT 与请求体身份不一致统计越权](ctf-forensics-tls-rsa-cert-match-tshark-jwt-body-mismatch.md) | verified | high | 2026-11-06 |
| [工控蜜罐日志分析：正则提取来源 IP 去重后 nslookup 反查，按非 NXDOMAIN 结果定位扫描源域名（scan-42.security.ipip.net）](ctf-forensics-honeypot-log-ip-reverse-dns-scanner-domain.md) | verified | medium | 2026-12-15 |
| [已知密钥文件异或恢复 PNG：再按 10×10 大像素块转二进制](ctf-forensics-xor-known-key-large-pixel-block.md) | verified | high | 2026-11-06 |
| [幻影坦克隐写：PNG Alpha 混合双图公式与棋盘格像素分离](ctf-forensics-mirage-tank-alpha-two-image-checkerboard.md) | verified | high | 2026-11-06 |
| [幻影坦克隐写：RGBA 字节流 2-bit pair 与奇偶校验还原隐藏图/密码](ctf-forensics-phantom-tank-rgba-2bit-pair-parity.md) | verified | medium | 2026-11-06 |
| [循环异或加密的 PNG：用已知明文（8 字节魔数 + IHDR 长度/类型，共 16 字节）反推重复密钥，再整文件异或解密](ctf-forensics-repeating-xor-png-header-key-recovery.md) | verified | high | 2026-11-08 |
| [循环异或的 WAV/RIFF 头：第 4–8 字节是文件长度而非常量，用密文自身长度（XOR 不改变长度）补出该字段，凑齐 16 字节已知明文反推出可读的密钥串](ctf-forensics-repeating-xor-wav-riff-size-field-derived-key.md) | verified | high | 2026-11-09 |
| [微信 PC 聊天数据库加密取证：内存/镜像中取 wechat.db 与 32 字节密钥，WeChatUserDB 解密后查聊天记录得 flag](ctf-forensics-wechat-db-key-wechatuserdb-decrypt.md) | verified | high | 2026-12-12 |
| [批量 PDF 钓鱼链接提取：Annotation URI + 正文 URL + redirect 参数域名白名单与 MD5](ctf-forensics-pdf-annotation-redirect-phishing-url-extraction.md) | verified | high | 2026-11-06 |
| [损坏磁盘镜像中的残缺 PNG 手工雕刻与拼接：WinHex 按 49 48 44 52（IHDR）定位两处 PNG，补全缺失的 PNG 文件头(89 50 4E 47 0D 0A 1A 0A)与 IEND 尾，再把两张只显示半段文字的残片叠合读出 flag](ctf-forensics-png-fragment-manual-carve-fill-header-iend-stitch.md) | verified | high | 2026-12-20 |
| [数据泄露溯源：从 PCAP 还原前端 AES 加密的登录口令 + 内存镜像定位异常外联进程](ctf-forensics-pcap-frontend-aes-login-password-and-memory-anomalous-process-trace.md) | verified | medium | 2026-11-08 |
| [无密码 SNOW 空白隐写提取 XOR key，Hex + XOR 解出隐藏内容](ctf-forensics-snow-passwordless-xor-key-hex-decode.md) | verified | high | 2026-12-13 |
| [日志异常字段中的分段 Base64 提取拼接还原 flag](ctf-forensics-log-field-base64-fragments.md) | verified | high | 2026-11-06 |
| [残缺二维码用已知明文补丁修复：格式信息解出 ECC Q 与掩码 7，读数据模块反掩码，按字节模式补已知 flag 格式再重掩码扫码](ctf-forensics-qr-erased-data-known-plaintext-patch-remask.md) | verified | medium | 2026-12-20 |
| [残缺的一维条形码：在画图中用矩形选区复制一段完好条纹、Ctrl+上下键平移补齐缺口，再用 BcTester 扫码](ctf-forensics-broken-barcode-stripe-duplicate-repair.md) | verified | high | 2026-12-20 |
| [每行一包的十六进制文本重组 pcapng：scapy wrpcap 还原后追踪 TCP 流，把载荷里的 JFIF 段导出为图片](ctf-forensics-hexlines-wrpcap-tcpstream-jpeg.md) | verified | high | 2026-11-08 |
| [注册表编号值交替偏移：1-26 单字符值按奇偶 +7/-6 还原](ctf-forensics-registry-numbered-values-alternating-shift.md) | verified | high | 2026-11-06 |
| [流量包尾部逆序 7z + steghide 密钥 + 时间戳平方动态 KEY 逐层解出 flag](ctf-forensics-reversed-7z-steghide-timestamp-squared-dynamic-key.md) | verified | high | 2026-11-07 |
| [海量视频语料中检索隐藏 flag：发布时间排序 + 逐帧 OCR/VLM 扫描](ctf-forensics-video-corpus-frame-ocr-vlm-flag-search.md) | verified | high | 2026-11-07 |
| [皮亚诺分形曲线像素置乱还原：按 peano(n) 遍历坐标重排 3^n×3^n 图片，去块噪声 + 旋转二值化恢复二维码](ctf-forensics-peano-curve-pixel-scramble-reorder-qr.md) | verified | high | 2026-12-13 |
| [磁盘镜像已删除图片恢复（file carving）：binwalk 看内嵌 JPG 签名，foremost 批量提取被删图片并逐张查看取 flag](ctf-forensics-disk-image-deleted-jpg-foremost-carving.md) | verified | high | 2026-12-20 |
| [私有封装 pcap 剥离与 Modbus 写寄存器隐蔽载荷：双重反转 Base64 还原 flag](ctf-forensics-modbus-private-pcap-write-register-covert.md) | verified | high | 2026-11-06 |
| [自定义 UDP 协议 MCPX/2 分片重组 + HKDF-SHA256/SHAKE256 解密：按 session_tag 分组、seq 排序得 78/92/77 字节流，拆 nonce(16)|mac(32)|ciphertext；key=HKDF(sha256(token+sha256(db)), salt=链摘要, info=MCP-AUDIT-EXFIL-v2)，keystream=SHAKE256(key+nonce)](ctf-forensics-mcpx-udp-fragment-reassembly-hkdf-shake256-decrypt.md) | draft | medium | 2026-12-25 |
| [自定义协议 ET3RNUMX + AES-256-GCM 流量解密：从 Go 二进制字符串提取 key](ctf-forensics-custom-protocol-aes-gcm-pcap-binary-key.md) | verified | high | 2026-11-06 |
| [蚁剑流量定位连接密钥与攻击者留存值：SQL 注入写 shell 的 POST 参数名即连接密码，参数 base64 解出 hacker.txt 的 UUID 标记](ctf-forensics-antsword-connection-key-request-param-attacker-marker.md) | verified | high | 2026-11-13 |
| [蚁剑自定义编码器流量按编码器逐段还原：ROT13 与 Reverse（按字符倒序）两层解码](ctf-forensics-antsword-rot13-reverse-encoder-traffic-decode.md) | verified | high | 2026-11-08 |
| [螺旋像素置乱还原 + 空白像素填充隐写](ctf-forensics-spiral-pixel-scramble-blank-fill.md) | verified | high | 2026-11-06 |
| [被入侵 Linux 服务器离线取证流程：挂载 sda1 镜像查 auth.log/exim 日志 + Volatility2 Linux profile 跑 psaux/cpuinfo/netstat + bash_history 与 /tmp 落地文件还原攻击链](ctf-forensics-compromised-linux-server-image-logs-volatility.md) | verified | medium | 2026-12-17 |
| [视频 8x8 块黑白位图隐写：逐帧采样还原文件并 XOR 0xAA](ctf-forensics-video-8x8-block-bitmap-stego-xor-aa.md) | verified | high | 2026-11-06 |
| [视频单像素通道隐写：逐帧读取指定坐标的 B/G/R 值还原字符流](ctf-forensics-video-single-pixel-channel-extraction.md) | verified | high | 2026-11-06 |
| [视频容器隐写：foremost 从 mp4 按文件头拆出内嵌图片，PNG 层用 stepic -d 提取下一层、图片再用 steghide extract -sf <图> -p <口令> 取隐写文本，最后 Base85 解码出 flag](ctf-forensics-video-foremost-carve-png-stepic-steghide-base85.md) | verified | medium | 2026-12-21 |
| [视频尾部 base64 藏加密压缩包 + 抽帧二维码拼接口令](ctf-forensics-video-tail-base64-archive-frame-qr-password.md) | verified | high | 2026-12-14 |
| [视频帧二维 FFT 幅度/相位谱分离隐写：归一化谱图加 min/max 记录逆变换恢复原始帧](ctf-forensics-video-frame-fft-magnitude-phase-recover.md) | verified | high | 2026-12-10 |
| [视频语料逐文件固定帧像素行取字节：八个像素阈值判位，按文件序号拼出 flag](ctf-forensics-video-corpus-fixed-frame-pixel-row-byte.md) | verified | medium | 2026-12-13 |
| [近无声 MP3 的 Whisper 转写提取：批量 transcribe 直线频谱音频，借模型在量化噪声上的误识别还原隐藏字幕](ctf-forensics-silent-mp3-whisper-transcription-stego-extract.md) | verified | medium | 2026-12-09 |
| [进程内存转储改后缀 .data 用 GIMP 按原始图像打开恢复画面](ctf-forensics-process-memory-dump-gimp-raw-image.md) | verified | low | 2026-11-08 |
| [透视形变二维码：正面无法识别，按近大远小从侧面角度扫描](ctf-forensics-perspective-warped-qr-angle-scan.md) | verified | high | 2026-11-06 |
| [逐像素 RGB 原始值拼接还原 ZIP，二值图黑1白0比特流还原汉信码图片](ctf-forensics-pixel-rgb-byte-stream-zip-binary-image-hanxin.md) | verified | medium | 2026-12-10 |
| [部分 EWF 镜像解析 + NTFS 删除文件/git 对象恢复 + OpenSSL aes-256-cbc 解密核心记忆](ctf-forensics-partial-ewf-ntfs-openssl-memory-decrypt.md) | verified | high | 2026-11-06 |
| [钓鱼邮件附件 XOR 加密 DOCX：从正文 Base64 取真实密钥并解密](ctf-forensics-phishing-email-xor-docx-base64-key.md) | verified | high | 2026-11-06 |
| [音频频谱图（语谱图）直接画字：用音频编辑软件的光谱/频谱显示窗查看时间-频率平面上的文字隐写](ctf-forensics-audio-spectrogram-literal-text-spectral-view.md) | verified | high | 2026-12-20 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
