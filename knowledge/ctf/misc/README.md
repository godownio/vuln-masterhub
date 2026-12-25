# CTF Misc

## 这层是什么

Misc/杂项技巧。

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
| [3D Gaussian 点云栅格化：z 分层连通分量 + 二维格点拟合还原像素排列，球谐系数邻域一致性提取文字](ctf-misc-3dgs-point-cloud-lattice-rasterization.md) | verified | high | 2026-11-06 |
| [AD1 镜像批量文件时间戳分钟位二进制：两值映射为 0/1 还原 Encrypto 密码](ctf-misc-ad1-file-mtime-minute-parity-binary-encrypto.md) | verified | medium | 2026-11-08 |
| [APNG fcTL delay_num 隐写：帧延迟数值按 ASCII 编码隐藏信息](ctf-misc-apng-fctl-delay-num-ascii-stego.md) | verified | high | 2026-11-07 |
| [Base32 填充位隐写：按等号数量取末字符低位比特拼流还原隐藏数据](ctf-misc-base32-padding-bit-stego-recover.md) | verified | high | 2026-11-12 |
| [base64 隐写（等号位/填充比特）：按组取未用低位比特拼流还原隐藏数据](ctf-misc-base64-padding-bit-stego-recover.md) | verified | medium | 2026-11-08 |
| [Bash 算术数组下标注入 + sleep 计时盲读：正则缺 $ 与 let 十六进制前缀绕过](ctf-misc-bash-arithmetic-array-index-sleep-blind.md) | verified | high | 2026-11-06 |
| [BlackBasta 勒索文件解密：No More Ransom 解密器 + decryptblocks.py 修补 flags 字段与 SRL_IGNORE_MAGIC](ctf-misc-blackbasta-decryptor-decryptblocks-patch.md) | verified | medium | 2026-11-08 |
| [BMP 文件头尺寸字段篡改修复：按像素数据长度重算 biWidth/biHeight 显示被裁掉的隐藏图像](ctf-misc-bmp-header-size-repair.md) | verified | medium | 2026-11-07 |
| [Cisco IOS type 7 配置口令离线还原：首字节作种子 + 53 字节 xlat 表递增异或，逐对十六进制解出明文](ctf-misc-cisco-type7-password-xor-decode.md) | verified | high | 2026-11-14 |
| [CRC32 四字节原像：GF(2) 线性矩阵求逆从已知 CRC 还原 ZIP 未知内容](ctf-misc-crc32-four-byte-preimage-gf2-linear.md) | verified | high | 2026-11-06 |
| [CS 皮肤模板编号隐写：同皮肤花纹差异对应模板号，按图序转 ASCII](ctf-misc-cs-skin-pattern-seed-ascii.md) | verified | high | 2026-11-06 |
| [CTF Misc 视频音轨摩斯：把 mp4 导入 Audacity 看波形，按节奏/脉冲形态区分点划（上下相连为点），手读摩斯串解出英文句子](ctf-misc-mp4-audio-rhythm-audacity-waveform-morse.md) | verified | medium | 2026-12-20 |
| [CTF Misc：等号在前的逆序 Base64 解码出图片 + Binwalk 提取内嵌压缩包 + 双图 FFT 盲水印解码](ctf-misc-reversed-base64-binwalk-double-image-fft-watermark.md) | verified | medium | 2026-12-10 |
| [CTF 乱码恢复：VSCode 多轮 Save/Reopen with Encoding 逆向编码链，把双重误解码文本还原为中文 flag](ctf-misc-mojibake-multiround-encoding-recovery.md) | verified | high | 2026-11-14 |
| [CTF 压缩包修复：xz 文件开头被 PK 头污染的 11 字节，按 xz 规范 dd skip=11 后补回 8 字节流头 FD 37 7A 58 5A 00 00 04 即可 xz -d 解出 tar](ctf-misc-xz-header-pk-overwrite-rebuild-stream-header-tar.md) | verified | high | 2026-12-20 |
| [CTF 康威生命游戏：定向太空船/滑翔机撞击目标块、长寿命扩散图案清远点，以及随机初始态暴力搜索](ctf-misc-game-of-life-glider-target-destroy.md) | verified | high | 2026-11-14 |
| [CTF 彩色图像混沌+DNA 加密题解密：PWLCM/Lorenz 两次置乱 + Chen 选 DNA 规则与迭代异或](ctf-misc-chaos-dna-color-image-encryption-decrypt.md) | verified | medium | 2026-11-11 |
| [CTF 自指程序 Quine：用 exec(s:=%r) 自包含构造，输出自身源码逆序或自身 SHA256](ctf-misc-python-quine-self-output-reverse-sha256.md) | verified | high | 2026-11-14 |
| [Excel 神经网络权重逆向：ReLU 双神经元比较对恢复目标输入字符](ctf-misc-excel-neural-network-weight-reversal.md) | verified | high | 2026-11-06 |
| [Excel 黑盒确定性加密函数还原：构造已知输入输出对照表拟合多项式再解析求逆](ctf-misc-xlsx-chosen-plaintext-blackbox-function-recovery.md) | verified | high | 2026-11-08 |
| [Gerber PCB 层提取：在线查看器逐层剥离内层铜箔读取隐藏 flag](ctf-misc-gerber-pcb-layer-flag-extraction.md) | verified | high | 2026-11-07 |
| [GIF 分离帧颜色位隐写：576 帧按绿=0/紫=1 逐帧取色拼二进制，转 ASCII 得 56 字符 base64 密文（尾部 16 个 h 干扰需剥离），密钥藏在另分离出的 PNG 里，DES-ECB + zeropadding 解密](ctf-misc-gif-frame-color-bits-base64-des-key-png.md) | verified | medium | 2026-12-20 |
| [GIF 多帧二维码批量提取：分帧排序、pyzbar/OpenCV 双解码与 base64 片段拼接](ctf-misc-gif-frames-qr-batch-scan-base64-join.md) | verified | high | 2026-11-07 |
| [GIF 帧间隔隐写：延迟时间按 10ms 单位编码 ASCII/二进制](ctf-misc-gif-frame-duration-ascii-stego.md) | verified | high | 2026-11-06 |
| [GIF 逐帧哈希分类映射摩斯：四种帧类型按 MD5 分成 −/./空格，分隔帧剔除后拼摩斯串解码](ctf-misc-gif-frame-hash-morse-symbol-map.md) | verified | high | 2026-12-13 |
| [GIF 隐写：33 帧里 3 个 16×16 小帧（帧 8/17/25）的调色板含重复色对，取像素索引 bit0 按 MSB 打包 → 32 字节 GFR1 分片（magic|frag_idx|total|len|载荷|4 字节尾校验）→ 拼 session_token → sha256 前 16 位即审计链 session_tag](ctf-misc-gif-palette-duplicate-color-pair-bit0-fragment-gfr1-token.md) | draft | high | 2026-12-25 |
| [GPX 轨迹异常点定位：按相邻 trkpt 距离找离群点，读取其 time 作为 flag](ctf-misc-gpx-track-outlier-nearby-coordinate-time.md) | verified | medium | 2026-11-07 |
| [H3C 配置密文密码还原：把 password cipher 导入 PPPoE 路由器做 PAP 拨号，抓包取明文](ctf-misc-h3c-pppoe-cipher-password-pap-capture.md) | verified | high | 2026-11-11 |
| [IBM Selectric 字球卡死编码：T1/T2 倾斜位与旋转列还原乱序记录](ctf-misc-selectric-typeball-tilt-rotation.md) | verified | high | 2026-11-06 |
| [Invoke-PSImage 低 4 位像素隐写识别与提取：PNG 每像素两通道低半字节藏 PowerShell WebShell，按行重组还原](ctf-misc-png-invoke-psimage-low-nibble-stego-webshell-extract.md) | verified | high | 2026-11-12 |
| [JPEG DCT 域隐写检测与提取：Stegdetect 按 DCT 频率系数统计特征识别 jphide/outguess 等算法，再用 JPHS（Seek 口令可空）或 Outguess（Enter key 输口令）解出隐藏文件](ctf-misc-jpeg-dct-stegdetect-jphs-outguess-extract.md) | verified | high | 2026-12-21 |
| [JPEG SilentEye + WAV 内嵌 ELF + AES-128-ECB 脏串包裹：多层 Misc 提取与解密](ctf-misc-silenteye-wav-elf-aes-ecb-dirty-wrapper.md) | verified | high | 2026-11-06 |
| [JPEG 内嵌 TIFF 与加密 ZIP：EXIF 设备型号字段的十六进制串转 ASCII 即压缩包口令](ctf-misc-binwalk-exif-model-hex-zip-password.md) | verified | high | 2026-12-20 |
| [JPEG 尾部 Base64 01 串 + EXIF 备注口令 steghide 提取：伪加密 ZIP 修复与 ELF 逐位 XOR 求压缩包口令](ctf-misc-jpeg-steghide-exif-elf-xor-pseudo-zip.md) | verified | high | 2026-11-07 |
| [JPEG 段与 EXIF/COM/DQT 元数据隐写：遍历 marker 提取隐藏片段](ctf-misc-jpeg-segment-metadata-stego.md) | verified | high | 2026-11-06 |
| [JPEG 每 4 字节块倒序还原 + 图尾 base64 盲文口令 + binwalk 提取内嵌 zip + Brainfuck 解码](ctf-misc-jpeg-4byte-block-reverse-braille-base64-zip-brainfuck.md) | verified | high | 2026-12-20 |
| [Keras/HDF5 模型权重隐写：异常层名 kernel 乘 1000 还原 ASCII](ctf-misc-hdf5-keras-weight-ascii-hidden.md) | verified | high | 2026-11-06 |
| [LoRa 原始采样解码：频谱估中心频率/带宽、采样率与带宽整数倍、SF 6-12 试解，gr-lora LoRa Receiver 流程与 WAV→complex64 转换](ctf-misc-lora-gr-lora-signal-decoding.md) | verified | high | 2026-11-11 |
| [Meshtastic 报文解密：16 字节包头解析、AES256-CTR 的 IV=packetID+0+NodeID+0，从 flash dump 取私有 channel PSK 解出明文](ctf-misc-meshtastic-aes-ctr-flashdump-key-decrypt.md) | verified | high | 2026-11-11 |
| [MP3 帧头 private_bit/copyright 位隐写：按 padding 位计算帧长逐帧取位、8 位一组还原 flag](ctf-misc-mp3-frame-header-private-bit-padding-stego.md) | verified | high | 2026-11-11 |
| [nc 算式答题服务夹带恶意子表达式：eval 前用字符串替换把 __import__('time').sleep(100)、os.system('find ~')、exit()、ANSI 清屏 print 换成 0 再求值](ctf-misc-nc-expression-server-eval-sabotage-replace-zero.md) | verified | high | 2026-12-20 |
| [OSINT 作品溯源：从音乐/影视数据库到创作者讣告与纪念页](ctf-misc-osint-work-provenance-creator-obituary-memorial.md) | verified | high | 2026-11-06 |
| [OSINT 历史论坛帖子定位：Silk Road 首次公开宣传帖 + 成员 ID + ROT13/Base64/SHA256 编码链](ctf-misc-osint-silk-road-first-forum-post-member-id.md) | verified | high | 2026-11-06 |
| [OSINT 图片地理定位：EXIF GPS/设备元数据 + 环境线索（车型、方向盘、车牌、教堂、桥梁、积雪）交叉验证拍摄点，再按组织名找官网域名](ctf-misc-osint-image-geolocation-exif-domain.md) | verified | high | 2026-12-10 |
| [OSINT 跨平台用户名关联：Discord 句柄 → Steam 连接 → 曾用名历史取 flag](ctf-misc-osint-cross-platform-username-steam-former-name.md) | verified | high | 2026-11-06 |
| [output.png 位面提取内嵌 zip（条目 .b）→ Base85 解码 shellcode → 沙箱执行得 C2 IP（前置 dmp 按 raw 图像取域名）](ctf-misc-png-bitplane-zip-base85-shellcode-c2.md) | verified | low | 2026-11-09 |
| [Photoshop 保留编辑能力的 PDF 隐藏图层：EXIF Software 识别编辑痕迹，用 Photoshop 重开 PDF 查看隐藏图层内容](ctf-misc-photoshop-preserved-pdf-layers-hidden-content.md) | verified | medium | 2026-12-10 |
| [PNG 16-bit 通道低位隐藏：取每通道低 8 位重建隐藏图像（funnypng）](ctf-misc-png-16bit-low8-hidden-bitplane.md) | verified | high | 2026-11-12 |
| [PNG Alpha 通道整字节隐写提取：canvas getImageData 每像素取 alpha（data[i+3]）顺序拼成文件 Blob；把 RGB 隐写脚本改写为仅读 Alpha](ctf-misc-png-alpha-channel-whole-byte-file-extract.md) | verified | medium | 2026-12-22 |
| [PNG IDAT 块长度异常与未填满块后续块：识别人工插入的隐藏数据](ctf-misc-png-idat-chunk-anomaly-stego.md) | verified | high | 2026-11-06 |
| [PNG 伪装 JPG + 内嵌加密 ZIP + 文件名 Base64 作密码 + 零宽隐写取 AES 密钥](ctf-misc-png-zip-filename-base64-zero-width-aes-chain.md) | verified | high | 2026-11-12 |
| [PNG 尾部附加数据：LCG 流 XOR 解出 base62 密文再还原 flag](ctf-misc-png-trailing-data-lcg-xor-base62.md) | verified | high | 2026-11-06 |
| [PNG 异常 IDAT 块的 zlib 数据解压得 1024 个 0/1 字符：32×32 位矩阵重绘二维码并扫码](ctf-misc-png-idat-zlib-bitgrid-qr.md) | verified | high | 2026-12-20 |
| [PNG 扫描线滤波类型隐写：IDAT 解压后每条扫描线首字节（filter type 0/1）编码比特，0x00→0、0x01→1，每 8 位逆序转 ASCII 还原隐藏文本](ctf-misc-png-idat-filter-byte-bit-stego.md) | verified | high | 2026-12-21 |
| [PNG 隐写：LSB 读出“拉长图片”提示 → 改 IHDR 高度露出底部黑白行 → 按列 7 bit 拼 ASCII 得 flag](ctf-misc-png-height-expand-lsb-hint-column-bits.md) | verified | high | 2026-12-20 |
| [PNG 非法 chunk 类型 Fl4G 藏 zlib 压缩流：提取解压得到隐藏 WAV](ctf-misc-png-invalid-chunk-type-zlib-wav-stego.md) | verified | high | 2026-11-06 |
| [PNG 魔数被改提示 CBC4MS + IEND 后 96 字节 hex 密文 + Alpha 通道藏 base64 key + zsteg 取 IV，SM4-CBC 解密](ctf-misc-png-header-tamper-iend-alpha-lsb-sm4-cbc.md) | verified | high | 2026-12-13 |
| [PPM P6 文件头高度被篡改：按实际像素数重算高度还原隐藏行](ctf-misc-ppm-p6-header-height-tamper-hidden-rows.md) | verified | high | 2026-11-06 |
| [PPTX 幻灯片图片序列隐写：6/7 图片映射 0/1，每 9 张一个分隔符](ctf-misc-pptx-slide-image-binary-separator.md) | verified | high | 2026-11-06 |
| [PPTX/DOCX 多部件藏段：按 OOXML part 枚举 slide/slideLayout/media/comments/notesSlide/docProps/embeddings 并逐段解码拼 flag](ctf-misc-ooxml-multipart-slide-layout-media-comment-stego.md) | verified | high | 2026-11-09 |
| [RAR5 加密归档 + 注释泄露内层文件头：弱口令爆破后修复图片文件头取二维码](ctf-misc-rar5-header-repair-known-plaintext-weak-password.md) | verified | medium | 2026-11-07 |
| [RC4 逐像素加密图片 + 弱口令字典爆破：按解密后像素熵值最低选密钥还原明文图](ctf-misc-rc4-per-pixel-weak-password-entropy-bruteforce.md) | verified | high | 2026-12-10 |
| [RFC 4042 UTF-9 文件解码 + 下划线计数映射 1–9 的混淆算术表达式求值：hex→a2b_hex 还原明文](ctf-misc-rfc4042-utf9-decode-underscore-expression-eval.md) | verified | high | 2026-12-20 |
| [RPG Maker VX Ace .rvdata2 取证：自解压 CAB 提取 + Ruby Marshal 字符串定位 flag](ctf-misc-rpgmaker-rvdata2-selfextract-cab.md) | verified | high | 2026-11-06 |
| [SGID 程序以相对路径 ./ 读取权限文件：在家目录伪造 permission.txt 绕过检查，并用软链接而非 cp 运行原程序保留权限读 flag](ctf-misc-relative-path-permission-file-forgery-symlink-sgid.md) | verified | high | 2026-12-20 |
| [SIXEL DCS 图像流解码：终端图形隐写还原 flag](ctf-misc-sixel-dcs-image-decode.md) | verified | high | 2026-11-06 |
| [spammimic 垃圾邮件文本隐写：EML 正文提取与在线解码](ctf-misc-spammimic-spam-text-stego-eml.md) | verified | medium | 2026-11-06 |
| [StegSolve Data Extract 逐通道抽取 bit 0 位平面（LSB）并做通道间 XOR：Alpha 与 Green 的 0 通道异或结果里浮现明文 flag](ctf-misc-stegsolve-data-extract-channel-lsb-xor.md) | verified | high | 2026-12-20 |
| [StegSolve 位平面直接读出 LSB 文本：Blue plane 1 等位平面显出隐藏手写体 flag](ctf-misc-stegsolve-bitplane-lsb-visible-text.md) | verified | high | 2026-12-17 |
| [SVG 石原氏图隐写：按 class 筛选元素重建图形还原隐藏文字](ctf-misc-svg-class-filter-hidden-ishihara.md) | verified | high | 2026-11-12 |
| [TCP 半关闭语义指纹：gost 与 frp 代理识别与 PoW 交互](ctf-misc-proxy-half-close-gost-frp-fingerprint.md) | verified | high | 2026-11-06 |
| [TIFF 多图层隐写：普通查看器只显示顶层，用 PS/GIMP 分层查看隐藏 flag](ctf-misc-tiff-multilayer-hidden-image.md) | verified | high | 2026-11-06 |
| [TinyStories-33M 基座补全模型诱导输出指定词：重复模式补全、变形 token（Accept*/Faccept）与全词表遍历](ctf-misc-tinystories-base-model-completion-target-word.md) | verified | high | 2026-11-11 |
| [Tupper 自指公式解码：大整数按 17 位列布局还原位图密码](ctf-misc-tupper-self-referential-formula-decode.md) | verified | high | 2026-11-06 |
| [Unicode 变体选择符隐写：U+FE00–U+FE0F 映射十六进制还原隐藏数据](ctf-misc-unicode-variation-selector-hex-stego.md) | verified | high | 2026-11-06 |
| [UUencode 文本插字隐写：文件以 begin 666 开头，用标准 uuencode 解码后与官方逐行解码得到的原文 difflib 比对，差异字符拼出 flag](ctf-misc-uuencode-begin666-poem-difflib-inserted-char-flag.md) | verified | medium | 2026-12-20 |
| [V8 d8 沙盒文件读取侧信道：import('./flag') 语法错误回显文件内容](ctf-misc-v8-d8-dynamic-import-syntax-error-file-read.md) | verified | high | 2026-11-06 |
| [WAV PCM 每 4 字节首字节写文本：3 字节小端长度前缀 + 步长 4 提取](ctf-misc-wav-every-fourth-byte-text-length-prefix.md) | verified | high | 2026-11-08 |
| [WAV 双声道 PCM 按 key 串自步进字节流 XOR 还原后用 GoldWave x-y 模式看波形图：每个 16-bit 采样异或一个 key 字节，key 游标按当前字节值 n += m 前进](ctf-misc-wav-dual-channel-key-string-stream-xor-xy-oscilloscope-view.md) | verified | medium | 2026-12-19 |
| [WAV 方波音频曼彻斯特隐写：读波形定起始时间与比特时长，多模式解码提取隐藏数据](ctf-misc-wav-manchester-encoding-waveform-extraction.md) | verified | high | 2026-11-08 |
| [WAV 波形幅度分窗量化隐写：16bit PCM 每 64 采样取绝对均值按阈值判比特，01/10 重映射后组字节还原图片](ctf-misc-wav-pcm-window-amplitude-threshold-bitstream.md) | verified | high | 2026-12-13 |
| [xargs 超过 ARG_MAX 分批执行：第二批 argv[1] 被注入为 AES key，已知密钥解密 flag](ctf-misc-xargs-argmax-split-argv-key-injection.md) | verified | high | 2026-11-06 |
| [Z3 的 MBA-Blast tactic 系数类型不一致（long long 存储、int 计算）：用多个大系数 term 触发 basis_comb 整数溢出使简化结果错误](ctf-misc-z3-mba-blast-int-overflow-simplifier-escape.md) | verified | medium | 2026-12-11 |
| [ZIP 加密包先看归档注释：WinRAR 注释栏 / zipinfo -z 直接读出口令（打开前可先修 4F→50 魔数）](ctf-misc-zip-archive-comment-password-leak.md) | verified | high | 2026-12-17 |
| [ZIP 本地文件头损坏与伪加密修复：补 50 4B 03 04 + 清零加密标志位](ctf-misc-zip-local-header-repair-pseudo-encryption.md) | verified | high | 2026-11-06 |
| [一个文件内追加两张同尺寸 PNG：foremost 分离后逐像素对比，取差异像素的第二图蓝色通道 0/1，8 位一组转 ASCII](ctf-misc-two-png-blue-channel-diff-binary-ascii.md) | verified | high | 2026-12-20 |
| [三词替换的周期分隔比特编码：每 9 词取 8 数据位（词→0/1）得比特流，与花朵加密解出的比特流逐位 XOR 还原 ASCII](ctf-misc-word-binary-periodic-delimiter-flower-cipher-xor.md) | draft | medium | 2026-12-25 |
| [不套是你的谎言：pyc 魔术头版本字典还原十六进制 + 伪加密 zip + DES/rockyou 爆破](ctf-misc-pyc-magic-dict-pseudo-zip-des-bruteforce.md) | verified | medium | 2026-11-08 |
| [两个文本单字符差分取 ord 差值还原 flag](ctf-misc-text-diff-ord-delta-flag.md) | verified | high | 2026-11-06 |
| [两张同尺寸图片逐像素灰度差编码比特：非白像素取差拼接，8 位组转 ASCII → base64 解码还原文件，修好被改的文件头后是二维码](ctf-misc-two-image-grayscale-diff-binary-base64-file.md) | verified | high | 2026-12-15 |
| [中文文本隐写提取：繁简字切换计数与同义词组索引各编码 2 bit，拼接二进制转字节还原 flag](ctf-misc-chinese-synonym-tradsimplified-text-stego.md) | verified | medium | 2026-12-13 |
| [九宫八卦符号编码：卦象映射 0-8 后按九进制转 ASCII](ctf-misc-bagua-nine-palace-base9-ascii.md) | verified | high | 2026-11-12 |
| [二十八星宿编码：星宿归一四大神兽得四进制数字，四位数转 ASCII](ctf-misc-28-mansions-four-symbol-base4.md) | verified | high | 2026-11-12 |
| [交互题 ASCII 验证码识别：450 列宽文本按 18 列切成 25 个字符块，sha1(块文本) 查预标注哈希字典直接得答案](ctf-misc-captcha-ascii-art-sha1-char-slice-alphabet-lookup.md) | verified | medium | 2026-12-19 |
| [交互题 checker 未校验查询下标上界：直接查询 A_n 每一位](ctf-misc-interactive-checker-missing-index-upper-bound.md) | verified | high | 2026-11-06 |
| [任意偏移读 8 字节 oracle + 二分：从 ELF 文件头字段推数据区范围，按 0x60 步长探 +0x20 处 8 字节是否含 \x00 收缩区间，定位含 } 的 flag 块](ctf-misc-offset-read-oracle-bisect-elf-flag-region.md) | verified | medium | 2026-12-19 |
| [低频图像隐写：缩小或高斯模糊恢复隐藏图像](ctf-misc-low-frequency-image-downscale-blur-reveal.md) | verified | high | 2026-11-06 |
| [光栅图隐写：按步长 N 隔列抽取像素，还原被横向拉伸/交错的隐藏文字](ctf-misc-raster-grating-column-stride-extract.md) | verified | high | 2026-11-13 |
| [八卦五字组编码：笔画数减一拼 Unicode 十进制码点，卦象三爻转 ASCII](ctf-misc-bagua-five-stroke-minus-one-unicode-codepoint.md) | verified | high | 2026-11-06 |
| [凯撒移位过的 Base64 图片数据：按 data:image 前缀枚举位移还原图片](ctf-misc-caesar-shifted-base64-data-uri-image.md) | verified | high | 2026-12-12 |
| [加密 ZIP 短条目明文恢复：已知长度与 CRC32 时用 crc32 碰撞脚本（扩充特殊字符集）暴力还原内容](ctf-misc-zip-short-entry-crc32-collision-bruteforce.md) | verified | medium | 2026-12-18 |
| [双图容差比较隐写：两张肉眼相同的图片用图片比对软件的容差（tolerance）模式，从低容差逐步调高让差异区域显现，读出隐藏内容](ctf-misc-image-tolerance-compare-stego-reveal.md) | verified | medium | 2026-12-21 |
| [反色二维码扫码得提示 → 汉字按 86 版五笔编码拼成密码 → 文件名倒序提示 Image Steganography 工具，Decode+Decrypt 解出 flag](ctf-misc-inverted-qr-wubi86-password-image-steganography-decrypt.md) | verified | high | 2026-12-20 |
| [受限字符集表达式构造整数：用元组比较 `((),()).__ge__(())` 得到布尔 1，加法串联与因数分解拼出任意目标数](ctf-misc-restricted-charset-boolean-arithmetic-integer-construction.md) | verified | high | 2026-12-13 |
| [可见代码是障眼法：Whitespace 解释器忽略非空白字符，把整段文本交给它就运行藏在行间的空白程序](ctf-misc-whitespace-visible-code-hidden-whitespace-program.md) | verified | medium | 2026-12-20 |
| [同文件自回灌绕过随机挑战校验：./prog > f < f 让程序的 stdout 随机数经同一文件读回 stdin 通过 memcmp 后读取目标文件](ctf-misc-random-challenge-self-redirect-stdout-stdin-same-file.md) | verified | high | 2026-12-21 |
| [命令签名校验可自签绕过：控制台「私钥生成」对任意登录用户开放，为 (自己 id + 任意命令) 输出哈希签名；执行端只验签名由本系统签发、不验签发者权限，用自己的 id 自签即可执行命令](ctf-misc-command-signature-self-issued-key-oracle-bypass.md) | verified | medium | 2026-12-20 |
| [固件 EEPROM 33 字节混淆串：单字节 XOR/ADD/SUB + ROL/ROR + NOT 组合爆破定位 flag](ctf-misc-firmware-eeprom-byte-transform-bruteforce-flag.md) | verified | high | 2026-11-07 |
| [固定码射频遥控（PT2242/PT2262 类芯片）抓包解码：inspectrum 打开采样按脉冲宽度判 0/1（长高电平=1、长低电平=0），读出 24 位地址码转十六进制](ctf-misc-pt2242-fixed-code-rf-signal-inspectrum-pulse-decode.md) | verified | high | 2026-12-20 |
| [国内街景照片地理定位：品牌门店列表枚举、独特结构指纹与交通线路排除](ctf-misc-osint-streetview-brand-store-infrastructure-geolocation.md) | verified | high | 2026-12-13 |
| [图像固定网格像素采样：按偏移与步长隔点取值重建被点阵隐藏的小图](ctf-misc-image-grid-pixel-subsample-reconstruct-hidden-image.md) | verified | high | 2026-12-13 |
| [图片 LSB 隐写基础提取：StegSolve 切 Red/Green/Blue plane 0 三通道同现异常即判 LSB，PIL 按行取每像素 RGB 最低位（r&1,g&1,b&1）每 8 位拼字节写文件还原隐藏内容](ctf-misc-lsb-stegsolve-plane0-anomaly-pil-rgb-bitstream-extract.md) | verified | medium | 2026-12-21 |
| [图片 R/G LSB 异或隐写工具未知密钥的已知明文反推：用同一工具加密全零缓冲取 LSB 得纯密钥流，与输出图 LSB 逐字节异或直接还原明文](ctf-misc-lsb-xor-stego-zero-buffer-keystream.md) | verified | medium | 2026-12-19 |
| [图片二进制中藏 Base64 文本：把已知明文线索（flag 前缀/提示词）先 base64 编码作锚点，在文件文本视图中搜出片段再拼接解码](ctf-misc-image-binary-base64-known-plaintext-anchor-search.md) | verified | high | 2026-12-20 |
| [图片尾部附加 ZIP 链：foremost 分离 + 伪加密修复 + PCZ 嵌套 ZIP 取 BMP flag](ctf-misc-image-appended-zip-pseudo-encryption-nested-pcz.md) | verified | high | 2026-11-06 |
| [多份分片文件按命名线索排序后逐字节交叉拼接还原 ZIP，条目 4 字节 CRC32 原像还原口令](ctf-misc-multi-file-byte-interleave-zip-crc32-preimage-password.md) | verified | high | 2026-12-13 |
| [多段数学题串 flag：z3 Real 解四元线性方程组 + 质数区间列表 index 差分取 primes[37]（0x1924dd7） + 三重积分与物理量求导求余下段](ctf-misc-math-multi-stage-z3-linear-prime-index-triple-integral.md) | verified | medium | 2026-12-16 |
| [多运行时 polyglot 脚本：同一段文本在 bash/python3/ruby/node/php 下都等价于输出文件内容（echo + print(open()) + function 兼容定义）](ctf-misc-polyglot-script-bash-python-ruby-node-php-file-output.md) | verified | low | 2026-12-21 |
| [多通道不可见 Unicode 隐写 + GF(2) 稀疏矩阵求解：Tag 字符藏 manifest、变体选择符藏 nonce、零宽字符藏 RHS](ctf-misc-multi-channel-invisible-unicode-gf2-sparse-matrix.md) | verified | high | 2026-11-06 |
| [字符频次反查编码：用出现次数作为索引恢复消息](ctf-misc-character-frequency-count-index-decode.md) | verified | high | 2026-11-06 |
| [嵌套 ZipCrypto BOX 链：密码=编号、Base32 短片段 CRC32 修复、9 字节重叠拼接 zlib](ctf-misc-nested-zipcrypto-base32-crc32-overlap-chain.md) | verified | high | 2026-11-06 |
| [差分曼彻斯特解码 01 串还原 ZIP，按固定周期剔除插入字节修复，续爆破与 PixelJihad 提取 flag](ctf-misc-differential-manchester-decode-zip-repair-pixeljihad.md) | verified | high | 2026-11-08 |
| [康熙部首替换隐写：按是否替换为康熙部首提取 0/1 比特流，7bit 区位码还原 GB2312 明文](ctf-misc-kangxi-radical-substitution-binary-quwei-code.md) | verified | high | 2026-11-10 |
| [抓包数据校验位被干扰：按芯片型号 FXTH871x7 线索在 GitHub 找同款 TPMS 开源抓包仓库确认校验为 CRC16_CCITT，用 CRC-16/CCITT-FALSE 对数据段补全校验（注意小端字节序）](ctf-misc-disturbed-signal-checksum-crc16-ccitt-false-recover.md) | verified | high | 2026-12-20 |
| [拼图碎片还原：按原图等分切块，用精确哈希/差异哈希/全 RGB 相似度匹配每个碎片的原始位置](ctf-misc-jigsaw-tile-hash-similarity-reassemble.md) | verified | high | 2026-12-14 |
| [按 mtime 排序文件名碎片重组 Base64：噪声过滤 + 增量解码恢复 flag](ctf-misc-mtime-ordered-filename-base64-fragments.md) | verified | high | 2026-11-06 |
| [损坏 Word 文档 ZIP 结构排查：按修改时间与缩略图定位背景图零宽隐写](ctf-misc-broken-docx-zip-mtime-thumbnail-stego.md) | verified | high | 2026-11-06 |
| [整文件字节逆序伪装：十六进制文本以反序 ZIP 魔数（4B 50/KP）结尾，按 2 字符分组反转还原压缩包](ctf-misc-byte-reversed-zip-text-restore.md) | verified | high | 2026-12-13 |
| [文件 mtime 末三位隐写：修改时间戳后三位映射 ASCII 字符](ctf-misc-mtime-last-three-digits-ascii.md) | verified | high | 2026-11-06 |
| [文本行首尾字符隐写：逐行取首尾非空白字符拼 flag](ctf-misc-first-last-char-line-stego.md) | verified | high | 2026-11-06 |
| [方向字符序列（U/D/L/R）画图：把只含 UDLR 的文本按每字符走一格并用 matplotlib/numpy 逐段画线，plt.show() 出图形得 flag](ctf-misc-udlr-direction-string-matplotlib-turtle-plot-flag.md) | verified | medium | 2026-12-20 |
| [旧版华为/H3C 配置 cipher 口令离线解密：24 字符密文按 64 字符表还原为字节后，用固定密钥 DES-ECB 解出明文](ctf-misc-h3c-huawei-des-config-password-decrypt.md) | verified | high | 2026-11-14 |
| [标点符号 2-bit 编码：四种标点映射 00/01/10/11 还原 ASCII](ctf-misc-punctuation-2bit-encoding.md) | verified | high | 2026-11-06 |
| [步数受限表达式求 128 位汉明重量：variable-precision SWAR 并行累加，4 位累加后省略 8/16/32/64 位掩码，只保留末尾 &0x7F](ctf-misc-swar-popcount-21-steps-omit-masks.md) | verified | high | 2026-12-13 |
| [汉信码被切割/反色后的恢复：WinHex 分离出 9 张图按序拼接 → Stegsolve 调色后形似二维码但扫不出 → 提示「汉信码」：反色并按四角定位符手工拼成汉信码，在线 hxdec 解码得 flag](ctf-misc-hanxin-code-invert-tile-reassemble-hxdec.md) | verified | medium | 2026-12-20 |
| [相机 RAW（ARW）隐写：用 rawpy 的 raw_image_visible 取原始传感器数据做 LSB 提取](ctf-misc-rawpy-arw-raw-image-visible-lsb.md) | verified | high | 2026-11-12 |
| [短路求值 + 昂贵表达式构造四态时间侧信道：50 次查询四叉搜索 100-bit 随机数](ctf-misc-short-circuit-expensive-expression-quaternary-timing.md) | verified | high | 2026-11-06 |
| [红警2 VXL 单位模型底部隐写：vxlse 在载具底面绘制 flag](ctf-misc-ra2-vxl-model-bottom-text-stego.md) | verified | high | 2026-11-06 |
| [红警2 地图层隐写：空地绘制 flag 与触发编辑器文本事件](ctf-misc-ra2-map-terrain-trigger-text-stego.md) | verified | high | 2026-11-06 |
| [红警2 广告牌 SHP 动画隐写：替换地图广告牌为自定义 GIF/AVI 内容](ctf-misc-ra2-billboard-shp-animation-stego.md) | verified | high | 2026-11-06 |
| [组态软件 .PCZ 工程文件实为 ZIP：记事本看文件头 PK → 改 .zip 解包演示工程 → grep -r flag 在工程描述文件（ProjectGuid）取值](ctf-misc-pcz-scada-project-zip-grep-flag.md) | verified | medium | 2026-12-15 |
| [网页 GameBoy 模拟器小游戏：JS 注释泄露 ROM 文件名，下载 ROM 用模拟器打开后改内存 Best Score（0xc0a2 16 位）为 0xffff，结算画面变 flag](ctf-misc-gameboy-emulator-rom-memory-best-score-patch-flag.md) | verified | high | 2026-12-16 |
| [行式歌词解释器的输入注入：CROWD 输入写回指令行后经 split(';') 二次解析，注入 RETURN 0 跳回隐藏段落取 flag](ctf-misc-line-interpreter-crowd-input-return-label-injection.md) | verified | high | 2026-12-10 |
| [被字符替换混淆的 ZIP 十六进制手工重建：按结构表定位 504B 魔数，用 CRC32 一致性与文件名长度反推被改字符并补 EOCD 偏移](ctf-misc-zip-mutated-hex-structure-crc-consistency-rebuild.md) | verified | high | 2026-12-18 |
| [规律口令批量解压分片 zip 并按名序拼接还原 PNG，再用 cloacked-pixel LSB 隐写字典爆破口令取 flag](ctf-misc-pattern-password-split-zip-concat-cloacked-pixel.md) | verified | medium | 2026-12-13 |
| [跨 IDL 时间修正穷举 + PCAP 密文重组 + SHA256-CTR KEYMAT 解密](ctf-misc-idl-time-correction-pcap-sha256-ctr-keymat.md) | verified | high | 2026-11-06 |
| [迷宫 BFS 路径的左右移动编码成 bit 流还原 flag](ctf-misc-maze-horizontal-move-bitstream.md) | verified | high | 2026-11-06 |
| [逆序 GIF 修复 + 帧延迟码作口令 + 黑白帧像素逐帧取 0/1 重建加密 ZIP](ctf-misc-gif-reversed-delay-password-frame-pixel-bitstream-zip.md) | verified | high | 2026-12-13 |
| [采样是若干正弦 sin(x·f) 叠加（x=i·2π/(N-1)，N=1500）：FFT 幅度谱峰位下标即频率字节（numpy 0 起 / MATLAB 峰位减 1），交互 8 轮还原 flag](ctf-misc-fft-sine-sum-frequency-bin-byte-recovery.md) | verified | high | 2026-12-20 |
| [重复文本碎片逆序反转：3 字符片段从后往前拼接](ctf-misc-repeated-text-fragment-reverse.md) | verified | high | 2026-11-06 |
| [键盘轨迹画字密码：把每段密文按键位坐标连线，QWERTY 键盘上的笔画形状即字母](ctf-misc-keyboard-keypath-trace-letter.md) | verified | high | 2026-12-13 |
| [零宽字符隐写：U+200B/U+200C 二进制与五进制编码](ctf-misc-zero-width-unicode-binary-quinary-stego.md) | verified | high | 2026-11-06 |
| [频域盲水印提取：原图与含水印图做二维 FFT 后复数谱相减除以 alpha 取实部，按 seed=高+宽 的随机置乱反演还原水印；单图可直接 fft2+fftshift 看幅值谱显字](ctf-misc-fft-blind-watermark-difference-unshuffle.md) | verified | high | 2026-12-21 |
| [黑盒交互状态机 + shadow 哈希 oracle：还原随机 wiring 并用 MITM/beam 搜索打开七层 seal](ctf-misc-prism-shadow-oracle-permutation-search.md) | verified | high | 2026-11-06 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
