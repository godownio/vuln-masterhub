# IoT 协议

## 这层是什么

MQTT、CoAP、Modbus、Zigbee 等。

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
| [2.4GHz 无线键鼠重放攻击：CrazyRadio PA + MouseJack/nrf24 固件嗅探 MAC 与按键包，replay.py 回放点击/按键（罗技 k220/k400r 实测）](iot-protocol-wireless-keyboard-mouse-nrf24-mousejack-sniff-replay.md) | verified | high | 2026-12-16 |
| [Android BLE HCI 抓包：btsnoop_hci 日志提取与 Wireshark 分析](iot-protocol-ble-android-hci-btsnoop-capture.md) | verified | high | 2026-11-06 |
| [Android HCI snoop log 抓手机 App 与设备的经典蓝牙 RFCOMM 明文：SDP 枚举 Serial Port(0x1101) 服务的 channel 后，用 AF_BLUETOOTH/SOCK_STREAM/BTPROTO_RFCOMM 连 (mac, channel) 重放控制数据包](iot-protocol-rfcomm-android-hci-snoop-replay.md) | verified | medium | 2026-12-22 |
| [Belkin SURF DNS 代理特制 DNS 报文 memcpy 溢出 80 字节栈缓冲区：长度由指针相减算出，覆写 $ra 至 0x42424242](iot-belkin-surf-dnsproxy-dns-packet-memcpy-stack-overflow.md) | verified | medium | 2026-12-15 |
| [Belkin SURF 路由器 UPnP AddPortMapping 的 NewRemoteHost 未校验 strcpy 进 0x20 栈缓冲区，覆写 $ra 执行 shellcode（未认证 RCE）](iot-belkin-surf-upnp-addportmapping-newremotehost-strcpy-stack-overflow.md) | verified | medium | 2026-12-15 |
| [BLE GATT 无认证写命令重放（手环/灯泡）：SmartRF 格式嗅探包经 tibble2pcap 转 pcap，Wireshark 定位 ATT Write Command 的 Handle（手环 0x0051 Immediate Alert 0x02；灯泡 0x0019 数据 08004701470147010000），BlueZ gatttool char-write-cmd 直写控制震动/开关变色](iot-protocol-ble-gatt-write-handle-gatttool-replay.md) | verified | high | 2026-12-21 |
| [BLE 智能灯泡 GATT 协议逆向与重放：nRF Sniffer 抓 ATT Write 后直接控制开关](iot-protocol-ble-smart-bulb-att-write-replay.md) | verified | high | 2026-11-06 |
| [BLE 智能直发器 Glamoriser 无认证温度控制：APK 逆向得 BLE UUID 与 8 字节命令帧（54 45 + 温度上下限/设定值/锁标志/定时 + 字节和取负校验），bleah 直写 TX 特征设最高 235°C 与 20 分钟定时](iot-protocol-ble-glamoriser-hair-straightener-unauth-temp-control.md) | verified | medium | 2026-12-15 |
| [BLE 智能锁静态解锁密码重放：服务端下发的开锁密码写入 lock_password 特征即开锁、仅在解绑重绑时更新，App 无证书固定可 MitM 截获（或看 HCI 日志），gatttool 写入重放](iot-protocol-ble-smart-lock-static-unlock-password-replay.md) | verified | medium | 2026-12-22 |
| [BLE 空口抓包：nRF Sniffer + Wireshark 跟踪 CONNECT_IND 与跳频](iot-protocol-ble-ota-nrf-sniffer-capture.md) | verified | high | 2026-11-06 |
| [BLE 虫洞（中继）攻击：近手机端 BLE Peripheral 伪造设备 + 远程 Tunnel + 近设备端 BLE Central 同步 GATT 信息，跨距离做 GATT 层中间人（窃听/篡改/会话劫持）](iot-protocol-ble-wormhole-gatt-relay-mitm.md) | verified | medium | 2026-12-22 |
| [CAN 功能帧定位：candump 录制后用 canplayer 二分重放收窄到单帧，再用 cansend/ SavvyCAN 位级 fuzz 找出控制字段](iot-protocol-can-bisection-replay-bit-fuzz.md) | verified | medium | 2026-11-10 |
| [CAN 总线仲裁 ID 逆向与伪造：ICSim/cansniffer 定位功能帧 + cansend 注入](iot-protocol-can-arbitration-id-discovery-spoofing.md) | verified | high | 2026-11-06 |
| [CAN 总线重放攻击：candump 记录合法帧 + canplayer 回放](iot-protocol-can-replay-candump-canplayer.md) | verified | high | 2026-11-06 |
| [CAN 报文车速信号识别与路程估算：按 ID 分组找单字节变化帧，积分 36s 得行驶距离](iot-protocol-can-speed-signal-distance-integration.md) | verified | high | 2026-11-07 |
| [CAN 日志 + 信号映射表隐藏数据提取：按 sig_N 末值拼出 ASCII 字符串](iot-protocol-can-signal-map-log-hidden-data.md) | verified | high | 2026-11-06 |
| [CAN 日志信号挖掘：按 ID 估周期、定位变化字节/位并区分计数器与校验](iot-protocol-can-log-signal-mining.md) | verified | high | 2026-11-06 |
| [CAN/ISO-TP 多帧重组“先拷贝后检查长度”：越界写覆盖完成回调指针并 ROP 读取 flag](iot-protocol-can-isotp-reassembly-length-check-after-copy-overflow.md) | verified | high | 2026-11-07 |
| [CVE-2017-9765 Devil's Ivy：打印机 gSOAP 服务收 >2GB 大 XML 触发栈溢出，<0x21 字符被换成空格、? 终止读取，但溢出长度不限——串口调试被拒时当调试入口](iot-protocol-printer-gsoap-xml-stack-overflow-cve-2017-9765-debug-entry.md) | verified | medium | 2026-12-20 |
| [CVE-2018-5924：向多功能打印机发彩色传真，T.30 页面数据未校验落盘 .jpg 后 JPEG 解析器 DHT marker 的 16 个长度字节累加 4080 字节写爆 256 字节栈缓冲](iot-protocol-printer-fax-t30-jpeg-dht-marker-stack-overflow-cve-2018-5924.md) | verified | high | 2026-12-20 |
| [CVE-2018-5925：多功能打印机彩色传真 JPEG 解析器 COM marker 全局缓冲区溢出，2 字节长度字段最大 64KB 写爆每个 2100 字节的记录槽](iot-protocol-printer-fax-t30-jpeg-com-marker-global-buffer-overflow-cve-2018-5925.md) | verified | medium | 2026-12-20 |
| [D-Link DIR-645 cgibin ssdpcgi HTTP_ST 环境变量命令注入（CVE-2024-22651 同类）](iot-protocol-dlink-dir645-ssdpcgi-command-injection.md) | verified | high | 2026-11-06 |
| [D-Link DIR-859 gena.cgi SUBSCRIBE service 反引号注入：拼进自删除脚本的 rm 文件名被 shell 求值，未授权 telnetd RCE](iot-dlink-dir859-gena-cgi-service-backtick-rm-injection-cve-2019-17621.md) | verified | high | 2026-12-14 |
| [HART-IP Command 9 状态字段高两位隐蔽信道：四元符号 + 设备身份派生 XTEA 密钥的外传](iot-protocol-hartip-command9-quadrant-covert-channel.md) | verified | high | 2026-11-05 |
| [IoT 云平台按 userid 判身份 + 9 位顺序可枚举 userid：请求带 userid/deviceid/token/action 四元组但云端只信 userid（不校验一致性）→ 枚举 userid 即可身份劫持任意控制设备/看聊天记录，分享后宿主无法取消](iot-protocol-smart-home-cloud-userid-single-factor-sequential-enumeration-hijack.md) | verified | medium | 2026-12-20 |
| [IPMI 2.0 Cipher 0 认证绕过：已知用户名 + 任意密码登录 BMC（CVE-2013-4782）](iot-protocol-ipmi-cipher-zero-auth-bypass.md) | verified | high | 2026-11-05 |
| [IPMI 2.0 RAKP 哈希泄露：无认证获取用户 HMAC-SHA1 并离线破解](iot-protocol-ipmi-rakp-hash-disclosure.md) | verified | high | 2026-11-05 |
| [mDNS/Bonjour 服务伪造中间人：注册同名 _ipp/_ipp-tls/_http 服务、应答 A 记录把服务解析到攻击机，诱导 mac 客户端连接并截获打印/协议数据](iot-protocol-mdns-bonjour-service-forgery-mitm.md) | verified | high | 2026-11-18 |
| [miio 局域网协议身份劫持：mirobo discover --handshake 1 广播握手拿 IP/ID/Token，hello bytes 发 UDP 54321 取含 ts 的 header，伪造 Header(Device_ID/ts/length/unknown) + cmd(id/method/params) + checksum(token) 控制设备](iot-protocol-miio-lan-handshake-token-leak-forge-header-checksum-control.md) | verified | medium | 2026-12-20 |
| [MQTT Broker 匿名/弱口令接入：通配符枚举主题与保留消息，向命令主题发布指令劫持订阅端](iot-protocol-mqtt-broker-unauth-weak-cred-topic-injection.md) | verified | medium | 2026-12-10 |
| [MQTT logs topic 命令注入：SM4+0xBF+Base64 封装 info 字段，换行逃逸 system 执行命令](iot-protocol-mqtt-logs-topic-sm4-command-injection.md) | verified | high | 2026-11-09 |
| [MQTT 消息回调命令注入：绕过 clientid 过滤 + 全局 cmd 缓冲区未清零的两阶段利用](iot-protocol-mqtt-callback-clientid-filter-global-cmd-buffer-injection.md) | verified | high | 2026-11-06 |
| [NFC 数字钥匙中继攻击：NFCgate tag/reader + 中继服务器延长通信距离](iot-protocol-nfc-digital-key-relay-attack.md) | verified | high | 2026-11-06 |
| [PKES 射频中继攻击：双模块转发 125kHz LF 质询与 UHF 响应，绕过无钥匙进入/启动的距离校验](iot-protocol-pkes-rf-relay-lf-uhf-unlock.md) | verified | medium | 2026-12-10 |
| [PPCS P2P 明文 UDP 控制协议逆向与模拟：PPP/DRW 包头 + JSON 指令自构造（含明文 pwd）](iot-protocol-ppcs-p2p-plaintext-udp-json-simulator.md) | verified | medium | 2026-11-08 |
| [RTPS/DDS writer 身份无认证伪造：克隆 guidPrefix/entityId/SN 下发伪造控制指令](iot-protocol-rtps-dds-writer-spoofing.md) | verified | medium | 2026-11-06 |
| [RTSP 公开流 OSD 泄露 Base64 凭据：抓取维护流并用 H.264 解包读 flag](iot-protocol-rtsp-osd-credential-leak-h264-capture.md) | verified | high | 2026-11-06 |
| [RTSP 弱口令/未授权访问实时监控流（Basic/Digest 爆破后 VLC 直连查看）](rtsp-weakauth-unauth-surveillance-view.md) | verified | high | 2026-11-08 |
| [SOME/IP-SD 无认证：伪造 StopOffer 下线制动服务，再冒充服务分片下发加密制动指令](iot-protocol-someip-sd-stopoffer-spoof-tp-command.md) | verified | high | 2026-11-05 |
| [TR-069/CWMP 管理面模拟：从路由器固件提取 ACS 配置后用 easycwmp 模拟 CPE 接入 ACS，接收 SetParameterValues 下发（改 root 密码）](iot-protocol-tr069-easycwmp-cpe-acs-config-push.md) | verified | medium | 2026-12-15 |
| [UDS RoutineControl 0x31 例程 ID 爆破：枚举隐藏 routineIdentifier 并执行取结果](iot-protocol-uds-routinecontrol-rid-bruteforce.md) | verified | high | 2026-11-06 |
| [UDS RoutineControl 0x31 停发 ECU 周期报文 + CAN 注入接管车辆](iot-protocol-uds-routinecontrol-can-injection-takeover.md) | verified | high | 2026-11-06 |
| [Wemo 智能咖啡机本地 UPnP SOAP rules 接口未鉴权：SetTemplates 普通 MD5 可自算上传 Lua 模板 + SetRules 写 root crontab 排程，rtng_run_rule 以 root 执行命令](iot-protocol-wemo-upnp-rules-set-templates-lua-crontab-rce.md) | verified | medium | 2026-12-17 |
| [ZKTeco 4370/TCP 协议 COMKey 认证缺陷：默认 0 + 6 位可爆破 + 可逆 MAC 从抓包还原口令](iot-protocol-zkteco-4370-comkey-reversible-mac-auth.md) | verified | high | 2026-11-08 |
| [ZKTeco pushcomm 云服务 SHELL 指令：把设备指向恶意 HTTP 服务器即执行任意 root 命令](iot-protocol-zkteco-pushcomm-shell-command-server-hijack.md) | verified | high | 2026-11-08 |
| [ZKTeco standalonecomm CMD_DELETE_PICTURE 命令注入：图片名拼进 system("rm %s") 以 root 执行](iot-protocol-zkteco-standalonecomm-delete-picture-command-injection.md) | verified | high | 2026-11-08 |
| [ZKTeco standalonecomm CMD_DOWNLOAD_PICTURE 目录穿越：图片文件名未校验读取任意文件（含 /etc/shadow）](iot-protocol-zkteco-standalonecomm-download-picture-path-traversal.md) | verified | medium | 2026-11-08 |
| [佳能打印机 DryOS CADM 密码校验堆溢出：428 字节对象内联缓冲区长度未校验，best-fit 分配器伪造块占用 CADM 处理表执行 shellcode](iot-protocol-canon-dryos-cadm-checkpassword-heap-overflow-fake-chunk-shellcode.md) | verified | high | 2026-11-14 |
| [佳能打印机 DryOS NetBIOS 名称解析堆溢出：标签偏移空转推高写指针，2 字节 WWW 改函数指针执行 shellcode](iot-protocol-canon-dryos-netbios-name-parser-heap-overflow-function-pointer-rce.md) | verified | medium | 2026-11-13 |
| [华为 HG532 UPnP DeviceUpgrade SOAP 命令注入](iot-protocol-huawei-hg532-upnp-deviceupgrade-command-injection.md) | verified | high | 2026-11-20 |
| [固件 Web 接口把推流目标 IP 交给用户控制：请求 url= 参数即让设备把加密图像经 RTP 推出，抓包剥 12 字节头后用固件里的 aes_key.bin 解密](iot-protocol-firmware-push-api-rtp-aes-exfil-decrypt.md) | verified | medium | 2026-11-09 |
| [摄像头 P2P DownloadFile 任意路径下载：读 /proc/mounts 后拉取 /dev/root 与 /dev/mtdblock 镜像挂载提取文件系统](iot-protocol-camera-downloadfile-arbitrary-file-read-mtd-mount.md) | verified | high | 2026-11-08 |
| [智能音箱配网账号同步凭据泄露：UDP 广播 255.255.255.255:50000（或语音播放）发送 userid/token/wifi SSID/密码，固定帧格式 byte0 组长/byte1 协议类型/byte2-5 各数组长度 + (byte&255)-32 变换，局域网监听 50000 端口即得身份凭据](iot-protocol-smart-speaker-provisioning-udp-broadcast-userid-token-leak.md) | verified | medium | 2026-12-20 |
| [经典蓝牙 BIAS（CVE-2020-10135）冒充攻击：伪造不支持 Secure Connections 降级到 legacy 单边鉴权，再用主从切换掌握 verifier](iot-protocol-bluetooth-bias-legacy-auth-downgrade-role-switch.md) | verified | medium | 2026-11-22 |
| [车联网 MQTT 诊断服务：VIN 的 31 进制滚动哈希当 auth，set_vin 全局 arg 经 sleep(2) 竞态注入读 flag](iot-protocol-mqtt-vin-hash-auth-set-vin-command-injection.md) | verified | high | 2026-11-06 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
