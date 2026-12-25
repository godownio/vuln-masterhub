# IoT/工控

## 这层是什么

固件、协议、硬件与工业控制系统安全。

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

- [IoT 协议](protocol/README.md) —— MQTT、CoAP、Modbus、Zigbee 等。
- [硬件](hardware/README.md) —— UART/JTAG/SPI、侧信道与故障注入。
- [工业控制](industrial/README.md) —— PLC、SCADA、DCS 与 OT 协议。
- [车联网](vehicle/README.md) —— 车机 ADB/调试口、车载摄像头、蓝牙 HID 与 GNSS 欺骗。

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Alcatel-Lucent I-240W-Q GPON WebMgr usb_Form 处理函数 strcpy 栈溢出（CVE-2019-3921）：partial ASLR 下经 pc 跳非随机可执行堆上的 shellcode，起 tftpd 证明 RCE](iot-alcatel-lucent-i240wq-gpon-webmgr-usbform-strcpy-stack-overflow-heap-shellcode-cve-2019-3921.md) | verified | high | 2026-12-17 |
| [Alcatel-Lucent I-240W-Q GPON 网关：未授权 GET /ote 关闭 telnet 防火墙，配合 telnetd/Dropbear 硬编码 root 凭据（admin、huigu309）登录 shell](iot-alcatel-lucent-i240wq-gpon-ote-http-telnet-backdoor-hardcoded-cred.md) | verified | high | 2026-12-17 |
| [Belkin SURF 固件隐藏后门账户（engineer/wlan_config/wlan_power）：向 /cgi-bin/login.exe 提交 pws 参数即把来源 IP 标记为已登录](iot-belkin-surf-firmware-hardcoded-backdoor-accounts-login-cgi.md) | verified | medium | 2026-12-15 |
| [Cisco RV340/RV345 upload.cgi fileparam 命令注入（CVE-2020-3451）：mv 命令拼接注入 + 重定向回显与 busybox telnetd](iot-cisco-rv34x-upload-cgi-fileparam-command-injection-cve-2020-3451.md) | verified | high | 2026-11-17 |
| [Cisco RV34X 未授权文件上传 + upload.cgi 拼 mv 覆盖 /www/login.html：路由器登录页存储型 XSS（CVE-2023-20073）](iot-cisco-rv34x-unauth-upload-cgi-mv-login-xss.md) | verified | high | 2026-11-07 |
| [CVE-2016-6366 SNMP extrabacon：已知设备 SNMP 团体名即可发特制 SNMP 包关闭密码认证（pass-disable），telnet 免密登录并 enable 进入特权配置模式](iot-cve-2016-6366-snmp-extrabacon-pass-disable-telnet.md) | verified | medium | 2026-12-21 |
| [CVE-2021-20090 Arcadyan 方案路由器认证绕过：bypass_list 前缀匹配加 ../ 路径遍历，配合 login.html 提取 httoken 与 ping 地址换行配置注入开启 telnetd](iot-arcadyan-cve-2021-20090-bypass-list-traversal-httoken-telnetd.md) | verified | high | 2026-11-16 |
| [CVE-2024-3273 D-Link NAS nas_sharing.cgi 未授权 RCE：硬编码 messagebus 后门 + system 参数 base64 命令注入（空格过滤用 tab 绕过）](iot-dlink-nas-sharing-cgi-messagebus-backdoor-base64-system-rce.md) | verified | high | 2026-11-07 |
| [D-Link apply_sec.cgi ping_test 前台命令注入：认证失败分支写反导致未登录可达，ping_ipaddr 换行注入（CVE-2019-16920）](iot-dlink-apply-sec-cgi-ping-test-ping-ipaddr-newline-command-injection-cve-2019-16920.md) | verified | high | 2026-12-14 |
| [D-Link DCS-93xL/DCS-50xxL alphapd wireless.htm WEPEncryption 栈溢出（CVE-2019-10999）：0x28 覆盖 $ra，stackfinder gadget 取栈上命令指针 + $s0=system 执行任意命令](iot-dlink-dcs932l-cve-2019-10999-alphapd-wepencryption-stack-overflow-rop.md) | verified | high | 2026-12-15 |
| [D-Link DI-8100 msp_info_htm flag=cmd 命令注入：cmd 参数拼入 system 的 wys 命令](iot-dlink-di8100-msp-info-htm-cmd-command-injection.md) | verified | high | 2026-11-07 |
| [D-Link DI-8100 upgrade_filter_asp path 命令注入：以 http:// 开头的 path 拼入 system 的 wys wget download](iot-dlink-di8100-upgrade-filter-asp-path-command-injection.md) | verified | high | 2026-11-07 |
| [D-Link DIR-605L boa start_wps pin 参数命令注入（CNVD-2026-28535）](iot-firmware-boa-pin-command-injection.md) | verified | high | 2026-11-06 |
| [D-Link DIR-615/645/815 service.cgi REQUEST_URI 参数命令注入（CNVD-2018-01084，固件 1.03 及之前）](iot-dlink-dir615-645-815-service-cgi-event-command-injection.md) | verified | medium | 2026-11-07 |
| [D-Link DIR-619L/DIR-605L CVE-2018-20056：/bin/boa 的 formLanguageChange 把 currTime 拼进 sprintf("%s?t=%s") 造成栈溢出，经 send_r_moved_perm 双重 sprintf 触发 MIPS 大端 ROP 反弹 shell](iot-dlink-dir619l-dir605l-cve-2018-20056-boa-formlanguagechange-currtime-sprintf-stack-overflow-rop.md) | verified | medium | 2026-12-15 |
| [D-Link DIR-619L/DIR-605L CVE-2018-20057：/bin/boa 的 formSysCmd 把 sysCmd 参数 snprintf 进 "%s 2>&1 > /tmp/syscmd.log" 交 system，登录后 /goform/formSysCmd 注入 telnetd](iot-dlink-dir619l-dir605l-cve-2018-20057-boa-formsyscmd-syscmd-command-injection.md) | verified | medium | 2026-12-15 |
| [D-Link DIR-816 CVE-2018-17066：时间设置参数未过滤，date -s 拼接导致 doSystem 命令注入](iot-dlink-dir816-cve-2018-17066-date-cmd-injection.md) | verified | medium | 2026-11-08 |
| [D-Link DIR-818LW/DIR-828 CVE-2018-19986：HNAP1 SetRouterSettings 的 RemotePort 经 /inf/wan1/web 流入 iptables 命令拼接，telnetd 注入拿 shell](iot-dlink-dir818lw-dir828-cve-2018-19986-hnap-setroutersettings-remoteport-iptables-cmd-injection.md) | verified | medium | 2026-12-15 |
| [D-Link DIR-820L /get_set.ccp DeviceName 换行绕过 ncc2 黑名单命令注入（CVE-2022-26258）](iot-dlink-dir820l-get-set-device-name-command-injection.md) | verified | high | 2026-11-08 |
| [D-Link DIR-820L /ping.ccp ping_addr 换行注入 ncc2 doPingV6（CVE-2022-34974）](iot-dlink-dir820l-ping-ccp-ping-addr-command-injection.md) | verified | high | 2026-11-08 |
| [D-Link DIR-823G /cgi-bin 敏感 CGI 无鉴权：未授权导出/导入配置、下载 syslog、上传固件](iot-dlink-dir823g-cgibin-unauth-settings-syslog-firmware.md) | verified | high | 2026-12-20 |
| [D-Link DIR-823G /HNAP1 SOAP 接口缺鉴权：未认证调用 SetPasswdSettings 直接改管理员密码](iot-dlink-dir823g-hnap1-setpasswdsettings-unauth-password-change.md) | verified | high | 2026-12-20 |
| [D-Link DIR-823G CVE-2019-7297：HNAP1 用 SetNetworkTomographySettings 把 Address 存进 APMIB，GetNetworkTomographyResult 再把 Address 拼进 ping 命令交 system，分号注入启动 telnetd](iot-dlink-dir823g-cve-2019-7297-hnap-getnetworktomographyresult-address-ping-command-injection.md) | verified | high | 2026-12-15 |
| [D-Link DIR-823G CVE-2019-7298：/HNAP1 的 websHNAPHandler 把 POST body 拼入 echo 命令交 system，单引号加反引号命令替换注入](iot-dlink-dir823g-cve-2019-7298-hnap1-echo-system-command-injection.md) | verified | high | 2026-11-16 |
| [D-Link DIR-830L /mydlink_api.ccp api_page 命令注入：API 查找失败分支把参数拼进 _system 的 echo 日志命令，闭合引号 + %0a 以 root 执行](iot-dlink-dir830l-mydlink-api-ccp-api-page-command-injection.md) | verified | high | 2026-12-12 |
| [D-Link DIR-830L /web_access.ccp setfolder 路径穿越：path/folder 未过滤 ./ 直接拼进 /var/tmp/usb 后 mkdir，可在任意可写路径建目录（如 /www）](iot-dlink-dir830l-web-access-ccp-setfolder-mkdir-path-traversal.md) | verified | high | 2026-12-12 |
| [D-Link DIR-850L cgibin hnap_main 栈溢出：HTTP_SOAPACTION 头经 getenv 取回后 strcat 进栈缓冲无长度限制，SOAPAction 超 547 字节覆盖 PC（MIPS 无 canary/NX 关闭/无 PIE）](iot-dlink-dir850l-cgibin-hnap-main-soapaction-strcat-stack-overflow.md) | verified | medium | 2026-12-15 |
| [D-Link DIR-850L 双漏洞链获取 root shell：hedwig.cgi 未授权 XML 经 fatlady service 路径穿越读取管理员明文口令，DEVICE.TIME ntp server 写入命令注入 + pigwidgeon 激活 telnetd](iot-dlink-dir850l-hedwig-fatlady-service-traversal-ntp-command-injection-telnetd.md) | verified | medium | 2026-12-14 |
| [D-Link DNS-320 login_mgr.cgi 未认证命令注入：登录失败分支把 port 参数拼入 system()（CVE-2019-16057）](iot-dlink-dns320-login-mgr-port-command-injection.md) | verified | medium | 2026-12-14 |
| [D-Link DWR-932B appmgr UDP 39889 后门：收到 HELODBG 即 system 启动 telnetd -l /bin/sh 得到 root shell](iot-dlink-dwr932b-appmgr-helodbg-udp-39889-telnetd-root-backdoor.md) | verified | medium | 2026-12-10 |
| [D-Link DWR-932B fotad 固件升级客户端硬编码 Basic 认证凭证：qdpc:qdpc / qdpe:qdpe / qdp:qdp 以 Base64 常量写死](iot-dlink-dwr932b-fotad-hardcoded-fota-basic-credential.md) | verified | low | 2026-12-10 |
| [D-Link DWR-932B 固件 hostapd/wpa_supplicant 配置硬编码默认 Wi-Fi 口令 1234567890（SSID QSoftAP）](iot-dlink-dwr932b-default-wifi-psk-1234567890-qsoftap.md) | verified | medium | 2026-12-10 |
| [D-Link DWR-932B 固件硬编码默认 WPS PIN 28296607：wifi_get_default_wps_pin 取 factory.ini 失败即回退常量，可借 WPS 推导 Wi-Fi PSK](iot-dlink-dwr932b-hardcoded-wps-enrollee-pin-28296607.md) | verified | medium | 2026-12-10 |
| [D-Link DWR-932B 未配置状态由 appmgr 自动创建默认管理员 admin/admin（uid 168，/bin/sh）](iot-dlink-dwr932b-appmgr-default-admin-credential-chpasswd.md) | verified | high | 2026-12-10 |
| [D-Link sc_mgr.cgi 未授权命令注入：sub_8D14 把 cookie username 拼进 echo 命令交给 system，单引号闭合 + & 注入并回显](iot-dlink-sc-mgr-cgi-cookie-username-command-injection.md) | verified | high | 2026-12-12 |
| [D-Link 固件 telnetd 硬编码账号 Alphanetworks：密码取 /etc/config/image_sign，从固件即可推出登录口令](iot-dlink-dir868lc-telnetd-alphanetworks-image-sign.md) | verified | medium | 2026-11-16 |
| [D-Link/TrendNet getcfg.php 未授权读取账户口令：换行注入绕过 AUTHORIZED_GROUP + SERVICES 加载 DEVICE.ACCOUNT](iot-dlink-getcfg-php-cve-2018-7034-account-disclosure.md) | verified | high | 2026-11-08 |
| [D-Link/WayOS USB 共享组件 usb_paswd.asp hname 命令注入：jhttpd 拼 echo 到 /etc/smbusers 时进 system](iot-dlink-wayos-usb-paswd-hname-command-injection.md) | verified | high | 2026-11-08 |
| [DrayTek Vigor cvmcfgupload 上传 filename 命令注入（CVE-2020-15415）：cgiEscape 后拼入 mkdir -p 的单引号路径，未认证执行命令](iot-draytek-vigor-cvmcfgupload-filename-command-injection-cve-2020-15415.md) | verified | high | 2026-11-17 |
| [DrayTek Vigor2960/3900/300B mainfunction.cgi login 的 keyPath 命令注入（CVE-2020-8515）：过滤 ;|> 空格后仍可用 %0a 与 ${IFS} 未认证执行命令](iot-draytek-vigor-mainfunction-login-keypath-command-injection-cve-2020-8515.md) | verified | high | 2026-11-17 |
| [DrayTek Vigor2962 CVE-2024-41592：GetCGI 不校验 & 参数个数导致跨栈帧溢出，借零值局部变量打断 FreeCtrlName 释放链后 ROP 执行命令](iot-draytek-vigor2962-cve-2024-41592-getcgi-amp-count-stack-overflow.md) | verified | high | 2026-12-10 |
| [DrayTek Vigor3900 认证命令注入（CVE-2024-44844/44845）：sub_ACD4 替换 && 却漏单个 &，get_cert_content name 直接拼 shell](iot-draytek-vigor3900-command-injection-cve-2024-44844-44845.md) | verified | high | 2026-12-10 |
| [GenieACS CVE-2021-46704 认证前命令注入：/api/ping/:host 直接拼进 ping 命令，child_process.exec 命令替换执行](iot-genieacs-cve-2021-46704-ping-host-command-injection.md) | verified | high | 2026-11-15 |
| [GL-iNet 路由器 s2s RPC enable_echo_server 的 port 命令注入（CVE-2024-39226）：atoi 数字校验后原字符串拼入 system，$() 触发](iot-glinet-s2s-enable-echo-server-port-cmd-injection-cve-2024-39226.md) | verified | high | 2026-12-10 |
| [GPON 路由器 diag_Form 诊断 ping 命令注入：POST /GponForm/diag_Form?images/ 的 dest_host 用分号或反引号拼接 wget 下载远程脚本](iot-gpon-diag-form-ping-dest-host-command-injection-wget.md) | verified | medium | 2026-12-19 |
| [HiSilicon DVR 9527/tcp 应用控制台：任意低权限应用账号登录后用 shell 命令即得 root shell](iot-hisilicon-dvr-9527-console-any-account-root-shell.md) | verified | high | 2026-12-16 |
| [HiSilicon DVR Sofia/uc-httpd 内置 Web 服务 GET 路径栈溢出（无 canary、栈可执行）：覆盖 $pc 跳 ARM connectback shellcode 未授权 root RCE](iot-hisilicon-dvr-uc-httpd-get-path-stack-overflow-arm-shellcode.md) | verified | high | 2026-12-16 |
| [HiSilicon DVR Telnet(23/tcp) 硬编码 root DES 哈希 absxcfbgXtb3o：hashcat -m1500 掩码 ?l?d 六位约 2.5 分钟破出 xc3511 直登 root](iot-hisilicon-dvr-telnet-hardcoded-root-des-hash-xc3511.md) | verified | high | 2026-12-16 |
| [HiSilicon DVR uc-httpd 目录遍历（GET ../../etc/passwd）：任意文件读取与目录列表，可读 /etc/passwd、/mnt/mtd 配置、录制视频与 /proc](iot-hisilicon-dvr-uc-httpd-directory-traversal-arbitrary-read.md) | verified | high | 2026-12-16 |
| [HiSilicon hi3520d DVR「Sofia」固件硬编码通用密码 I0TO5Wv9：任意用户名直登 Web/RTSP/9527 控制台，存储哈希也可直接当口令](iot-hisilicon-dvr-sofia-hardcoded-password-i0to5wv9.md) | verified | high | 2026-12-16 |
| [IoT inkon：lighttpd login.cgi 的 Goto_chidx 把 wlanUrl sprintf 进 0x80 栈缓冲区（未授权），MIPS32el ROP 修复 $gp 后借 libwebutil do_system 执行命令](iot-inkon-login-cgi-goto-chidx-wlanurl-sprintf-overflow-mips-gp-rop.md) | verified | high | 2026-12-10 |
| [IPC 固件 UDP JSON RPC 命令注入：mp_rate 拼进 system 并覆盖 rtwpriv 回显](iot-ipc-json-rpc-mp-rate-command-injection.md) | verified | high | 2026-11-06 |
| [ipTIME AX2004M /cgi 别名路径绕过 /sess-bin 会话校验（未授权修改管理员密码）](iot-iptime-ax2004m-cgi-alias-path-auth-bypass.md) | verified | high | 2026-11-06 |
| [ipTIME AX2004M 隐藏调试后门 d.cgi：硬编码密钥 aaksjdkfj + cmd 参数 popen 命令执行](iot-iptime-ax2004m-dcgi-debug-backdoor-command-injection.md) | verified | high | 2026-11-06 |
| [jhttpd proxy_client.asp 的 proxy_srv 命令注入：httpd_get_parm 取值经 nvram_set/snprintf 拼进 jhl_system，反引号执行 wget](iot-jhttpd-proxy-client-asp-proxy-srv-command-injection.md) | verified | high | 2026-11-08 |
| [MikroTik RouterOS ≤6.38.4 Chimay-Red 漏洞利用：mknod+telnet 管道流式上传并运行 TinyShell 后门](iot-mikrotik-chimay-red-stackclash-tinyshell-upload.md) | verified | high | 2026-11-09 |
| [NetCore/磊科路由器 igdmtpd 53413/UDP 后门：硬编码用户名 netcore 认证 + popen 执行任意命令](iot-netcore-igdmtpd-udp-53413-netcore-popen-backdoor.md) | verified | low | 2026-11-16 |
| [NETGEAR R6700V3 WAN 侧未授权 RCE（CVE-2022-27646/27644）：circled 以 curl -k 拉取 circleinfo.txt 栈溢出，gadget 调 system](iot-netgear-r6700v3-circled-circleinfo-stack-overflow-rce.md) | verified | medium | 2026-11-13 |
| [Netgear R9000 uhttpd 认证前命令注入（CVE-2019-20760）：Basic 认证密码段未过滤进 snprintf→system，伪造 Authorization 头即 root RCE](iot-netgear-r9000-uhttpd-basic-auth-command-injection-cve-2019-20760.md) | verified | high | 2026-11-18 |
| [Netgear 多型号 httpd mtenFWUpload 栈溢出：无长度校验的 memcpy 覆盖 R4-R11/PC，跳 0x3D000 调 system 执行 root 命令](iot-netgear-r7000-mtenfwupload-httpd-stack-overflow-rce.md) | verified | medium | 2026-11-17 |
| [OEM 同源设备漏洞迁移：飞鱼星/迈普 send_order.cgi name 参数命令注入（uid=0）](iot-oem-same-fingerprint-send-order-cgi-command-injection.md) | verified | high | 2026-11-08 |
| [Tapo 摄像头 RTSP 后门账户：改 user_management 的 third_account（passwd 大写 MD5 + 复用另一台 App 生成的 RSA ciphertext），写回 flash 重启后用 VLC 看流](iot-tapo-third-account-rtsp-config-ciphertext-backdoor.md) | verified | medium | 2026-11-13 |
| [Tenda AC15 /goform/SetSambaCfg usbName 命令注入：action=del 绕过条件，usbName 以分号拼接进 shell（CVE-2018-18728）](iot-tenda-ac15-setsambacfg-usbname-command-injection.md) | verified | medium | 2026-12-10 |
| [Tenda AC15 /goform/telnet 命令注入（CVE-2025-25632）：doSystemCmd 拼接 lan.ip 启动 telnetd](iot-tenda-ac15-goform-telnet-command-injection.md) | verified | medium | 2026-11-07 |
| [TOTOLINK /boafrm/formSysCmd 的 sysCmd GET 参数经 sprintf 拼进 system() 造成未授权命令注入（CVE-2024-51228）](iot-totolink-boafrm-formsyscmd-syscmd-command-injection.md) | verified | low | 2026-11-08 |
| [TOTOLINK A3700R cstecgi.cgi UploadFirmwareFile 的 FileName 拼进 doSystem("mv %s %s") 导致命令注入（CVE-2023-46574）](iot-totolink-a3700r-cstecgi-uploadfirmwarefile-filename-command-injection.md) | verified | high | 2026-11-11 |
| [TOTOLINK NR1800X lighttpd formLoginAuth.htm authCode=1 登录绕过：伪造 authCode 直接创建 SESSION_ID 进后台](iot-totolink-nr1800x-formloginauth-authcode-login-bypass.md) | verified | high | 2026-11-08 |
| [TP-Link AC1750（Archer A7/C7）LAN 侧未授权 RCE：tdpServer 共享内存注入 → sync-server OneMesh 列表栈溢出覆写 $ra 执行 RWX 堆 shellcode](iot-tplink-ac1750-tdpserver-onemesh-sync-server-stack-overflow-rce.md) | verified | high | 2026-11-13 |
| [TP-Link AX1800 /cgi-bin/luci/;stok=/locale country 参数未授权命令注入：popen 拼接 + wget|sh 下载执行（文章推断 CVE-2023-27359）](iot-tplink-ax1800-luci-locale-country-command-injection.md) | verified | medium | 2026-11-08 |
| [TP-Link M7350 qcmap_web_cgi 预认证命令注入（CVE-2019-12103）：JSON webServer 模块 action=1 把 language 未加引号拼入 uci set ...=%s 后 popen 执行](iot-tplink-m7350-qcmap-web-cgi-language-command-injection-cve-2019-12103.md) | verified | high | 2026-12-15 |
| [TP-Link SR20 TDDP v1（UDP 1040）未授权命令注入：CMD_FTEST_CONFIG 的 tftp 拼接与 Lua config_test 加载执行](iot-tplink-sr20-tddp-v1-udp-cmd-injection-lua.md) | verified | high | 2026-11-08 |
| [TP-Link TL-R600VPN httpd 栈溢出 payload 的 toUpper 过滤绕过：用允许字符集写 MIPS stub 调 memcpy，把堆上未变形的原始请求数据搬到栈上再跳转执行](iot-tplink-tl-r600vpn-httpd-toupper-filter-bypass-memcpy-stub.md) | verified | high | 2026-12-18 |
| [TP-Link TL-R600VPN httpd 的 httpGetMimeTypeByFileName 对无扩展名 /fs/ 页面反向扫「.」越界到邻接堆数据，经 toUpper 拷入栈缓冲区溢出 $ra 的认证后 RCE](iot-tplink-tl-r600vpn-httpd-fs-mimetype-backward-scan-stack-overflow-rce.md) | verified | high | 2026-12-18 |
| [TP-Link TL-WR841N TRACEROUTE_DIAG host 参数命令注入（CVE-2020-35576）：双引号闭合 + 反引号执行，X_TP_Result 回读输出](iot-tplink-tl-wr841n-traceroute-diag-host-command-injection-cve-2020-35576.md) | verified | high | 2026-11-17 |
| [TP-Link WR740 固件调试后门：httpDebugInit 注册隐藏 URL + 硬编码 osteam/5up + pty 命令执行](iot-tplink-wr740-httpdebug-backdoor-pty-cmd.md) | verified | high | 2026-11-08 |
| [Western Digital My Cloud Pro PR4100 login_mgr.cgi 认证前栈溢出 RCE：base64decode 越界写使 NUL 终止符后移到缓冲区外，传播到 check_login 的 strcpy 溢出，借 lea rsp/call system 复合 gadget 栈迁移执行命令](iot-wd-pr4100-login-mgr-cgi-preauth-stack-overflow-rce.md) | verified | medium | 2026-11-18 |
| [ZeroShell /cgi-bin/kerbynet 的 x509type 参数未授权命令注入（CVE-2019-12725）：用换行符跳出单引号，借 sudo tar --checkpoint-action=exec 执行任意命令](iot-zeroshell-kerbynet-x509type-unauth-command-injection.md) | verified | medium | 2026-11-08 |
| [ZKTeco 终端二维码 SQL 注入：20 字节限制下用 ' or 1=1 -- 伪造有效用户](iot-zkteco-qr-sqli-auth-bypass.md) | verified | medium | 2026-11-08 |
| [Zoom ZTP 零接触配置未验证设备所有权：认领任意 MAC 下发恶意模板与固件，配合 AudioCodes 校验和缺陷远程接管桌面电话](iot-zoom-ztp-mac-claim-malicious-firmware-takeover.md) | verified | high | 2026-11-11 |
| [天翼网关 HG261GS：baseinfoSet.cgi 明文密码泄露 + telnet.cgi InputCmd 命令执行，经 telnetenable.cgi/iptables/passwd 获得 root telnet](iot-hg261gs-telnet-cgi-inputcmd-command-injection-root-telnet.md) | verified | high | 2026-11-18 |
| [安凯（anyka）平台摄像头 Wi-Fi 配网脚本 PSK 命令注入：sh -c 拼接 wpa_cli 拿 root 并经 jffs2 持久化](iot-camera-wifi-psk-shell-injection-jffs2-persistence.md) | verified | high | 2026-11-08 |
| [小米 AX9000 CVE-2023-26315：xqdatacenter→thrifttunnel→datacenter→plugincenter 认证后命令注入（root RCE）](iot-xiaomi-ax9000-cve-2023-26315-xqdatacenter-plugincenter-command-injection.md) | verified | high | 2026-11-06 |
| [小米/红米路由器 set_config_iotdev ssid 命令注入开启 SSH：持登录 stok 改 nvram ssh_en 并启动 dropbear，root/admin 登录](iot-xiaomi-misystem-set-config-iotdev-ssid-command-injection-ssh.md) | verified | high | 2026-11-09 |
| [小米路由器 BE10000 Pro xqdatacenter→thrifttunnel→datacenter 链命令注入（认证后 root RCE）](iot-xiaomi-be10000-xqdatacenter-thrifttunnel-command-injection.md) | verified | high | 2026-11-06 |
| [嵌入式 Linux 的 runit 服务目录 /var/service 可写：覆盖 /var/service/<svc>/run 启动脚本，再向 supervise/control 命名管道写 k、u 让 runsv 用新脚本重启服务，以 root 执行任意命令](iot-runit-var-service-run-overwrite-control-restart-root.md) | verified | medium | 2026-12-22 |
| [嵌入式设备仅获 shell/telnet 时的文件上传：busybox ftpd/tftpd 起服务、python 临时服务器与 openssl base64 分段解码](iot-embedded-file-upload-busybox-ftpd-openssl-base64.md) | verified | high | 2026-12-14 |
| [广达 Quanta 服务器主板 BMC（AMI MegaRAC/lighttpd libmodhapi）登录接口 /index_imp.js 的 id/pw 参数经 sprintf 拼入 system 造成未授权命令注入，借 wget+armle ELF 反弹 meterpreter](iot-quanta-bmc-index-imp-js-id-pw-command-injection.md) | verified | high | 2026-11-21 |
| [思科 RV110W guest_logout.cgi 的 sscanf %[^;] 栈溢出：覆盖保存的 s0/ra 借 libc 两段跳板落到栈上执行 MIPS 反弹 shell（未认证 RCE）](iot-cisco-rv110w-guest-logout-cgi-sscanf-stack-overflow-rce.md) | verified | high | 2026-11-17 |
| [摄像头 APP 登录结果 Hook 绕过：Frida 篡改 LoginDev result=0 无密码拉取实时视频流](iot-camera-app-login-result-hook-bypass.md) | verified | high | 2026-11-08 |
| [某品牌 DVR 固件 telnetd 后门：登录提示前 printf("passwd:%s") 打印口令的 MD5 串，直接把它填入 Password 即可以 root 登录（CVE-2018-10734）](iot-dvr-telnetd-banner-print-passwd-md5-root-login.md) | verified | high | 2026-12-21 |
| [某品牌网络摄像头 downloadMedias.cgi 未授权任意文件读取：query_string 当绝对路径且只校验 /mnt/auto/ 前缀，/mnt/auto/../../etc/passwd 路径穿越读任意文件（CVE-2017-9828）](iot-camera-downloadmedias-cgi-mnt-auto-prefix-traversal-arbitrary-file-read-cve-2017-9828.md) | verified | high | 2026-12-21 |
| [某品牌网络摄像头 testserver.cgi 邮件测试接口未授权命令注入：senderemail 拼入 sh -c 字符串，decode.sh 滤掉双引号与尖括号且真实空格被截断，用 ${IFS} 与 |tee 绕过并借文件读取回显（CVE-2017-9829）](iot-camera-testserver-cgi-senderemail-sh-c-command-injection-ifs-tee-cve-2017-9829.md) | verified | high | 2026-12-21 |
| [某家庭网关/光猫 NTP 时间设置 sntpcfg.cgi 的 ntpServer 参数命令注入：sntp 经 system 调 /bin/ntpdate，填 ;echo"test">/tmp/test.txt 写文件验证盲 RCE](iot-gateway-sntpcfg-ntpserver-command-injection-ntpdate.md) | verified | high | 2026-12-21 |
| [某无人机桌面助手本地 WebSocket 服务无鉴权（19870 端口监听全网卡、硬编码 AES 仅作协议加密）：SetPasswordEx 改热点密码 + DoRebootWifi 重启，独占劫持无人机](iot-drone-assistant-websocket-wifi-password-hijack.md) | verified | high | 2026-12-21 |
| [某无线接入点管理 Web 接口 /web_action.do 的 action=shell 直接执行 command 参数：任意系统命令经 XML CDATA 回显](iot-ap-management-web-action-shell-command-cdata-rce.md) | verified | medium | 2026-12-22 |
| [某系列光猫 password_CM.cgi 无鉴权读取并可重置管理员密码：GET 直接返回 password_username/password_pass，POST password_pass 即写入新密码](iot-ont-password-cm-cgi-unauth-credential-read-reset.md) | verified | medium | 2026-12-22 |
| [某系列光猫 uploadfile.htm.cgi/uploadcgi.cgi 任意文件上传：multipart 只校验请求头不校验文件类型，uploadpath 参数决定落盘目录](iot-ont-uploadcgi-multipart-arbitrary-file-upload-uploadpath.md) | verified | medium | 2026-12-22 |
| [某路由器内置远程下载服务 /login 把 snprintf 返回值当 HTTP 响应发送长度：0x100 缓冲越界回显堆数据，单请求泄露 libc 基址（CVE-2016-5367）](iot-router-download-svc-login-snprintf-retlen-response-overread-libc-leak-cve-2016-5367.md) | verified | high | 2026-12-21 |
| [某路由器内置远程下载服务 /login 的 Cookie 值未转义换行即写入 ini 配置：jumpkey 注入 [license] server_addr 新配置段（CVE-2016-5366）](iot-router-download-svc-cookie-newline-ini-config-injection-cve-2016-5366.md) | verified | high | 2026-12-21 |
| [某路由器内置远程下载服务 etm.ini server_addr 栈溢出（CVE-2016-5365）：未授权 /stopthunder 停进程由监控脚本重启触发，ARM32 ROP 写 .data 调 system 经 busybox ftpget 下载反弹 shell](iot-router-download-svc-server-addr-stack-overflow-restart-arm32-rop-ftpget-reverse-shell-cve-2016-5365.md) | verified | high | 2026-12-21 |
| [瑞斯康达 MSG2200-T4 智能网关 /vpn/list_base_config.php template 命令注入：反引号写 PHP WebShell](iot-raisecom-msg2200-t4-list-base-config-template-command-injection.md) | verified | high | 2026-11-07 |
| [经目录遍历读 /proc/<pid>/smaps 定位 7 个连续 8188kB 映射中的 rwxp 线程栈：推断栈区基址绕过 ASLR，配合 GET 栈溢出 RCE](iot-hisilicon-dvr-proc-pid-smaps-stack-leak-aslr-bypass.md) | verified | high | 2026-12-16 |
| [网关 BOA /boafrm/web_ping_exe.cgi 无授权诊断 ping 命令注入：boaGetVar 取 Ping_host_text 等参数 strcat 到 "/usr/bin/diag ping " 后 execv("/bin/sh","-c")，diag 脚本 Ping() 未加引号拼接 ping 命令](iot-gateway-boa-web-ping-exe-cgi-diag-ping-command-injection.md) | verified | high | 2026-12-20 |
| [网关 diag 命令注入修复两度绕过：只按 ";" 切分参数（strtok_r）时改用 "||"；Web 过滤 & | ; \ 时改用反引号 / $() 命令替换](iot-gateway-diag-cmd-injection-fix-bypass-separator-backtick-cmdsub.md) | verified | high | 2026-12-20 |
| [网关「修复未授权」带出的硬编码后门账号：受限页面（telnet/backup/固件升级等）用 strstr 校验 URL 中的 username=root&password=!@qw34er，口令写死固件；二版改 MD5+base64 编码串 strcmp 仍可还原](iot-gateway-restricted-page-query-param-hardcoded-backdoor-account.md) | verified | high | 2026-12-20 |
| [联网设备 OTA 固件升级走明文 HTTP：对设备与升级服务器之间做 MITM 嗅探升级流量，定位镜像下载 URL 后直接重放请求取回完整固件包](iot-ota-http-mitm-firmware-image-capture.md) | verified | medium | 2026-12-22 |
| [设备下载守护进程按远端 CSV 清单取文件：name/filename 列未过滤 ../，/tmp/sequences/<name>/<filename> 拼接产生目录遍历任意文件写（以 root 覆盖 /etc/shadow、/var/service 等）](iot-daemon-csv-filename-path-traversal-arbitrary-write.md) | verified | medium | 2026-12-22 |
| [路由器固件 socket 服务命令注入：system("echo %s") 用 ; 或 | 截断，无回显时用 bash -c 包 bash -i >& /dev/tcp 反弹 shell（绕过 /bin/sh 的 Bad fd number）](iot-socket-cmd-echo-system-command-injection-bash-c-reverse-shell.md) | verified | high | 2026-12-17 |
| [锐捷 EW 系列 /cgi-bin/luci/api/auth 未认证 merge 方法：lua 直接把 params 透传给 uf_client_call，最终在 unifyframe-sgi 的 ufm_popen 命令注入（CVE-2023-34644）](iot-ruijie-eweb-api-auth-merge-jsonrpc-ufm-popen-cmd-injection.md) | verified | medium | 2026-11-09 |
| [锐捷 RG-EG 网关登录接口命令注入：username/password 拼接 webmaster 设备命令，`?` 分隔执行任意 CLI 命令](iot-ruijie-rg-eg-login-webmaster-device-cli-command-injection.md) | verified | high | 2026-11-11 |
| [锐捷网关系列 guest_auth/guestIsUp.php ip 参数拼接 app_auth_hook.elf：未授权命令注入通杀 GetShell](iot-ruijie-eg-guest-auth-guestisup-ip-command-injection.md) | verified | high | 2026-11-18 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
