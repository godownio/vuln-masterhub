# 应急响应

## 这层是什么

入侵排查、处置与恢复。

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
| [CentOS 5/6 定时任务排查别漏 /etc/anacrontab：cron.hourly/0anacron → /usr/sbin/anacron -s 按 /var/spool/anacron 日期戳触发 period/delay/job-identifier/command 条目](defense-incident-response-centos-anacron-cron-daily-chain-hidden-persistence.md) | verified | high | 2026-12-22 |
| [CentOS 5/6 开机启动项排查：SysV /etc/inittab 的 id:runlevel:action:process 可直接挂进程（如 0:235:once:/bin/vinc），CentOS 6 upstart 只在 /etc/init/*.conf 生效（inittab 仅剩默认 runlevel），再核对 rc.sysinit、init.d 与 rc.local](defense-incident-response-centos5-6-boot-persistence-inittab-upstart-rclocal.md) | verified | high | 2026-12-22 |
| [Docker 容器内 Tomcat 挖矿入侵溯源：从 WebShell、crontab 到隐藏挖矿二进制与矿池定位](defense-incident-response-docker-tomcat-mining-triage.md) | verified | high | 2026-11-06 |
| [D盾分级扫描 Web 根目录：按级别定位 eval/已知后门与日志残留](defense-incident-response-dshield-level-webshell-triage.md) | verified | medium | 2026-11-08 |
| [IIS apppool 低权 RCE 的影响面与延时利用面：站点目录与 web.config（连接串、machineKey）可读、%TEMP% 可写、可主动出网，「此刻无外联」不等于安全](defense-incident-response-iis-apppool-rce-impact-delayed-credential-risk.md) | draft | high | 2026-12-25 |
| [IIS/ASP.NET 动态编译注入 RCE（CVE-2026-142748）应急定性四层证据链：IIS 日志 WinSxS/aspnet_webadmin 路径 200 → Temporary ASP.NET Files 注入残留 → w3wp 派生 vbc/cmd/whoami 进程 → %TEMP% 回显文件互证](defense-incident-response-iis-aspnet-dynamic-compile-rce-four-layer-triage.md) | draft | high | 2026-12-25 |
| [JSP include 片段型后门定位：WEB-INF 片段目录按 mtime 与 Unicode 转义指纹锁定，再沿 include 链找宿主页](defense-incident-response-jsp-include-fragment-unicode-backdoor-triage.md) | verified | medium | 2026-12-13 |
| [Linux C2 木马清除顺序：先断看门狗与载体，再杀主进程并清理 /dev/shm 残留](defense-incident-response-linux-c2-watchdog-cleanup-order.md) | verified | high | 2026-11-05 |
| [Linux IoT 僵尸网络主机排查与狩猎：find 查隐藏可执行文件、cron/持久化五件套、ld.so.preload、/proc/*/exe (deleted) 扫描，YARA 以 buildinfo 模块名 catstorm/Bot 为锚点，命令审计检索 IOT_DONE 回显](defense-incident-response-linux-iot-botnet-hidden-exe-cron-deleted-exe-triage.md) | verified | high | 2026-12-25 |
| [Linux Web 服务器入侵应急排查清单：UID0/登录用户/sudoers、隐藏与近期文件、rc.d/init.d、crontab、systemd、软件包](defense-incident-response-linux-web-intrusion-triage-checklist.md) | verified | high | 2026-11-08 |
| [Linux 失陷主机带宽变现：proxyware 客户端藏点目录与内存盘、或 docker run 官方镜像出租住宅代理](defense-incident-response-linux-proxyware-hidden-dir-docker-monetization.md) | verified | medium | 2026-12-13 |
| [Linux 已删除文件恢复：从仍持有 fd 的进程经 /proc/<pid>/fd 读回内容](defense-incident-response-proc-pid-fd-deleted-file-recovery.md) | verified | high | 2026-12-13 |
| [Linux 应急历史命令取证：bash_history 定位 hydra/medusa 爆破与 useradd UID 0 后门](defense-incident-response-bash-history-hydra-useradd-uid0.md) | verified | high | 2026-11-08 |
| [Linux 应急溯源链：.raw 镜像恢复删除下载脚本 + .viminfo 定位被编辑的 systemd 服务，顺链找到 LKM 下载者与远控木马](defense-incident-response-linux-viminfo-systemd-lkm-downloader-pivot.md) | verified | medium | 2026-12-09 |
| [Linux 挖矿入侵取证：/etc/passwd 新增用户 + 用户目录 .log.txt 外联 IP + 隐藏 .idea 目录中 lolMiner/mine_doge.sh 的矿池与钱包](defense-incident-response-linux-miner-dotidea-lolminer-mine-doge-pool-wallet.md) | verified | high | 2026-11-13 |
| [Linux 挖矿应急响应：auth.log 定位 SSH 爆破源与被替换 sshd，dnsmasq 日志溯源矿池域名并识别 kinsing 家族](defense-incident-response-linux-ssh-bruteforce-sshd-backdoor-mining-kinsing.md) | verified | medium | 2026-11-07 |
| [Linux 挖矿木马 TTP 速查：插件入口 → Pastebin /bin/httpdns 两段脚本 + /etc/crontab 与三处 cron 冗余（/etc/cron.d/root、/etc/cron.d/apache、/var/spool/cron/root）→ .jpg 伪装 ELF（/tmp/kworkerds、netdns 服务、:56415 探测备用矿工）→ /etc/ld.so.preload + libdns.so 劫持 readdir 隐藏 kworkerds 进程](defense-incident-response-linux-httpdns-miner-readdir-rootkit-ttps.md) | verified | medium | 2026-12-20 |
| [Linux 挖矿木马三层组件应急：i.sh 经 cron 每 5 分钟拉取 → ddg.2021 守护下载 wnTKYg（CryptoNight / Stratum 443 矿工），按 清 cron → 杀守护与矿工 → 删文件 顺序清除](defense-incident-response-linux-miner-ish-ddg-wntkyg-cron-watchdog-cleanup.md) | verified | medium | 2026-12-21 |
| [Linux 挖矿木马应急响应：伪装 kswapd0 的 .configrc 脚本组、cron 驻留与 base64/perl 后门改写 authorized_keys](defense-incident-response-linux-miner-kswapd0-configrc-perl-authorized-keys.md) | verified | high | 2026-11-17 |
| [Linux 挖矿木马竞品查杀与自保脚本（a7 类）：killall -9 竞品矿工 + chmod -x 竞品样本 + 清空含 redis 的 cron + 移走竞品 /etc/ld.so.preload + LD_PRELOAD(libprocesshider) 隐藏自身 x7 + known_hosts SSH 横向 + 卸载国产杀软](defense-incident-response-linux-miner-competitor-kill-a7-script-ld-preload-known-hosts.md) | verified | medium | 2026-12-20 |
| [Linux 离线镜像溯源：qemu-img raw→vmdk 启动进 init=/sysroot/bin/sh 重置密码抓外连，按相似 systemd 单元与硬链接定位伪装 systemd-journald 的后门进程](defense-incident-response-linux-offline-image-fake-systemd-journaled-service.md) | verified | medium | 2026-12-10 |
| [LKM rootkit 应急：modules.dep 修改时间定位 diamorphine，kill -63 + rmmod 揭示 secret_ 前缀隐藏的 UID0 后门服务](defense-incident-response-lkm-diamorphine-modules-dep-secret-reveal.md) | verified | high | 2026-11-09 |
| [MySQL 蜜罐溯源反制：伪造服务端发 LOAD DATA LOCAL INFILE 请求读取攻击者客户端本地文件（微信/Chrome 取证）](defense-incident-response-mysql-rogue-server-local-infile-client-file-read.md) | verified | high | 2026-11-09 |
| [Petya 新变种勒索行为链：CVE-2017-0199 RTF 邮件投递 → MS17-010/弱口令横向；DLL 提权、DeviceIOControl 覆写 MBR 伪装 CHKDSK 勒索、RSA+AES 加密、释放 PsExec（dllhost.dat）与 wevtutil 清日志](defense-incident-response-petya-variant-ransomware-behavior-chain.md) | verified | medium | 2026-12-22 |
| [PowershellMiner 无文件挖矿蠕虫 TTP 速查：info*.ps1 内存驻留（WMI 永久事件订阅每 5600 秒 + root\default:Win32_Services 属性藏 Base64 载荷）→ 门罗币矿池 14444/80 → Mimikatz SMB 爆破 + WMIExec PTH + MS17-010 回退横向 → 杀竞品 3333/5555/7777 端口进程](defense-incident-response-powershellminer-wmi-fileless-mining-worm-ttps.md) | verified | medium | 2026-12-21 |
| [Python 依赖投毒（启动钩子）应急处置：先断网并禁跑目标环境 python/pip list/show/uninstall（二次触发），宿主机只读离线取证（.pth/sitecustomize.py/残留子进程），销毁重建而非就地降级，静态凭据轮换与 OIDC/托管身份 24h+ 云侧审计](defense-incident-response-python-dependency-poisoning-startup-hook-no-run-offline-triage-rebuild.md) | draft | high | 2026-12-25 |
| [RDPMiner 挖矿蠕虫 TTP 速查：RDP 3389 弱口令爆破（NLBrute + 42 万 IP 清单）传播 → SFX 加密自解压链 → DefaultAccount 后门账号 + 关 UAC/防火墙 + Run 自启 + 改名 xmrig 挖矿 → 定时清理自删](defense-incident-response-rdpminer-rdp-bruteforce-mining-worm-ttps.md) | verified | high | 2026-12-18 |
| [Redis 入侵取证与溯源：redis.log 区分爆破与主从复制、exp.so 模块加载、crontab 反弹与 authorized_keys 用户名追踪](defense-incident-response-redis-log-rogue-module-forensics.md) | verified | high | 2026-11-11 |
| [Rocke 挖矿团伙 TTP 速查：Struts2/WebLogic CVE-2017-10271/ColdFusion CVE-2017-3066 入侵 → cron 下载 logo.jpg（实为 shell 脚本）→ Git 仓库与开放 HFS 托管 bashf/bashg（XMR-stak/XMRig 变种，按架构存为 java、h32/h64 调用）→ a7 竞品查杀 → TermsHost.exe 注入 notepad.exe + 开始菜单 .ur → 假 Flash/Chrome 更新页与隐藏 iframe 挖矿](defense-incident-response-rocke-miner-git-hfs-cron-bashf-bashg-termhost-ttps.md) | verified | medium | 2026-12-20 |
| [SSH 隧道应急排查：-L/-R/-D 转发的日志留痕差异、sshd 多连接/进程树特征与 RDP 流量 mstshash 溯源](defense-incident-response-ssh-tunnel-forwarding-triage-mstshash.md) | verified | high | 2026-11-11 |
| [sshd 后门应急排查：比对 sshd 版本与 /usr/sbin/sshd 时间戳 + strings 查后门邮箱（外发登录信息）+ strace -ff 跟踪 open 写操作定位 /tmp/ilog 类密码记录文件](defense-incident-response-sshd-backdoor-strace-open-write-strings-email-triage.md) | verified | high | 2026-12-22 |
| [TEAMTNT 云主机挖矿样本 TTP 速查：Docker 容器投放 cronb.sh → 杀阿里云/腾讯云安全 agent、关 SELinux/AppArmor → Diamorphine rootkit + hilde 后门账号 → xmrig 挖矿 → masscan/pnscan 扫 Redis 6379 横向](defense-incident-response-teamtnt-cloud-miner-docker-2375-ttps.md) | verified | high | 2026-11-17 |
| [WannaCry 加密前黄金窗口的手工清除：断网开机 → 显示隐藏文件 → 结束 mssecsvc.exe/tasksche.exe 进程树 → 删除 c:\windows 下 mssecsvc.exe、tasksche.exe、qeriuwjhrf 三文件 → netstat 复核 445 外联](defense-incident-response-wannacry-pre-encryption-manual-cleanup.md) | verified | medium | 2026-12-22 |
| [WannaCry 勒索病毒行为链与 ATT&CK 映射：服务持久化 + 删除卷影/备份 + AES/RSA 双层密钥 + Tor C2 + MS17-010 横向](defense-incident-response-wannacry-behavior-chain-attack-mapping.md) | verified | high | 2026-11-10 |
| [Web 根隐藏 dotfile 排查：.tools.sh 内 Base64 数据解码取证](defense-incident-response-hidden-dotfile-base64-decode.md) | verified | high | 2026-11-08 |
| [WebCobra 挖矿木马 TTP 速查：MSI 安装器 → 密码归档 unzip -P 解压 + rundll32 ERDNT.LOC 解密 data.bin → ntdll/user32 脱钩 + 窗口标题/Wireshark/GPU 门控 → x86 注入 svchost 挖 Cryptonight、x64 下载 Claymore 挖 Zcash](defense-incident-response-webcobra-miner-ttps.md) | verified | medium | 2026-12-19 |
| [Windows 挖矿应急：Security 4625 定位 RDP 爆破时间与源 IP，任务管理器顺进程路径发现 xmrig 目录，借 Autoruns 找 systems.bat 守护脚本并读 config.json 提取矿池与钱包](defense-incident-response-windows-xmrig-rdp-bruteforce-triage.md) | verified | high | 2026-12-12 |
| [Windows 权限维持三面排查：Run 键、计划任务与自启动服务的可疑项定位](defense-incident-response-windows-persistence-triage-run-schtask-service.md) | verified | high | 2026-11-07 |
| [Windows 登录溯源：用 LogParser 查 Security.evtx，按 EventID 4624/4625 与时间窗提取用户名和来源 IP](defense-incident-response-logparser-security-evtx-logon-traceback.md) | verified | medium | 2026-11-10 |
| [Wireshark 分协议复盘 Web 入侵：协议分级/会话统计定位攻击者，再按 HTTP、1433、3389 还原时间线](defense-incident-response-pcap-web-intrusion-attacker-timeline.md) | verified | high | 2026-11-07 |
| [WMI 事件订阅后门应急排查与清除：Sysmon 19/20/21 锁定 EventFilter/EventConsumer/Binding，Autoruns WMI 页或 Remove-WmiObject 删除三件套](defense-incident-response-wmi-event-subscription-sysmon-triage-cleanup.md) | verified | high | 2026-12-20 |
| [XiaoBa（PE_XIAOBAMINER）文件感染器+挖矿 TTP 速查：.exe/.com/.scr/.pif 就地感染致宿主不再执行、*.html/*.htm 注入 Coinhive 脚本文、hosts 把杀软/取证域名指到 127.0.0.1、删 SafeBoot 键禁安全模式、删 .gho/.iso、伪装杀软路径自启](defense-incident-response-xiaoba-file-infector-miner-ttps.md) | verified | medium | 2026-12-21 |
| [供应链钓鱼处置：仿冒登录页取证 + 供应商子域/FOFA 历史资产反查定位入口](defense-incident-response-supply-chain-phishing-fake-login-attribution.md) | verified | medium | 2026-11-07 |
| [公网 3306 伪造 MySQL 服务端被动反击：任意查询都回 0xFB LOCAL INFILE 请求包，反向读取扫描器与连入方本机文件](defense-incident-response-rogue-mysql-public-trap-local-infile-scanner-file-read.md) | verified | high | 2026-12-20 |
| [共享 UID 0 账号清理自锁：pkill -u <账号> 按 effective UID 匹配等价杀全部 root 进程（sshd 断），正确顺序是备份→取证→删条目→核验](defense-incident-response-pkill-u-euid-uid0-shared-account-ssh-selflock-cleanup-order.md) | draft | high | 2026-12-25 |
| [勒索事件家族指纹归因与解密渠道选择：按加密后缀/勒索信/释放路径比对，再用 ID Ransomware 与厂商解密库匹配](defense-incident-response-ransomware-family-fingerprint-triage.md) | verified | medium | 2026-11-13 |
| [勒索加密前的反取证与前置脚本行为](defense-incident-response-ransomware-pre-encryption-cleanup.md) | verified | medium | 2026-11-04 |
| [勒索加密后的收尾反取证脚本：写 EulaAccepted 注册表让 SDelete 免弹窗，sdelete -c -z 覆写空闲空间阻断文件雕刻恢复，shutdown /S /F /T 300 定时强制关机、bcdedit 禁用恢复、wbadmin/wmic/vssadmin 删系统状态备份与卷影，最后 del sdelete.exe 与脚本自身](defense-incident-response-ransomware-post-encryption-sdelete-wipe-cleanup.md) | verified | medium | 2026-12-20 |
| [同一漏洞入口多轮利用与基础设施切换的关联分析](defense-incident-response-same-entry-multi-stage-infra-rotation.md) | verified | medium | 2026-11-04 |
| [后门账户被守护进程反复重建：先定位并杀死 watchdog，再循环删除账户并复核](defense-incident-response-backdoor-user-watchdog-kill-userdel-loop.md) | verified | high | 2026-12-13 |
| [威胁情报溯源可疑 IP：多平台信誉交叉比对 + SANS Dshield 端口流量/套接字对 pivot 高频关联 IP + 攻击记录/被动 DNS/蜜罐佐证，用 Kill-Chain 与 Diamond 模型补全攻击者画像](defense-incident-response-threat-intel-ip-attribution-dshield-socket-pivot.md) | verified | medium | 2026-12-22 |
| [封禁攻击 IP 未打断攻击：新入口已提前接入（02:08:52 新 IP 已在日志 → 02:08:57 主力 IP 403 → 02:09:02 新 IP 注册 200），应急须 IP 封禁 + 账号冻结/会话失效/接口限流/提现暂停同步处置并排查新增管理员](defense-incident-response-ip-block-ineffective-new-entry-preattached-sync-containment.md) | draft | high | 2026-12-25 |
| [护网前 Windows/Linux 主机后门自查基线：启动项、临时目录、进程网络、隐藏账号、计划任务与 webshell](defense-incident-response-hvv-pre-inspection-windows-linux-baseline.md) | verified | high | 2026-11-17 |
| [拿不到图形界面时的 Windows 应急排查：用 Get-WinEvent 的 FilterHashtable 时间窗、netstat -ano→PID→wmic 父进程链、tasklist /m 模块反查与 forfiles 时间窗，把日志/账户/网络/进程/服务/自启/共享七个面全部覆盖](defense-incident-response-windows-cli-only-triage-command-matrix.md) | verified | high | 2026-11-08 |
| [挖矿应急断网止血：netstat -pantul | grep ESTAB 提取矿工/守护/下载器外联 IP，iptables -A OUTPUT -d <IP> -j DROP 阻断矿池与下载源出站](defense-incident-response-linux-miner-iptables-output-drop-egress-block.md) | verified | medium | 2026-12-21 |
| [攻击 IP 溯源：反查域名后走 ICP 备案 + 云账号找回页 + WHOIS 注册人三路交叉验证，把云主机归到实名主体](defense-incident-response-attacker-ip-attribution-icp-aliyun-recovery-cross-validation.md) | verified | medium | 2026-11-09 |
| [无完整日志的数据泄露溯源：攻击者公开材料与源码审计的节点比对与证据分级](defense-incident-response-public-evidence-source-audit-cross-validation.md) | verified | medium | 2026-11-06 |
| [注入线程手工清除：Process Explorer 按起始地址 0x0 定位、Sleep/IOCompletion 堆栈确认后 kill 线程使 C2 下线](defense-incident-response-injected-thread-start-address-kill-c2-offline.md) | verified | high | 2026-11-09 |
| [源码基线对比 + 文件哈希找 webshell：diff 新增行定位 eval/一句话马](defense-incident-response-source-diff-md5-webshell-hunt.md) | verified | high | 2026-11-12 |
| [网页暗链排查：页面外观正常时，从 meta 关键词与 DOM 中隐藏的 a>img 外链识别被植入的黑帽链接](defense-incident-response-hidden-link-source-dom-triage.md) | verified | high | 2026-11-10 |
| [网页篡改定位：Burp Repeater 停跳转读源码，发现 1.js 按 UA 分流跳博彩页并删除 index.php 注入](defense-incident-response-web-defacement-proxy-js-ua-redirect-triage.md) | verified | high | 2026-11-08 |
| [虚拟主机黑帽 SEO 应急：UA 分流 JS + CMS runtime 缓存与数据库 config 表双写注入的定位与清理](defense-incident-response-virtualhost-seo-cache-db-dual-write-triage.md) | verified | medium | 2026-11-12 |
| [蜜罐 3306 端口扫描告警驱动的 Botnet 溯源：HFS 分发站文件 → 样本沙箱 C&C → 被动 DNS → 样本 PDB 构建路径归因](defense-incident-response-honeypot-portscan-hfs-botnet-pdb-attribution.md) | verified | medium | 2026-12-21 |
| [过期/被劫持域名的归属核验：WHOIS 到期 + 工信部 ICP 备案 + 证书与内容交叉验证，避免把已易主域名算作原单位资产](defense-incident-response-expired-domain-hijack-ownership-verification.md) | verified | medium | 2026-11-10 |
| [进程级不死马应急：先杀循环写码进程再删 shell，并清理 crontab/init.d/rc.d 多层持久化](defense-incident-response-process-immortal-webshell-kill-writer.md) | verified | high | 2026-11-08 |
| [钓鱼宏样本 OSCTI 拓线：在线沙箱取云函数回连域名，ThreatFox 反查真实 C2 IP，VT Relations 关联样本 MD5](defense-incident-response-phishing-docm-oscti-threatfox-vt-pivot.md) | verified | high | 2026-11-10 |
| [银狐 edge.xml/edge.jpg 变种处置：按伪更新计划任务定位 Public\Downloads 随机目录，杀进程、删目录与任务，LastActivityView 溯源 QQ 钓鱼 RAR](defense-incident-response-silverfox-edge-xml-jpg-random-task-cleanup.md) | verified | high | 2026-11-13 |
| [银狐 nvgpu/nvml 变种应急处置：先删 Microsoft Compatibility Internet Explorer 计划任务，再清 IE 目录伪签名文件与注入进程](defense-incident-response-silverfox-nvgpu-nvml-ie-task-cleanup.md) | verified | medium | 2026-11-06 |
| [银狐服务+看门狗+系统进程注入的清除顺序：先断更与停脚本，再删服务与载荷](defense-incident-response-silverfox-service-watchdog-injected-process-cleanup.md) | verified | high | 2026-11-06 |
| [防火墙类设备 RCE 后的取证链：从 pcap 里认出 kerbynet 注入 payload，再到设备上 netstat -n -p 找外联、用 /proc/<pid>/exe 定位 /tmp/.nginx 落地样本并提取 C2](defense-incident-response-appliance-rce-pcap-to-proc-exe-sample.md) | verified | medium | 2026-11-08 |
| [首页弹窗诱导下载木马的应急排查：按提示文案反查被篡改的门户模板/JS，用同名 .js1 备份与 mtime 定位注入点，再解 cookie 门控与假 Flash 提示](defense-incident-response-frontend-watering-hole-js-jsp-tamper-triage.md) | verified | high | 2026-11-08 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
