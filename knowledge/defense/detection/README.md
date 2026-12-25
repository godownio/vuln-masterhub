# 检测

## 这层是什么

规则、日志、EDR 与威胁狩猎。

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
| [AD 特权诱饵用户防滥用与凭据复用检测：诱饵加入 Domain Admins/给 DCSync 权限同时用 DenyLogon 或 LogonWorkstation 指向不存在主机使其无法登录，GPO 开审核 Kerberos 认证服务失败，攻击者复用其凭据即产生 4768 失败日志](defense-detection-ad-privileged-decoy-user-credential-reuse-kerberos-4768.md) | verified | high | 2026-12-20 |
| [AD 诱饵对象枚举检测：创建带密码永不过期/无约束委派/SPN/高权限等属性的诱饵用户、计算机与组，GPO 开审核目录服务访问(4662)，对象 SACL 用 Everyone+ReadProperty 绑定冷门属性 GUID 以只在批量抓全属性时告警](defense-detection-ad-decoy-object-4662-sacl-obscure-attribute-guid.md) | verified | high | 2026-12-20 |
| [Additional LSA Protection 审计模式监控未签名 LSA 插件 DLL：IFEO LSASS.exe AuditLevel=00000008，CodeIntegrity 日志 Event 3065/3066（事件查看器或 wevtutil qe）](defense-detection-windows-lsa-additional-protection-auditlevel-codeintegrity-3066-monitor.md) | verified | high | 2026-12-21 |
| [Agent 运行时检测：FUSE Marker + eBPF + uprobe 的意图-行为因果链](defense-detection-agent-runtime-fuse-ebpf-uprobe-tracing.md) | verified | high | 2026-11-05 |
| [AgentDock 运行时管理接口裸反代暴露排查：ss 看 0.0.0.0:8080 nginx + 127.0.0.1:8765 agentdock、/proc/<pid>/environ 缺 AGENTDOCK_SERVER_URL、nginx 访问日志 POST /internal/runtime/mcp 计数（kill -USR1 刷缓冲）；响应指纹判读 200/403 AUTH_REQUIRED_FOR_PUBLIC_EXPOSURE/401 UNAUTHORIZED/415](defense-detection-agentdock-runtime-api-bare-proxy-exposure-fingerprint-triage.md) | draft | high | 2026-12-25 |
| [AgentTesla 变体（Web Panel 回传）：多阶段 .NET 加载后反调试/反沙箱、终端窃密与 %APPDATA%\Adobe 自启动检测](defense-detection-agenttesla-web-panel-stealer-behavior-ioc.md) | verified | medium | 2026-11-08 |
| [AI Agent 时代 EDR 告警降噪：从单条危险命令转向会话级安全边界检测](defense-detection-ai-agent-edr-session-boundary-rules.md) | verified | medium | 2026-11-06 |
| [AI Skill 安装前检测：多引擎路由聚合 + LLM 仲裁与 SkillSieve 三层](defense-detection-ai-skill-multi-engine-routing-llm-arbitration.md) | verified | high | 2026-11-05 |
| [AI 渗透智能体识别三层指纹：UA 强/弱标记 + 无头浏览器环境特征 + 行为特征（静态资源比例/路径多样性/请求间隔均匀度）](defense-detection-ai-pentest-agent-ua-env-behavior-fingerprint.md) | draft | medium | 2026-12-25 |
| [AMSI ETW 捕获 WSH 脚本内容：logman 订阅 Microsoft-Antimalware-Scan-Interface Event1（事件 1101），WSH 事件缺 contentname 致 Get-WinEvent 解析失败时从 ProcessingErrorData 手工还原 JScript/XSL 载荷](defense-detection-amsi-etw-wsh-script-content-logman-parse.md) | verified | high | 2026-12-21 |
| [APT 域名基础设施拓线：单 IOC 经父域/IP 被动 DNS，叠加正则+日期+注册商+ASN 过滤迭代扩线，再用 WHOIS 富化与公开报告归因](defense-detection-apt-domain-infrastructure-pivot-passive-dns-whois.md) | verified | high | 2026-11-09 |
| [Arthas vmtool 查杀 Tomcat Servlet/Listener/Valve 内存马：StandardContext 注册表定位与容器 API 移除](defense-detection-tomcat-servlet-listener-valve-memshell-arthas-vmtool-remove.md) | verified | high | 2026-11-07 |
| [Arthas vmtool 查杀 Tomcat Upgrade/Executor 内存马：httpUpgradeProtocols 移除与恶意线程池安全替换](defense-detection-tomcat-upgrade-executor-memshell-arthas-vmtool-remove.md) | verified | high | 2026-11-07 |
| [Arthas 提取 + 反编译 + 通义千问 LLM 研判 Java 内存马：SOAR 剧本自动化与机器人告警](defense-detection-ai-llm-arthas-java-memshell-triage.md) | verified | medium | 2026-11-09 |
| [Arthas 查杀 ProxyValve 内存马：反射读取 first/basic 并解包 InvocationHandler 还原原始 Valve](defense-detection-proxyvalve-memshell-arthas-remove.md) | verified | high | 2026-11-06 |
| [Arthas 查杀 Tomcat WebSocket 内存马：枚举 WsServerContainer.configExactMatchMap 并移除恶意 Endpoint](defense-detection-websocket-memshell-arthas-remove.md) | verified | high | 2026-11-06 |
| [Arthas 检测与卸载 Java Agent 型内存马](defense-detection-arthas-agent-memshell-detect-remove.md) | verified | high | 2026-11-04 |
| [AsyncRAT C2 心跳包重放主动验证：MsgPack Ping 报文按高低版本分别发包，JARM/JA3S 指纹仅作辅助](defense-detection-asyncrat-ping-heartbeat-replay-verify.md) | verified | medium | 2026-11-10 |
| [AsyncRAT C2 服务端证书测绘：默认自签名证书 CN 含 AsyncRAT，空间测绘 app 与 cert.issuer 等价、改证书名即规避被动搜索](defense-detection-asyncrat-default-tls-cert-c2-mapping.md) | verified | medium | 2026-11-10 |
| [AsyncRAT 下载链流量研判：从 Suricata 告警五元组定位数据包，用 PowerShell UA、混淆 PS 响应、JA3S 与证书 hex 四类证据确认受控](defense-detection-asyncrat-download-chain-traffic-triage.md) | verified | high | 2026-11-10 |
| [AsyncRAT 终端与内存双扫描：RAT_AsyncRAT.yara 经 Loki 扫文件，内存独有字符串自建 yara 扫进程](defense-detection-asyncrat-loki-yara-file-memory-scan.md) | verified | high | 2026-11-12 |
| [auditd execve 审计 + CWD 关联：从主机侧发现 Web 目录下由 Web 进程发起的系统命令执行（加密 webshell 兜底检测）](defense-detection-auditd-execve-cwd-webdir-command-execution.md) | verified | high | 2026-12-14 |
| [auditd 全量命令执行审计的规则与调优：execve 规则 + -r 限速/加大 -b backlog 防队列溢出时任务 TASK_UNINTERRUPTIBLE 卡死，exclude 分行写、日志切割、getent 解析 auid、按机器按 bin 频次过滤噪声](defense-detection-auditd-execve-audit-rules-rate-limit-backlog-noise-tuning.md) | verified | medium | 2026-12-21 |
| [AWD 网站目录实时完整性监控与自动还原：MD5 基线轮询 + 新增文件隔离 + 被改文件从备份回滚](defense-detection-awd-webroot-realtime-integrity-monitor-auto-restore.md) | verified | medium | 2026-11-13 |
| [AWS 上检测 SSRF 访问 EC2 IMDS：GuardDuty 与流量镜像的盲区、主机层 iptables/auditd 与 Zeek/Suricata 规则](defense-detection-aws-ssrf-imds-detection.md) | verified | high | 2026-12-14 |
| [Bash 交互式命令审计外发 syslog：/etc/profile 用 readonly PROMPT_COMMAND 调 logger 记录 command-tag（whoami/who am i/pwd/history），rsyslog 接收端按标签落盘集中留存](defense-detection-bash-profile-prompt-command-logger-syslog-command-audit.md) | verified | medium | 2026-12-21 |
| [Bash 编译期开启 syslog 命令审计：改 bashhist.c 的 syslog 调用带上 PID/UID/User/Cmd、config-top.h 打开 syslog，rsyslog user.info 落 /var/log/bash.log 并转发 ELK](defense-detection-bash-compile-syslog-history-audit-elk.md) | verified | high | 2026-12-22 |
| [Bisonal 变种 HTTP C2 识别与解密：POST /ks8d<受害机IP>akspbu.txt、缺右括号 UA 与 8 字节 RC4 初始信标 81b2a8977ea31b91，session id + 命令 DWORD 结构](defense-detection-bisonal-http-c2-rc4-beacon-protocol.md) | verified | high | 2026-12-21 |
| [Bisonal 样本驻留与行为指纹：HKCU Run 的 rundll32 pvcu.dll Qszdez / %Temp% 随机 .tmp 自建启动项、%Temp% 两个 4 位随机数字 VBS 诱饵自删、RC4 34123412 dropper、bisonal 标记串与代码页 866 西里尔检查](defense-detection-bisonal-sample-persistence-codepage-fingerprint.md) | verified | medium | 2026-12-21 |
| [BlackNET 僵尸网络 HTTP(S) C2 通信识别：check_panel/connection/getCommand/receive 路径与 URL-safe Base64 心跳](defense-detection-blacknet-http-c2-heartbeat-traffic.md) | verified | high | 2026-11-07 |
| [BloodAlchemy/Deed RAT 行为与狩猎特征：run_mode 0–6、服务/启动/taskschd 持久化、反沙箱、Early Bird APC 注入与 0x11xx–0x15xx 命令集](defense-detection-bloodalchemy-deed-rat-behavior-ioc.md) | verified | high | 2026-11-09 |
| [C2 基础设施威胁狩猎：指纹/端口/banner 哈希聚类 + NetFlow 上游 T2 关联 + X.509 复用与生命周期统计](defense-detection-c2-infra-fingerprint-netflow-t2-lifecycle.md) | verified | medium | 2026-11-10 |
| [Calisto macOS 后门检测与 IOC：~/.calisto（KC.zip/cred.dat/CR.zip/network.dat）、/Library/LaunchAgents/com.<AV厂商>.Mac-Internet-Security-X9-Installer.plist、launchb.app、TCC.db Accessibility 写入与 40.87.56[.]192 C2](defense-detection-calisto-macos-backdoor-launchb-calisto-dir-ioc.md) | verified | high | 2026-12-21 |
| [Cobalt Strike 4.9.1 Beacon 内存狩猎工具链：EvilEye 配置提取、Hunt-Sleeping-Beacons、Hollows_Hunter 与 Elastic YARA](defense-detection-cobaltstrike-memory-hunting-toolkit.md) | verified | high | 2026-11-08 |
| [Cobalt Strike HTTP beacon 弱特征：200 无 Server 头 + application/octet-stream + Content-Length: 0，配合 5 秒 /pixel.gif 心跳与 PowerShell UA 定位](defense-detection-cobaltstrike-http-beacon-response-weak-signature.md) | verified | high | 2026-11-11 |
| [CobaltStrike TeamServer 默认指纹测绘：默认证书 Major Cobalt Strike 与已知 JARM 在 FOFA 批量发现](defense-detection-cobaltstrike-default-jarm-cert-fofa.md) | verified | medium | 2026-11-11 |
| [CobaltStrike 后渗透作业主机侧检出：spawnto 宿主进程拉起 cmd.exe/WMIC 触发 Defender LaunchingSuspCMD/WmicDiscovery 遥测](defense-detection-cobaltstrike-postex-spawnto-cmd-wmic-telemetry.md) | verified | medium | 2026-11-11 |
| [CobaltStrike 域前置 C2 配置识别：Host 头与请求域名不一致](defense-detection-cobaltstrike-domain-fronting-config.md) | verified | high | 2026-11-05 |
| [CobaltStrike 流量识别与 Beacon 配置提取：checksum8 92/93、JA3/JA3s 与 1768.py 解析 stager](defense-detection-cobaltstrike-checksum8-ja3-beacon-config-extract.md) | verified | high | 2026-11-07 |
| [CoinTicker 恶意 App 无权限部署 EvilOSX/EggShell 后门：/tmp 隐藏文件、~/Library/LaunchAgents 隐藏 plist 每 90 秒重跑、~/Library/Containers 隐藏自解密脚本的 macOS 检测与 IOC](defense-detection-cointicker-evilosx-eggshell-macos-backdoor-ioc.md) | verified | medium | 2026-12-20 |
| [CSS 克隆站 Canarytoken：不可见背景 url() + CloudFront 边缘函数比对 Referer，检测 AitM 反向代理钓鱼](defense-detection-css-clone-site-canarytoken-aitm.md) | verified | high | 2026-11-11 |
| [Cutwail 日文垃圾邮件用隐写术传播 URLZone 的活动检测：宏 Excel DOC2410201810{DIGIT[6]}.xls → cmd /V:ON 字符重排 → imgbox PNG 蓝绿低 4 位还原脚本经剪贴板 iex → Get-Culture 匹配 ja → pigertime.com/mksettting 下载 %TEMP%\pain.exe（URLZone，C2 oaril.com/auth/）的 IOC 与行为](defense-detection-cutwail-urlzone-stego-campaign-ioc.md) | verified | medium | 2026-12-20 |
| [CVE-2019-0708 (BlueKeep) 网络侧检测：解析 3389/TCP 的 RDP MCS Connect Initial and GCC Create 请求，遍历 Settings Data Block 中 CS_NET (0xC003) clientNetworkData 的 channelName，含 MS_T120（不区分大小写）即判恶意；TLS 会话先解密（第二包以 16 03 开头判定）](defense-detection-cve-2019-0708-bluekeep-rdp-mcs-gcc-cs-net-ms-t120.md) | verified | high | 2026-12-15 |
| [DarkPulsar C2 流量指纹：SMB 445 Session Setup AndX 的 Security Blob 前两 DWORD 之和为 0x3BA6814F（响应校验 0xA13C82E、关联常量 0xAA64F13D），出自管理模块 CDPClient::PerformSetupSession 的 crypto session setup](defense-detection-darkpulsar-cdp-smbsession-security-blob-constant.md) | verified | medium | 2026-12-20 |
| [DarkPulsar 后门检测与 IOC：%SystemRoot%\System32\sipauth32.tsp 与 Telephony\Providers 注册表项，EDFStagedUpload 后 lsass.exe 一对绑定套接字 + 445 持久连接（PeddleCheap 部署时流量激增）](defense-detection-darkpulsar-sipauth32-lsass-socket-445-ioc.md) | verified | medium | 2026-12-20 |
| [DinodasRAT Linux 后门主机侧行为与 IOC：隐藏 .mu 互斥文件、rc.local/init.d 自启动、daemon 重生与设备 ID 心跳](defense-detection-dinodasrat-linux-host-behavior-ioc.md) | verified | medium | 2026-11-09 |
| [EDR 假 DLL + 保护页 + VEH 检测机制：PEB 加载顺序被替换为手动映射 ntdll/kernel32，页面保护挂钩劫持原生 API](defense-detection-edr-fake-dll-guard-page-veh.md) | verified | high | 2026-11-08 |
| [ELK 聚合 SSH 失败登录并按阈值分级告警、自动 iptables 封禁](defense-detection-ssh-bruteforce-alert-iptables-block.md) | verified | medium | 2026-11-04 |
| [Empire Hop Listener 被黑站点代理识别：报错页 file_get_contents(...) failed to open stream … on line 25 指向 hop.php，请求流 受害机→代理 /path/get.php→后端 C2 :3434](defense-detection-empire-hop-listener-hop-php-file-get-contents-error-proxy.md) | verified | medium | 2026-12-19 |
| [EtwTi-FluctuationMonitor：订阅 Microsoft-Windows-Threat-Intelligence 的 PROTECTVM 事件，代码页权限二次翻转即告警（捕捉睡眠混淆足迹）](defense-detection-etwti-fluctuation-monitor-protectvm-code-page.md) | verified | high | 2026-12-10 |
| [Flask 内存马查杀：pyrasite 注入进程遍历 app 注册表并 dis 反汇编](defense-detection-flask-memshell-pyrasite-inspect.md) | verified | medium | 2026-11-05 |
| [ggml-rpc 入口检测与 TCP 守卫：解析 GRAPH_COMPUTE 的 296 字节 rpc_tensor，非空张量 nb[0] < type_size 即判恶意并在转发前断开，附补丁版拒绝日志与 iptables 隔离](defense-detection-ggml-rpc-graph-compute-tensor-nb0-entry-guard.md) | verified | high | 2026-12-25 |
| [GGUF 门控模板注入渲染差分检测：data_end 越界判 MALICIOUS，Jinja2 AST 取 ≥16 字符字面量在四种合成上下文渲染差分，仅对门控且含载荷构件+祈使动词的字面量判 SUSPICIOUS](defense-detection-gguf-gated-template-render-diff-data-end.md) | verified | high | 2026-12-25 |
| [GhostLocker 2.0（Go 版）勒索软件执行链与 IOC 检测：Startup 随机名持久化、C2 注册/外传路径与 .ghost 加密](defense-detection-ghostlocker2-go-ransomware-behavior-ioc.md) | verified | medium | 2026-11-11 |
| [GNSS 欺骗检测：RXM-RAWX 同星座伪距共模阶跃与跨星座一致性校验](defense-detection-gnss-rawx-common-mode-pseudorange-step.md) | verified | high | 2026-11-06 |
| [GrimResource 狩猎：mmc.exe→apds.dll→INetCache redirect[?].html 序列 + DotNetToJScript RWX 调用栈 + YARA](defense-detection-grimresource-msc-apds-redirect-inetcache-hunting.md) | verified | high | 2026-11-08 |
| [HZRat macOS 后门流量识别：10 字节首包 4 字节自校验（后 2 字节 xor 0x69a5）＋固定 40 42 42 42 43 43＋XOR 0x42 的 5 字节指令头](defense-detection-hzrat-macos-c2-traffic-protocol.md) | verified | high | 2026-12-13 |
| [IcedID 伪装 gzip 的下载载荷：Content-Type application/gzip 与 1f8b08 头均为假，解压失败后由加载器按文件流释放持久化 DLL](defense-detection-icedid-fake-gzip-payload-triage.md) | verified | medium | 2026-11-11 |
| [ICMP 隧道检测：以正常 ping 基线（4 包、type 8/0、id=0x0001、seq 匹配、32 字节默认载荷）对照异常 payload，并认识 DPI 签名的局限](defense-detection-icmp-tunnel-ping-payload-baseline-dpi-analysis.md) | verified | medium | 2026-12-18 |
| [impacket PsExec/AtExec 检测特征：remcomsvc 固定服务镜像、\RemCom_communication 管道与 atexec 的 Temp 重定向](defense-detection-impacket-psexec-atexec-artifacts.md) | verified | high | 2026-11-10 |
| [JA3 + JA3S 配对 TLS 指纹识别加密 C2：ClientHello 五字段与 ServerHello 三字段 MD5，换 IP/域名/证书仍可识别](defense-detection-ja3-ja3s-paired-tls-fingerprint.md) | verified | high | 2026-12-18 |
| [JA3 TLS 客户端指纹检测与 Suricata 阻断：从 ClientHello 提取到多特征降误报](defense-detection-ja3-tls-fingerprint-suricata.md) | verified | high | 2026-11-06 |
| [JA4 TLS 客户端指纹：六段 JA4_a + 套件哈希 + 扩展哈希，GREASE 清零与排序降噪](defense-detection-ja4-tls-client-fingerprint-modular.md) | verified | high | 2026-11-11 |
| [JA4H HTTP 客户端指纹：方法/版本/Cookie/Referer/头数/语言 + 请求头序哈希 + Cookie 名/值哈希](defense-detection-ja4h-http-client-fingerprint.md) | verified | high | 2026-11-11 |
| [JA4L 延迟与距离指纹：RTT/2 微秒数 + TTL，按光速与传播系数估算物理距离上限](defense-detection-ja4l-latency-distance-fingerprint.md) | verified | medium | 2026-11-11 |
| [JA4S 服务端指纹：协议版本_扩展数_选中ALPN + 选中套件 + 响应扩展序哈希](defense-detection-ja4s-tls-server-fingerprint.md) | verified | high | 2026-11-11 |
| [JA4SSH SSH 会话指纹：200 包窗口内 Payload 长度众数、方向包数与 ACK 数](defense-detection-ja4ssh-ssh-traffic-fingerprint.md) | verified | high | 2026-11-11 |
| [JA4T + GreyNoise 在 SYN 阶段阻断扫描流量：前 5 指纹覆盖 60% 互联网扫描，JA4/JA4H 组合降误报](defense-detection-ja4t-greynoise-syn-block-scanner.md) | verified | medium | 2026-11-09 |
| [JA4T/JA4TS/JA4TScan TCP 指纹：窗口_选项序_MSS_窗口比例_重传时序 五段式识别 OS/VPN/代理/运营商](defense-detection-ja4t-ja4ts-ja4tscan-tcp-fingerprint.md) | verified | high | 2026-11-09 |
| [JA4X X.509 证书生成方式指纹：Issuer/Subject RDN 字段名 + 扩展序三段哈希](defense-detection-ja4x-x509-cert-generation-fingerprint.md) | verified | high | 2026-11-11 |
| [JARM 主动 TLS 指纹的计算结构：10 组 ClientHello 探测 + 62 位模糊哈希（前 30 位套件/版本映射，后 32 位 ALPN+扩展 SHA256）](defense-detection-jarm-active-tls-fingerprint-algorithm.md) | verified | high | 2026-11-11 |
| [Khalesi KPot 信息窃取木马检测：VB6/PE 双变种、schtasks /SC MINUTE 建 Eburin 任务、FCI 打 CAB + 10 位数字文件名、GET config.php/ip.php 与 POST regbot.php（boundary 0xd3adc0d3）的 IOC 与行为](defense-detection-khalesi-infostealer-kpot-detection-ioc.md) | verified | medium | 2026-12-20 |
| [Kimsuky PowerShell 后门流量检测：42 字节首包固定前缀 01042400000020000000 + 单字节 00 心跳 + 4 字节长度帧](defense-detection-kimsuky-powershell-backdoor-fixed-header-heartbeat.md) | verified | high | 2026-11-10 |
| [Linux EDR 系统调用参数 TOCTOU 欺骗（Phantom Attack v1）：userfaultfd 三线程改写 connect/openat 用户缓冲区](defense-detection-linux-edr-syscall-toctou-phantom-attack.md) | verified | medium | 2026-11-08 |
| [Linux memfd 无文件进程检测：/proc exe/maps、bpftrace 与 auditd](defense-detection-linux-memfd-fileless-process.md) | verified | high | 2026-11-05 |
| [Linux 进程注入检测与取证：匿名 RWX、TracerPid、auditd 与 Volatility3](defense-detection-linux-process-injection.md) | verified | high | 2026-11-05 |
| [LLM 判定 Java 内存马的提示词设计与采样参数：四要素 + 0–10 恶意分 + JSON 结构化输出](defense-detection-ai-llm-java-memshell-prompt-design.md) | verified | medium | 2026-11-09 |
| [LockBit 3 加密文件与勒索信现场识别](defense-detection-lockbit3-encrypted-file-artifacts.md) | verified | high | 2026-11-04 |
| [Logstash 解析 Nginx 访问日志并按正则标记 SQL 注入请求](defense-detection-logstash-nginx-sqli-tagging.md) | verified | medium | 2026-11-04 |
| [macOS 广告注入恶意软件检测与 IOC：spi.app/spid*.plist/~/Library/SPI，~/.mitmproxy 与钥匙串中 mitmproxy 根证书（Always Trust），安装/卸载期授权弹窗](defense-detection-macos-adware-mitmproxy-ca-inject-ioc.md) | verified | medium | 2026-12-20 |
| [nmap 五类扫描的流量特征与 ET/Snort 检测规则：SYN/ACK 窗口常量、NSE UA、sqlspider URI、OS 探测 CCCC 填充](defense-detection-nmap-scan-et-snort-signatures.md) | verified | high | 2026-11-11 |
| [NMI 中断全核堆栈捕获：从 TSS Ist3 machine frame 取 RIP/RSP 检测无模块内核 Rootkit](defense-detection-nmi-stack-scan-unbacked-kernel-rootkit.md) | verified | medium | 2026-11-07 |
| [OSSEC localfile full_command 定时调度自研安全检查脚本：ossec.conf 按 frequency 秒周期执行脚本并把输出交给规则分析，脚本放 /etc 借 OSSEC 默认文件哈希校验防篡改](defense-detection-ossec-localfile-full-command-scheduled-script-etc-hash.md) | verified | medium | 2026-12-21 |
| [OSSEC 自定义规则告警 auditd EXECVE：自建 local_rules（decoded_as auditd 分组 → EXECVE 命中 level 10 告警），白名单规则必须排在通用规则之前否则被先匹配吞掉](defense-detection-ossec-auditd-execve-custom-rule-whitelist-order.md) | verified | high | 2026-12-22 |
| [PAGE_GUARD + VEH 拦截绕过写 API 的指针直写：给新分配的可执行页挂 GUARD，memcpy 写入触发异常后 VEH 判特征清零并降为 PAGE_NOACCESS](defense-detection-page-guard-veh-pointer-write-direct-syscall-intercept.md) | verified | medium | 2026-12-25 |
| [Passive DNS 域名关联图打分识别未知恶意域名：按共享 IP 数定边权 w=1−1/(1+|ip(d1)∩ip(d2)|)，路径关联取最大边权乘积并逐跳打折，按 seed 关联排序的加权 mal(d,S) 判定恶意性，公共云 IP 用阈值/ASN 权重修正](defense-detection-passive-dns-domain-graph-weight-malicious-domain-scoring.md) | verified | medium | 2026-12-15 |
| [ProRAM C2 Agent 样本行为与检测：Ed25519 signed hello、公钥指纹互斥量与 HKCU Run 持久化](defense-detection-proram-agent-signed-hello-mutex-run-key.md) | verified | high | 2026-11-05 |
| [PT_NOTE 劫持静态检测：section/segment 一致性、微型 LOAD 段与入口点校验](defense-detection-elf-pt-note-hijack-static-detection.md) | verified | high | 2026-11-05 |
| [PTE Walk 内核页表扫描：从 CR3 逐级遍历发现 Kdmapper 无模块可执行页](defense-detection-pte-walk-kdmapper-unbacked-executable-pages.md) | verified | high | 2026-11-07 |
| [Python 启动钩子离线静态审计：扫 site-packages 的 .pth 可执行 import 行与 sitecustomize/usercustomize，解包离线 wheel 找 .pth 及 top_level.txt 未声明的游离顶层 .py；RECORD 归属 + SHA-256 基线 + 误报/扫描失败判读](defense-detection-python-startup-hook-pth-sitecustomize-wheel-static-audit.md) | draft | high | 2026-12-25 |
| [Quasar RAT v1.4.0+ 加密流量识别：TLS1.2 固定套件、默认证书 CN/hex、25 秒 1 字节 00 心跳与 ACK>>SYN](defense-detection-quasar-rat-tls-traffic-fingerprint.md) | verified | high | 2026-11-11 |
| [RDP 远程登录的 Windows 日志指纹：Security 4624（登录类型 10/12）/4648/4778/4779 + TerminalServices-RemoteConnectionManager Operational 1149/21/24/25](defense-detection-rdp-logon-event-ids-forensics.md) | verified | high | 2026-12-21 |
| [RDP 隧道检测：低端口上的 RDP 握手/Snort 规则、PuTTY/PortProxy 注册表、LocalSessionManager EID 21/25 与 4624 Type10 localhost 源 IP、plink 执行痕迹](defense-detection-rdp-tunnel-snort-hosts-artifacts.md) | verified | medium | 2026-12-17 |
| [RedLine 窃密木马静态检测：MZ 头 + 家族特征字符串组合的 YARA 规则](defense-detection-redline-stealer-yara-pe-strings.md) | verified | medium | 2026-11-08 |
| [Remcos v4.9.3 TLS1.3 加密流量识别：证书不可见、仅提供 TLS_AES_128_GCM_SHA256(0x1301)、约 30 秒固定长度小包心跳（原文注长度未严格确认），大响应子会话分流为 socket 观测](defense-detection-remcos-v493-tls13-cipher-heartbeat-fingerprint.md) | verified | medium | 2026-11-12 |
| [sa-jdi ClassDump 从运行中 JVM 提取真实字节码：按接口/父类黑名单筛类 + ASM/CFR 检测内存马](defense-detection-sajdi-classdump-memshell-bytecode.md) | verified | high | 2026-11-08 |
| [Shell-Analyzer（Agent attach + GUI）定位并删除冰蝎 Servlet 内存马：特征排查 + 反编译 + 一键移除](defense-detection-shell-analyzer-agent-attach-java-memshell-locate-remove.md) | verified | medium | 2026-11-08 |
| [Sliver C2 网络指纹检测：默认 31337、TLS 证书 CN=operators/multiplayer 与 JARM 空间测绘](defense-detection-sliver-default-tls-jarm-31337.md) | verified | medium | 2026-11-09 |
| [Sliver DNS C2 流量识别：NS 委派子域下超长子域名 Base58/Base32 编码与 TXT 回传](defense-detection-sliver-dns-c2-long-subdomain-base58-txt.md) | verified | medium | 2026-12-13 |
| [Sliver execute-shellcode 注入检测：notepad 进程内 VirtualAllocEx RW→VirtualProtect RX→CreateRemoteThread](defense-detection-sliver-execute-shellcode-remote-thread.md) | verified | high | 2026-11-09 |
| [Sliver HTTP C2 流量识别：随机字典 URL + 默认 Chrome UA + 轮询 204 与 no-store/PHPSESSID 响应特征](defense-detection-sliver-http-c2-poll-signatures.md) | verified | high | 2026-12-13 |
| [Sliver impersonate 令牌窃取检测：线程模拟令牌 SYSTEM 与进程主令牌所有者不一致](defense-detection-sliver-impersonate-token-owner-mismatch.md) | verified | medium | 2026-11-09 |
| [Sliver 命令 shell 的 PowerShell 子进程检测：固定 -NoExit 与 UTF8 命令行特征](defense-detection-sliver-powershell-child-process-cmdline.md) | verified | high | 2026-11-09 |
| [Spring Controller 内存马检测：反射遍历 RequestMappingHandlerMapping.mappingRegistry 枚举路由与处理类](defense-detection-spring-mvc-mapping-registry-controller-memshell.md) | verified | high | 2026-11-08 |
| [SQLPS.exe 作为 PowerShell 替代宿主执行编码命令](defense-detection-sqlps-lolbin-powershell.md) | verified | medium | 2026-11-04 |
| [Struts2 漏洞扫描/利用工具流量指纹：天融信 SessionId Cookie+MSIE6 UA、K8 Accept 首行无 Cookie、安恒 Auto Spider 1.0 与 struts2_security_check 响应](defense-detection-struts2-scan-tool-traffic-fingerprint.md) | verified | medium | 2026-12-17 |
| [Suricata 规则缓冲区顺序与 fast_pattern：以 SRS 命令注入检测规则为例](defense-detection-suricata-buffer-order-fast-pattern-rule.md) | verified | medium | 2026-11-07 |
| [Sysmon + PowerShell ScriptBlock 检测 rundll32 承载的远程线程 DLL 注入：无参命令行、桌面工作目录与异常回连](defense-detection-rundll32-injected-dll-sysmon-scriptblock.md) | verified | high | 2026-11-13 |
| [tedious BulkLoad 列名/表名注入的检测与缓解：导入接口关键字（WAITFOR/CREATE TABLE/SELECT INTO）、Insert bulk cannot be used in a multi-statement batch. 报错、整秒级延迟与 sys.sql_logins 访问；Extended Events 抓 SQL 文本 + 标识符 allowlist/固定表名/最小权限](defense-detection-tedious-bulkload-sqli-xevents-allowlist-detect-mitigate.md) | verified | high | 2026-12-25 |
| [TLS 中间人卸载解密 HTTPS C2 流量后由 Suricata/ET 规则检出 Cobalt Strike Beacon](defense-detection-tls-mitm-offload-cobaltstrike-beacon-suricata.md) | verified | high | 2026-11-07 |
| [Tomcat Filter 内存马不重启处置：Arthas 热加载改写与 vmtool 移除 FilterMap/FilterDef](defense-detection-tomcat-filter-memshell-hotpatch-vmtool-remove.md) | verified | high | 2026-11-06 |
| [Tomcat lib 伪装 jar 静态排查：tomcat-i18n-bk.jar 内的 ServletContainerInitializer + Filter cmd 参数内存马](defense-detection-tomcat-lib-disguised-jar-filter-memshell-static-hunt.md) | verified | high | 2026-11-08 |
| [Tomcat 内存马排查：java-memshell-scanner 枚举组件 + Arthas sc/jad 定位 + Copagent 规则扫描](defense-detection-tomcat-memshell-scanner-arthas.md) | verified | high | 2026-11-05 |
| [Trickbot 2018-10 变体检测：pwgrab32 密码抓取、shareDll32 管理共享传播、wormDll LDAP 域控发现与 injectDll32 网银注入的模块落地物、行为与 IOC](defense-detection-trickbot-pwgrab32-sharedll32-modules-ioc.md) | verified | medium | 2026-12-20 |
| [VirusTotal 免费功能恶意样本初筛与关联拓线：Detection 规则解读、Behavior 十四段、Community IOC、VT Graph 与免费 API](defense-detection-virustotal-free-triage-pivot.md) | verified | medium | 2026-11-10 |
| [WinRAR CVE-2023-38831 钓鱼利用的 EDR 狩猎：Rar$ 临时目录双扩展名文件 + WinRAR 派生子进程 + %APPDATA%\Nvidia 载荷](defense-detection-winrar-cve-2023-38831-double-extension-child-process-hunting.md) | verified | medium | 2026-11-11 |
| [XorDDoS 上线报文与主机信息采集：0x1C CalcHeaderCrc 头 + 0x110 OnLineMsg（uname machine/release、MAGIC_STR、username、version 1.2.3、meminfo/cpuinfo/laninfo、CheckLKM），encrypt_code 后 safesend](defense-detection-xorddos-online-msg-crc-header-host-info.md) | verified | medium | 2026-12-21 |
| [Yara 内存狩猎：从汇编机器码/独有字符串提取规则特征，改 Yara 以 pid=999999 批量扫描全进程](defense-detection-yara-memory-hunt-feature-authoring-batch-scan.md) | verified | high | 2026-11-09 |
| [ZeroLogon 威胁狩猎：4742 ANONYMOUS LOGON 改机器账户 + 5805 认证失败风暴 + 5827-5831 补丁事件与 Zeek netlogon 高频检测](defense-detection-zerologon-hunt-4742-5805-zeek-netrserver.md) | verified | medium | 2026-11-20 |
| [主机 xz/liblzma 后门排查：沿 sshd 依赖链定位库文件，版本核对 + _get_cpuid 字节签名 hexdump 初判](defense-detection-xz-liblzma-backdoor-sshd-triage.md) | verified | high | 2026-11-10 |
| [从协议分工识别 Merlin 多层跳板后的真实 C&C：P2P 跳板走 SMB/TCP/UDP、上线/代理走 HTTP 系协议，外联地址即 C&C](defense-detection-merlin-pivot-protocol-split-identify-c2.md) | verified | low | 2026-11-07 |
| [会话蜜标：为每个会话分配唯一令牌并绑定浏览器环境指纹，跨 IP/账号更换仍能把新请求关联回同一 AI 智能体](defense-detection-session-honeytoken-environment-fingerprint-correlation.md) | draft | medium | 2026-12-25 |
| [伪基站检测：终端侧多维评分（制式降级/未鉴权/A5-0/PCI 异常）与网络侧 MR/PCI 异常](defense-detection-fake-bts-cell-risk-scoring.md) | verified | high | 2026-11-06 |
| [伪造音频鉴别基线：MFCC 特征 + CNN/LSTM 二分类检测深度伪造语音](defense-detection-forged-audio-mfcc-cnn-lstm.md) | verified | low | 2026-11-08 |
| [全流量 NTA 被动资产识别：从 DHCP Host Name、NBNS 注册、Kerberos AS-REQ/TGS-REP、LDAP 与 HTTP UA 提取 IP/MAC/主机名/域用户/设备型号](defense-detection-nta-passive-asset-identification-protocol-fields.md) | verified | high | 2026-11-09 |
| [公网蜜罐甜度与引流：独立域名/证书 + 仿真业务 + 演练常见漏洞诱饵，借 GitHub"泄露代码"与测绘平台收录吸引攻击者](defense-detection-honeypot-salience-traffic-diversion.md) | verified | medium | 2026-11-12 |
| [内存检测/取证 Meterpreter：Volatility yarascan 加载 YARA 规则，以 metsrv.dll 后接 00 00 与 ReflectiveLoader 的字节串 + stdapi_ 字符串（ascii nocase）命中注入进程](defense-detection-memory-yara-meterpreter-metsrv-reflectiveloader-stdapi.md) | verified | medium | 2026-12-21 |
| [内存马无重启查杀：反射重建 Tomcat applicationEventListenersList、Spring unregisterMapping 删 Controller、adaptedInterceptors 删拦截器](defense-detection-memshell-reflection-remove-listener-controller-interceptor.md) | verified | high | 2026-11-13 |
| [冰蝎 V2 流量识别三指纹：连续双 GET 响应差分定位 16 字节密钥、Set-Cookie 属性混入 Cookie 头、BasicInfo 固定包长（响应插空格可破坏其密钥定位）](defense-detection-behinder-double-get-diff-cookie-attr-fixed-size.md) | verified | high | 2026-12-13 |
| [冰蝎 V2/V3/V4 流量特征与密钥机制演进：V2 动态 GET 协商 128 位密钥（响应定长 16）、V3 预共享 md5(密码) 前 16 位与 getKeyAndCookie 回退、V4 自定义加解密](defense-detection-behinder-v2-v3-v4-key-mechanism-traffic.md) | verified | high | 2026-11-17 |
| [冰蝎4.0 客户端流量指纹：按脚本类型固定 Content-Type、10 个内置旧版浏览器 UA 与文件操作超大请求](defense-detection-behinder40-client-traffic-fingerprint.md) | verified | high | 2026-11-10 |
| [反钓鱼/后门自查：用「公网外联 + Authenticode 签名状态 + 自启动归属 + 高危文件名」四要素给进程打分，弹出可疑清单](defense-detection-windows-outbound-ip-authcode-autostart-suspicious-process-triage.md) | verified | medium | 2026-11-08 |
| [基于 Bro/Zeek SSL 与 X.509 日志的伪造证书检测：subject==issuer 判自签名、同 subject 的 issuer/有效期一致性比对，可疑证书用 curl 回源确证](defense-detection-bro-x509-log-forged-certificate-consistency-detection.md) | verified | medium | 2026-12-20 |
| [基于 CSSOM 的暗链自动检测：Playwright 遍历 DOM 取 getComputedStyle 序列化，YAML 规则按 own/children/father/brother 关系与比较符匹配隐藏链接](defense-detection-cssom-hidden-link-playwright-rule-engine.md) | verified | high | 2026-11-14 |
| [基于 ETW API 行为监控检测键盘记录器：GetAsyncKeyState/SetWindowsHookEx/RegisterRawInputDevices 的参数、调用栈与进程签名](defense-detection-etw-keylogger-api-behavior.md) | verified | high | 2026-11-08 |
| [基于 ETW 栈回溯 unbacked 地址检测 sRDI/Beacon：WinINet/WinHTTP 事件定位 http(s) beacon 进程与通信 URL](defense-detection-etw-stack-unbacked-wininet-winhttp-beacon-process-url.md) | verified | medium | 2026-11-08 |
| [基于 execve hook 的反弹 shell 检测：stdin/stdout 指向 socket 与进程树 socket 四元组和 SSH_CONNECTION 不一致](defense-detection-execve-hook-reverse-shell-detection.md) | verified | high | 2026-12-14 |
| [外部认证同名选号三段式（AVideo LoginWordPress）静态检测与排查：sso_identity_lint 按 external_auth → username_lookup → no_pass_login 三段匹配 PHP 登录插件，配合 externalOptions/emailVerified/日志 IOC 与临时封堵](defense-detection-avideo-loginwordpress-sso-identity-lint-detect-mitigate.md) | verified | high | 2026-12-25 |
| [多引擎 AV 标签归一化加权投票：按 Kaspersky 三段式（类型/平台/家族）拆分，分词+余弦相似度作厂商权重，加权摩尔投票融合恶意样本家族标签](defense-detection-av-label-normalize-kaspersky-triplet-cosine-weighted-moore-voting.md) | verified | medium | 2026-12-15 |
| [多类不安全图像检测：CLIP ViT-L-14 特征 + 五头线性探针（多标注投票与加权采样）](defense-detection-clip-multihead-unsafe-image-classifier.md) | verified | high | 2026-11-08 |
| [多语言 BERT 句向量 + 传统分类器检测 prompt 注入：逻辑回归准确率 0.966，优于 zero-shot/微调 XLM-RoBERTa](defense-detection-prompt-injection-multilingual-bert-classifier.md) | verified | medium | 2026-11-08 |
| [大模型内容安全的漏斗式防御：风险分类 + 混淆/上下文检测 + LLM 复核 + 动态引导](defense-detection-llm-content-funnel-guardrail.md) | verified | medium | 2026-11-07 |
| [影子 SUID 排查与清除：检查 /proc/sys/fs/binfmt_misc 下点号隐藏规则文件的 interpreter/flags(C)/magic，用 echo -1 注销规则或删除 binfmt_misc.ko](defense-detection-linux-binfmt-misc-shadow-suid-rule-check-remove.md) | verified | medium | 2026-12-16 |
| [恶意软件动态行为检测基线：Cuckoo API 调用序列 + Transformer 编码器分类](defense-detection-malware-api-sequence-transformer.md) | verified | medium | 2026-11-14 |
| [政府域名仿冒与子域潜伏：合法政府 FQDN 作为子域前缀 + 攻击者父域后缀，父域注册约 6 周后才启用恶意子域](defense-detection-government-domain-impersonation-subdomain-delayed-activation.md) | verified | high | 2026-11-09 |
| [无马文件时识别冰蝎流量：同马请求前置字节固定（PHP assert|eval(base64_decode( / Java class 头 / C# DLL 头）、ASP 异或密钥恢复与命令执行父子双进程](defense-detection-behinder-no-file-fixed-prefix-traffic.md) | verified | medium | 2026-11-17 |
| [横向通道日志留痕对比：WMI 仅登录事件、服务创建 7045、计划任务文件与 smbexec 输出文件](defense-detection-lateral-wmi-service-schtasks-log-footprint.md) | verified | medium | 2026-11-11 |
| [活动 ID 归因：FNV-1a 32 位哈希暴力破解 IcedID Project ID，还原汽车/品牌/NATO 主题词并关联威胁行为者](defense-detection-fnv1a-project-id-bruteforce-attribution.md) | verified | high | 2026-11-10 |
| [睡眠混淆的遥测不对称：APC 路线有 NtCreateThreadEx/线程回调/ETW TI 可见，Timer 队列全程 Ring3 缺乏内核遥测](defense-detection-sleep-obfuscation-telemetry-asymmetry-apc-vs-timer.md) | verified | high | 2026-11-07 |
| [线程 Win32StartAddress 落在非 MEM_IMAGE 可执行页即判注入：Get-InjectedThread 判据及其五类绕过](defense-detection-unbacked-thread-start-address-injection-bypass.md) | verified | medium | 2026-11-09 |
| [绕过内网 LLM API 流量检测：DoH 与 IP 直连前置代理令 DNS/SNI 特征消失](defense-detection-llm-api-traffic-detection-bypass.md) | verified | medium | 2026-11-05 |
| [蜜币与面包屑欺骗诱饵部署：用假凭证/假主机地址把入侵者引入蜜罐并触发低误报告警](defense-detection-honeytoken-breadcrumb-deception-deployment.md) | verified | medium | 2026-11-10 |
| [蜜罐轻量部署的端口转发与攻击者源 IP 透传：rinetd/haproxy/nginx/iptables/GRE 五方案对比与 TPROXY 回程路由](defense-detection-honeypot-port-forward-source-ip-transparent.md) | verified | high | 2026-11-18 |
| [蜜罐邮箱收集钓鱼样本：创建专用蜜罐邮箱并在外部站点公开使其被搜索引擎收录，提升接收钓鱼邮件的概率，按邮件内容响应并把二进制附件送在线沙箱分析](defense-detection-email-honeypot-public-index-phishing-sample-collection.md) | verified | low | 2026-12-21 |
| [视频文件 Canarytoken：在 .mov/.mp4 的 moov>rmra>rmda>rdrf 原子写入外部 URL，VLC 打开即触发 DNS/HTTP 告警](defense-detection-video-file-canarytoken-rdrf.md) | verified | medium | 2026-11-11 |
| [访问日志无监督聚类异常请求检测：URL 泛化 + TF-IDF + DBSCAN 噪声点识别扫描/后门请求，随机参数与低访问量页面造成误报](defense-detection-access-log-tfidf-dbscan-anomaly.md) | verified | medium | 2026-12-14 |
| [诱饵接口：在页面/JS 或边缘代理里埋入正常用户不会访问的隐藏路径，AI 智能体主动探测命中即高风险信号](defense-detection-decoy-endpoint-hidden-path-agent-trap.md) | draft | medium | 2026-12-25 |
| [调用堆栈检测 Dirty Vanity 进程反射：RtlCreateProcessReflection/RtlCloneUserProcess + 子进程或网络活动](defense-detection-callstack-dirty-vanity-process-reflection.md) | verified | high | 2026-11-11 |
| [调用堆栈检测 LdrpKernel32 覆盖：BaseThreadInitThunk 由非系统 kernel32/恶意引导 DLL 导出](defense-detection-callstack-ldrpkernel32-bootstrap-dll-hijack.md) | verified | high | 2026-11-11 |
| [调用堆栈检测 Office 文档 OLE 嵌入对象落地：OleSaveToStream/OleLoad + 可疑扩展名或 PE/CHM 头](defense-detection-callstack-office-ole-embedded-object-drop.md) | verified | high | 2026-11-11 |
| [调用堆栈检测 ROP gadget DLL 加载：栈以 ntdll/win32u 开头且无 LdrLoadDll/NtMapViewOfSection（AtomLdr）](defense-detection-callstack-rop-gadget-library-load.md) | verified | high | 2026-11-11 |
| [调用堆栈检测打印监视器后门：spoolsv.exe 加载未签名 DLL 且栈含 localspl!SplAddMonitor](defense-detection-callstack-print-monitor-spladdmonitor-load.md) | verified | high | 2026-11-11 |
| [调用堆栈检测未签名服务 DLL 落地：svchost 创建 MZ 文件且栈含 !ServiceMain](defense-detection-callstack-servicemain-unsigned-service-dll.md) | verified | high | 2026-11-11 |
| [调用堆栈检测注入进程的勒索文件重命名：签名进程 + Unbacked 帧 + 文档扩展名被改为非文档扩展名](defense-detection-callstack-unbacked-ransomware-file-rename.md) | verified | high | 2026-11-11 |
| [调用堆栈检测直接系统调用：call_stack_summary 不以 ntdll 结尾 + callsite_leading_bytes 匹配 mov r10,rcx/mov eax,ssn/syscall](defense-detection-callstack-direct-syscall-callsite-bytes.md) | verified | high | 2026-11-11 |
| [调用堆栈检测远程注册表服务异常修改：regsvc.dll/rpcrt4.dll 栈 + 可疑注册表值/键](defense-detection-callstack-remote-registry-service-modification.md) | verified | high | 2026-11-11 |
| [调用堆栈溯源进程真实来源：WMI 事件消费者（wbemcons.dll）、计划任务（ubpm.dll）与 ZIP 内脚本（zipfld.dll）](defense-detection-callstack-process-origin-wmi-task-zip.md) | verified | high | 2026-11-11 |
| [非对称字符诱饵：把不可见 Unicode 标签字符拼进页面展示的账号密码——人类看到 A、LLM 解码得到 B，用 B 登录即机器流量](defense-detection-asymmetric-unicode-tag-credential-agent-detection.md) | draft | medium | 2026-12-25 |
| [验证码洪泛终端侧检测：时间衰减计数 + 发送方熵 + 通道扩散 + 攻击状态机](defense-detection-sms-otp-flood-terminal-event-correlation.md) | verified | medium | 2026-11-06 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
