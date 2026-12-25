---
id: defense-detection-trickbot-pwgrab32-sharedll32-modules-ioc
title: Trickbot 2018-10 变体检测：pwgrab32 密码抓取、shareDll32 管理共享传播、wormDll LDAP 域控发现与 injectDll32 网银注入的模块落地物、行为与 IOC
type: scenario
domain: defense
path: defense/detection
technique: trickbot-pwgrab32-sharedll32-variant-detection
tags:
- malware
- trickbot
- banking-trojan
- stealer
- detection
- ioc
- threat-hunting
- lateral-movement
- persistence
- anti-analysis
- ldap
- smb
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1407
  verified_at: '2026-12-20T05:14:55+08:00'
  notes: 已对照原文全文与图01-14逐张核对：模块文件/大小/配置目录（图01）、FileZilla/Outlook/WinSCP/浏览器字符串（图02-05）、WinHttpConnect 185.251.39.251 /radiance.png 与 setuplog.tmp（图06-07）、WNet 枚举+%s\IPC$+WNetAddConnection2W（图08）、CopyFileW 至 C$\mssuca.exe 与 ADMIN$\mssuca.exe（图09）、NetServerEnum 与 LDAP 过滤器（图10-12）、networkDll32 命令组（图14）、6 个服务名与 IOC 均一致；修正结论中 C2 计数 37→38（原文列表实为 38 条，PoC 列表已逐条比对一致）；未执行样本。
url: /docs/defense/detection/defense-detection-trickbot-pwgrab32-sharedll32-modules-ioc/
draft: false
kb_aliases:
- Trickbot 新变种检测
- Trickbot pwgrab32
- Trickbot shareDll32
- Trickbot wormDll
- Trickbot IOC
- Trickbot 密码抓取模块
- setuplog.tmp
- mssuca.exe
- Service Techno 服务
- Trickbot 银行木马检测
---

## 一句话结论

Trickbot 变种从 C2 下发模块化载荷（`pwgrab32` 密码抓取、`shareDll32` 网络传播、`wormDll`/`wormdll32` 域内 LDAP/SMB 传播、`networkDll32` 命令侦察、`importDll32` 浏览器数据窃取、`injectDll32` 网银注入等），在受害机留下稳定可检测的落地物：模块文件与 `*_configs` 目录、`setuplog.tmp` 与 `\\<主机>\C$\mssuca.exe` / `ADMIN$\mssuca.exe` 副本、6 个自启服务名（Service Techno 等）；运行时读取 FileZilla `%APPDATA%\Filezilla\recentservers.xml`/`sitemanager.xml`、WinSCP 注册表 `Software\Martin Prikryl\WinSCP 2\Sessions\`、Outlook Profiles 键与浏览器数据库，用 `cmd /c ipconfig /all`、`net view /all /domain`、`nltest /domain_trusts` 等收集网络信息并回传，周期性关闭 Windows Defender（杀 `MSASCuiL.exe`/`MSASCui.exe`/`Msmpeng.exe`、停 `MBamService`/`SAVService`），并在发现 `pstorec.dll`/`vmcheck.dll`/`wpespy.dll`/`dbghelp.dll` 等模块时中止；IOC 为 38 个 C2 IP:端口（443/449）与样本 SHA256 `806bc3a9…8d16`。

## 原理

- **模块化下发与落地物**：Trickbot 通过从 C2 下载模块、修改配置快速更新。原文列出的落地模块（2018-10 时间戳）：`importDll32`（7,430 KB）、`injectDll32`（572 KB）、`mailsearcher32`（25 KB）、`networkDll32`（19 KB）、`pwgrab32`（943 KB）、`shareDll32`（42 KB）、`systeminfo32`（86 KB）、`tabDll32`（2,010 KB）、`wormDll32`（61 KB），以及目录 `injectDll32_configs`、`mailsearcher32_configs`、`networkDll32_configs`、`pwgrab32_configs`、`tabDll32_configs`——模块名与配置目录名本身就是强特征。
- **pwgrab32（PasswordGrabber）凭据源**：
  - FileZilla：读 `%APPDATA%\Filezilla\recentservers.xml`（`RecentServers`）与 `%APPDATA%\Filezilla\sitemanager.xml`（`Servers`），相关字符串含 `FileZilla passwords`、`FileZilla: no recent servers found`、`FileZilla: no sitemanager.xml found`；
  - Outlook：读 `Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` 及 `Software\Microsoft\Office\15.0\Outlook\Profiles\Outlook`、`Software\Microsoft\Office\16.0\Outlook\Profiles\Outlook`（字符串 `Outlook passwords`）；
  - WinSCP：读注册表 `Software\Martin Prikryl\WinSCP 2\Sessions\`，遍历 `FSProtocol`（`ssh`/`webdav`/`amazons3`）、`HostName`、`UserName`、`Password`、`PortNumber`（字符串 `WinSCP passwords`）；
  - 浏览器：Chrome/Firefox/IE/Edge 的密码与历史（字符串 `chrome passwords`、`chrome history`、`firefox passwords`、`firefox history`、`IE passwords`、`IE history`、`Edge passwords`、`Edge history`），以及文章所述 cookies、autofills、HTTP Posts。
  - 原文称该变种不能从第三方密码管理器窃取密码（仍在研究带浏览器插件的密码管理器）。
- **shareDll32 网络传播**：`WinHttpConnect`/`WinHttpOpenRequest` 访问 `185.251.39.251` 的 `/radiance.png` 下载副本并保存为 `setuplog.tmp`；`WNetOpenEnumW`/`WNetEnumResourceW` 枚举网络资源（磁盘类型 2），用 `GetComputerNameW` 排除本机，构造 `\\<主机>\IPC$` 调 `WNetAddConnection2W` 预连、结束后 `WNetCancelConnection2W` 断开；随后 `CopyFileW` 把 `setuplog.tmp` 复制为 `\\<主机>\C$\mssuca.exe` 与 `\\<主机>\ADMIN$\mssuca.exe`（带 `Sleep` 重试循环）。
- **持久化服务名**：自启服务使用 `Service Techno`、`Service_Techno2`、`Technics-service2`、`Technoservices`、`Advanced-Technic-Service`、`ServiceTechno5` 等名字。
- **wormDll（域内传播/发现）**：`NetServerEnum`（level 101）枚举工作组机器（输出 `***MACHINE IN WORKGROUP****`，逐台 `gethostbyname`→`inet_ntoa` 记录 IP）；用 `ADsOpenObject` 绑定 LDAP 后以过滤器 `(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))` 识别域控、`(objectCategory=computer)` 枚举非域控机器（详见关联卡）。原文另称样本含基于 pysmb 的 SMB 实现，对老版 Windows 的 IPC 共享用 NT LM 0.12 查询，判断仍在开发中。`wormdll32` 是与之配合的加密模块。
- **networkDll32（命令侦察）**：依次执行 `cmd /c ipconfig /all`、`/c net config workstation`、`/c net view /all`、`/c net view /all /domain`、`/c nltest /domain_trusts`、`/c nltest /domain_trusts /all_trusts`，解析输出并回传 C&C。
- **injectDll32（网银注入）**：加密模块；监控银行相关 URL——用户登录被监控银行站点后向 C2 发 POST 提取登录凭证，或把访问特定银行站点的用户重定向到伪造钓鱼站；使用反射型 DLL 注入。监控银行 URL 覆盖美国、加拿大、英国、德国、澳大利亚、奥地利、爱尔兰、瑞士等。
- **其它模块**：`importDll32` 窃取浏览器数据（历史、cookies、插件等）；`systeminfo32` 收集 OS/CPU/内存/用户账户/已装程序与服务；`mailsearcher32` 搜索文件收集邮箱地址。
- **对抗检测**：通过执行特定命令和修改注册表关闭 Windows Defender；中止 `MSASCuiL.exe`、`MSASCui.exe`（Windows Defender 界面进程）与 `Msmpeng.exe`（反恶意软件服务进程），并带自动开始机制——首次执行后每隔 10 分钟重复一次；还关闭 `MBamService`（Malwarebytes）与 `SAVService`（Sophos）服务。反分析功能检查系统，发现 `pstorec.dll`、`vmcheck.dll`、`wpespy.dll`、`dbghelp.dll` 等特定模块即中止运行。
- **为什么可检测**：模块文件名/配置目录、服务名、写管理共享的文件名、注册表与 XML 路径、固定命令序列、周期性杀进程/停服务行为、C2 IP:端口与 SHA256 都是稳定落点；即便模块加密下发，运行期行为与网络仍会暴露。

## 触发条件

（检测/狩猎的适用条件）

- 具备终端遥测（Sysmon/EDR 的进程创建、文件写入、注册表、服务、网络）或可对样本做动态分析。
- 能采集文件（模块名/大小/时间戳、`setuplog.tmp`、`mssuca.exe`）、服务名、注册表与浏览器/客户端数据目录的读取行为。
- 有网络侧日志（DNS/代理/HTTP/NetFlow）可匹配 C2 IP 与异常 URL，或能做样本哈希/IOC 回溯。
- 样本/主机处于授权分析或应急响应范围；不要在生产主机执行样本。

## 利用步骤

（检测与排查步骤）

1. 文件/模块：在磁盘搜 `pwgrab32`、`shareDll32`、`wormDll32`、`networkDll32`、`injectDll32`、`importDll32`、`systeminfo32`、`mailsearcher32`、`tabDll32` 及 `*_configs` 目录；查 `setuplog.tmp` 以及各主机 `C$`/`ADMIN$` 下的 `mssuca.exe` 副本与创建时间。
2. 服务：枚举自动启动服务名 `Service Techno`、`Service_Techno2`、`Technics-service2`、`Technoservices`、`Advanced-Technic-Service`、`ServiceTechno5` 及其二进制路径。
3. 凭据访问：查 FileZilla `%APPDATA%\Filezilla\recentservers.xml`/`sitemanager.xml`、WinSCP 注册表 `Software\Martin Prikryl\WinSCP 2\Sessions\`、Outlook Profiles 键、Chrome/Firefox/IE/Edge 数据目录被异常进程读取（EDR 文件事件）。
4. 进程/命令：检索 `cmd /c ipconfig /all`、`net config workstation`、`net view /all`、`net view /all /domain`、`nltest /domain_trusts`、`nltest /domain_trusts /all_trusts` 这样成组出现的命令行；查对 `MSASCuiL.exe`/`MSASCui.exe`/`Msmpeng.exe` 的终止与对 `MBamService`/`SAVService` 的停止操作（每 10 分钟重复）。
5. 网络：匹配 C2 IP:端口（443/449）、`185.251.39.251` 的 `/radiance.png` 下载、对被监控银行站点的异常 POST 与重定向。
6. IOC 追溯：用 SHA256 与 C2 列表在资产与日志中回溯（见 PoC）。
7. 处置：隔离主机、删除服务与恶意文件、重置被窃的浏览器/邮件/FTP 凭据、封禁 C2。

## PoC

IOC（原文）：

```text
# 样本 SHA256
806bc3a91b86dbc5c367ecc259136f77482266d9fedca009e4e78f7465058d16

# Trickbot C2（IP:端口）
103.10.145.197:449
103.110.91.118:449
103.111.53.126:449
107.173.102.231:443
107.175.127.147:443
115.78.3.170:443
116.212.152.12:449
121.58.242.206:449
128.201.92.41:449
167.114.13.91:443
170.81.32.66:449
173.239.128.74:443
178.116.83.49:443
181.113.17.230:449
182.253.20.66:449
182.50.64.148:449
185.66.227.183:443
187.190.249.230:443
190.145.74.84:449
192.252.209.44:443
197.232.50.85:443
198.100.157.163:443
212.23.70.149:443
23.226.138.169:443
23.92.93.229:443
23.94.233.142:443
23.94.41.215:443
42.115.91.177:443
46.149.182.112:449
47.49.168.50:443
62.141.94.107:443
68.109.83.22:443
70.48.101.54:443
71.13.140.89:443
75.103.4.186:443
81.17.86.112:443
82.222.40.119:449
94.181.47.198:449

# 传播下载点
185.251.39.251 /radiance.png -> setuplog.tmp
```

关键落地物/行为（检测点）：

```text
模块文件: pwgrab32 / shareDll32 / wormDll32 / networkDll32 / injectDll32 / importDll32 / systeminfo32 / mailsearcher32 / tabDll32
配置目录: injectDll32_configs / mailsearcher32_configs / networkDll32_configs / pwgrab32_configs / tabDll32_configs
自启服务: Service Techno | Service_Techno2 | Technics-service2 | Technoservices | Advanced-Technic-Service | ServiceTechno5
管理共享副本: \\<host>\C$\mssuca.exe 与 \\<host>\ADMIN$\mssuca.exe（源自 setuplog.tmp）
凭据源: %APPDATA%\Filezilla\recentservers.xml / sitemanager.xml
        HKCU\Software\Martin Prikryl\WinSCP 2\Sessions\<session>\{FSProtocol,HostName,UserName,Password,PortNumber}
        ...\Windows Messaging Subsystem\Profiles\Outlook ; Office\15.0|16.0\Outlook\Profiles\Outlook
反分析模块: pstorec.dll | vmcheck.dll | wpespy.dll | dbghelp.dll
停用安全软件: 终止 MSASCuiL.exe / MSASCui.exe / Msmpeng.exe ; 停止 MBamService / SAVService ; 每 10 分钟重复
```

## 变体与关联

- wormDll 的 LDAP 过滤定位域控与 NetServerEnum 枚举细节：[[pentest-ad-ldap-useraccountcontrol-server-trust-account-dc-locate]]。
- 反分析 DLL 模块检查：[[code-analysis-reverse-anti-debug-sandbox-module-list-pstorec-vmcheck-wpespy-dbghelp]]。
- 凭据源通用手法：[[pentest-privilege-escalation-windows-registry-client-session-credential-harvest]]（WinSCP 注册表/FileZilla XML）、[[pentest-initial-access-strelastealer-mail-client-credential-harvest]]（Outlook Profiles 键）。
- 管理共享横向的通用手法：[[pentest-lateral-movement-psexec-smb-service-hash-lateral]]；impacket psexec/atexec 工件检测：[[defense-detection-impacket-psexec-atexec-artifacts]]。
- 原文提到 Emotet 负责传播此 Trickbot 变种，且 Emotet 还会窃取 Outlook 收发的邮件；Trickbot 主要通过恶意垃圾邮件活动投递。
- 变体：后续 Trickbot 变种会更换模块名/服务名与 C2，检测应以"文件/服务/注册表/命令组合 + 行为"为主，IOC 为辅。

## 检测与防御

- 终端：用 Sysmon/EDR 对上述模块名、服务名、`setuplog.tmp`/`mssuca.exe`、WinSCP/FileZilla/Outlook 凭据路径读取、成组的 `net`/`nltest`/`ipconfig` 命令与对 Defender/Malwarebytes/Sophos 进程与服务的终止建立规则；限制普通用户对管理共享的写入与 445 横向访问（SMB 分段/防火墙）。
- 网络：封禁 C2 列表与 `185.251.39.251`，监控 443/449 上的 Trickbot 特征与 `/radiance.png` 类伪装图片下载；对银行站点登录后的异常 POST 与重定向做代理告警。
- 邮件：拦截恶意垃圾邮件的附件/链接，禁用 Office 宏与脚本，限制终端执行下载的可执行文件（AppLocker/WDAC）。
- 凭据：发现感染后重置浏览器、邮箱（Outlook）、FTP/SFTP（FileZilla/WinSCP）保存的凭据。
- 检测验证：用 IOC 与行为规则在历史日志中回溯；对同名服务/模块做哈希与签名核验，避免误报合法软件。
