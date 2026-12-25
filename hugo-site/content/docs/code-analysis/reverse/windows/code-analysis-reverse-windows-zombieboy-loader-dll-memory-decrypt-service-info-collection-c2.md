---
id: code-analysis-reverse-windows-zombieboy-loader-dll-memory-decrypt-service-info-collection-c2
title: ZombieBoy 的 84.exe / Loader.dll 远控：内存解密加载 Loader.dll，注册服务 Dazsks Fsdgsdf（ImagePath 指向 StormII\mssta.exe）自启，主循环采集 OS/CPU/内存/磁盘/中文杀软进程清单后以 HTTP GET /?ocid=iefvrt 发往 dns.posthash[.]org:5200
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: zombieboy-loader-dll-memory-decrypt-service-info-collection-c2
tags:
- malware-analysis
- windows
- rat
- loader
- in-memory
- windows-service
- persistence
- information-collection
- antivirus-discovery
- c2
- http
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-21T00:22:19+08:00'
  notes: 已对照原文与 img06 核对（服务 Dazsks Fsdgsdf、ImagePath StormII\mssta.exe、MarkTime 注册表值）；84.exe/Loader.dll 内存解密、Update 参数与加密串解码、/?ocid=iefvrt 与主循环采集项与原文一致；真实域名已去活；无来源/作者名；无 affected_versions；无 CVE
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-zombieboy-loader-dll-memory-decrypt-service-info-collection-c2/
draft: false
kb_aliases:
- ZombieBoy 84.exe
- Loader.dll
- Dazsks Fsdgsdf 服务
- StormII mssta.exe
- ocid=iefvrt
- 加密参数 Update
---

## 一句话结论

84.exe 是 123.exe 释放的第二个 RAT 模块：不下载额外库即可在内存中解密并执行 Loader.dll，并通过 Update 函数传入一串参数（其中 3 个加密字符串解出 `dns.posthash[.]org`、`Default`、`mdzz`）；Loader.dll 首次运行创建服务 `Dazsks Fsdgsdf`（ImagePath = `C:\Program Files(x86)\StormII\mssta.exe`）自启，之后进入主循环：解密 C2 域名、连接 `dns.posthash[.]org:5200`，用 GetVersionEx / RtlGetVersionNumbers、GlobalMemoryStatusEx、GetDriveTypeA、CPU 注册表等采集主机信息，并用中文杀软文件名列表 + CreateToolhelp32Snapshot 识别反病毒进程，最后把数据以 HTTP GET `/?ocid=iefvrt` 发往 C2。

## 原理

- **84.exe**：RAT；不下载额外库，先从内存解密后执行 `Loader.dll`（由函数解密）。
- **Update 传参**：调用 Loader.dll 前，84.exe 经 Update 函数传入变量：`ChDz0PYP8/oOBfMO0A/0B6Y=`、`0`、`6gkIBfkS+qY=`、`dazsks fsdgsdf`、`daac gssosjwayw`、`|_+f+`、`fc45f7f71b30bd66462135d34f3b6c66`、`EQr8/KY=`、`C:\Program Files(x86)\StormII`、`Mssta.exe`、`0`、`Ccfcdaa` 以及若干整数。
- **3 个加密字符串**：`ChDz0PYP8/oOBfMO0A/0B6Y=` → `dns.posthash[.]org`；`6gkIBfkS+qY=` → `Default`；`EQr8/KY=` → `mdzz`。
- **Loader.dll 入口**：从 84.exe 的 Update 取变量；创建运行时对象——不可继承、无信号、自动重置的 Null 事件（句柄 0x84）；执行 DesktopInfo 操作的线程；句柄 0x8C 的 input Desktop（flag DF_ALLOWOTHERACCOUNTS 设为调用线程 desktop）。
- **首次运行判定**：在 `SYSTEM/CurrentControlSet/Services/Dazsks Fsdgsdf` 搜索 `dazsks fsdgsdf`。
- **首次运行**：创建名为 `Dazsks Fsdgsdf` 的服务，ImagePath = `C:\Program Files(x86)\StormII\mssta.exe`；尝试运行该服务，成功则进主循环，失败则退出。
- **后续运行**：用参数 `Dazsks Fsdgsdf` 启动 services.exe，再进入同一主循环。
- **主循环**：
  - 创建不可继承、无信号事件 `ccfcdaa`（句柄 0x8C）；
  - 解密 `ChDz0PYP8/oOBfMO0A/0B6Y=` 得 `dns.posthash[.]org`；
  - 启动 WinSock；创建不可继承、无信号、手动设置的事件（句柄 0x90）；
  - 构造请求 `GET /?ocid=iefvrt HTTP/1.1`；连接 `dns.posthash[.]org:5200`；
  - 采集：GetVersionEx 取 OS 信息；加载 ntdll.dll 调 RtlGetVersionNumbers；读 `System\CurrentControlSet\Services\(null)` 注册表；获取 socket name；读 `Hardware\Description\System\CentralProcessor\` 取 CPU 频率；GetVersion；GlobalMemoryStatusEx 取全局内存；GetDriveTypeA 从 `A:/` 起枚举磁盘并取每个盘可用空间；初始化 COM；marktime 把当前时间写入 `dazsks fsdgsdf` 服务；Wow64 下获取系统信息；
  - 用中文反病毒软件文件名列表 + `CreateToolhelp32Snapshot` 枚举进程，找出运行中的反病毒程序；
  - 解密 `EQr8/KY=` → `mdzz`；把以上数据发送给 `dns.posthash[.]org:5200` 的 C2。

## 触发条件

- 已由 123.exe 释放 84.exe 到 `C:\Program Files(x86)\StormII\mssta.exe`（或直接执行 84.exe）；
- 具备创建服务权限（首次运行需创建 `Dazsks Fsdgsdf` 服务，失败则退出）；
- 可出网连接 `dns.posthash[.]org:5200`；
- 后续运行依赖该服务存在，或以服务参数启动。

## 利用步骤

1. 123.exe 释放并执行 84.exe（mssta.exe）；
2. 84.exe 内存解密并执行 Loader.dll，经 Update 传入参数（含加密的 C2 域名等）；
3. Loader.dll 首次运行创建服务 `Dazsks Fsdgsdf`（ImagePath 指向 `StormII\mssta.exe`）并启动，失败则退出；
4. 进入主循环：解密 C2、启动 WinSock、采集系统信息与杀软进程、把 HTTP GET `/?ocid=iefvrt` 发往 `dns.posthash[.]org:5200`。

## PoC

无 PoC（原文为样本分析，未给出可执行代码）。

## 变体与关联

- 同族卡：`code-analysis-reverse-windows-zombieboy-miner-worm-eternalblue-doublepulsar-chain`（投放链与 64.exe 传播/挖矿）、`code-analysis-reverse-windows-zombieboy-netsyst96-gh0st-svchost-service-marktime-vbs-cleanup`（74.exe / NetSyst96.dll）。
- 与 KB 既有 SilentCryptoMiner 卡（`code-analysis-reverse-windows-silentcryptominer-service-injection-winring0` 等）对比：那一族是 svchost 注入 + powercfg 计划任务；本卡是 84.exe 内存加载 Loader.dll、专用服务名 + HTTP 回传主机画像，机制不同。
- 通用手法：杀软进程枚举（中文 AV 文件名清单 + CreateToolhelp32Snapshot）、服务自启（ImagePath 指向非 System32 目录）。

## 检测与防御

- **服务与注册表**：`HKLM\SYSTEM\CurrentControlSet\Services\Dazsks Fsdgsdf`，ImagePath 指向 `C:\Program Files(x86)\StormII\mssta.exe`；服务键内有类似 MARKTIME 的时间值。
- **进程**：`mssta.exe`、`84.exe`、`CPUInfo.exe`，以及不在 System32 的 `svchost.exe`。
- **网络**：到 `dns.posthash[.]org:5200` 的 HTTP 请求（URI 特征 `/?ocid=iefvrt`）；DNS 解析 `dns.posthash[.]org`。
- **文件**：`C:\Program Files(x86)\StormII\*`、`C:\Program Files\AppPatch\mysqld.dll`、`C:\Program Files(x86)\svchost.exe`、`C:\windows\IIS\cpuinfo.exe`、`C:\windows\%system%\boy.exe`、`C:\%WindowsDirectory%\sys.exe`。
- **处置**：原文建议用反病毒软件全盘扫描，结束 ZombieBoy 进程（123.exe、64.exe、74.exe、84.exe、CPUinfo.exe、N.exe、S.exe、非 System32 的 Svchost.exe），删除 `SYSTEM/CurrentControlSet/Services/Dazsks Fsdgsdf` 与 `SYSTEM/CURRENTCONTROLSET/SERVICES/ANqiki cmsuuc` 注册表键及上述释放文件，并及时打 MS17-010 等补丁。
