---
id: code-analysis-reverse-windows-seduploader-apt28-office-test-loader-c2-sample-analysis
title: APT28 Seduploader 一阶段后门样本分析：btecache.dll 经 HKCU Office test\Special\Perf 注册表持久化、仅 WINWORD.EXE 进程加载 %ALLUSERSPROFILE%\svchost.dll 的 begin 导出；互斥体 + gethostbyname 探测后 HTTP POST 随机路径到 191.101.31.6，自定义加密回传主机信息并解析 [file]/[settings] 指令
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: seduploader-apt28-office-test-loader-c2
tags:
- malware-analysis
- reverse
- apt28
- seduploader
- windows
- persistence
- office-test
- c2
- http
- carberp
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1319
  verified_at: '2026-12-16T13:31:36+08:00'
  notes: 已对照原文全文与25张截图逐张核对：Office test Special Perf 持久化、WINWORD.EXE 进程判定与互斥体、svchost.dll 路径与 begin 导出、GetKernel32 PEB 遍历+CalcHashW 0x4B1FFE8E、模块 switch、RC2 密钥 bRS8yYQ0APq9xfzC、互斥体 sSbydFdIob6NrhNTJcF89uDqE2、gethostbyname 探测、WinINet 随机路径 POST 及 200/404 判定、191.101.31.6 抓包、信息收集字段与 [file]/[settings] xor_dec 指令均与原文一致。核对截图后修正一处细节：btecache.dll 复制自身到新开辟内存后是 CreateRemoteThread 起线程（img10），CreateThread+GetMessageA/TranslateMessage 消息循环属于 svchost.dll 通信线程（img14）。样本分析类无 affected_versions，不设；未动态运行验证，confidence=medium。dedup 关联候选（X-agent、Graphite）为同组织不同样本不同链，非同卡。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-seduploader-apt28-office-test-loader-c2-sample-analysis/
draft: false
kb_aliases:
- Seduploader
- APT28 一阶段后门
- btecache.dll
- svchost.dll begin 导出
- Office test Special Perf 持久化
- ASLIiasiuqpssuqkl713h
- sSbydFdIob6NrhNTJcF89uDqE2
- 191.101.31.6 C2
- Carberp GetKernel32 同源
---

## 一句话结论

Seduploader 是 APT28 的一阶段后门（侦察并下载二阶段木马）：投递用含 CVE-2015-1641 的恶意 RTF（鱼叉邮件）或 Sedkit 漏洞包（Flash/IE 水坑）；释放的 `btecache.dll` 通过 `HKCU\Software\Microsoft\Office test\Special\Perf` 注册表值实现持久化（每次启动 Office 自动加载），且只在 `WINWORD.EXE` 进程里继续：创建互斥体 `ASLIiasiuqpssuqkl713h`、拼出 `%ALLUSERSPROFILE%\svchost.dll` 路径、把自身拷入新内存起线程后 `LoadLibraryA` 该 DLL 并调用其导出函数 `begin`。`svchost.dll` 创建互斥体 `sSbydFdIob6NrhNTJcF89uDqE2`，先用 `gethostbyname` + 随机路径 POST 到 google.com（200 或 404 都算联网成功），随后 POST 到 C2 `191.101.31.6`（伪装 IE/.NET User-Agent）回传自定义加密的系统信息（OS 版本、32/64 位、进程列表、卷序列号、Disk Enum 注册表值、`build=0x7caa0e19` 等），解密返回数据后解析 `[file]`（Execute/Delete）、`[settings]` 等指令；样本还含 Carberp 同源代码（PEB 遍历 GetKernel32 + CalcHashW 0x4B1FFE8E、RC2 密钥 `bRS8yYQ0APq9xfzC`）。

## 原理

- **样本信息**：`btecache.dll`（SHA-256 `c2551c4e6521ac72982cb952503a2e6f016356e02ee31dea36c713141d4f3785`，52,224 字节，2016-05-20 13:16:01）；`svchost.dll`（SHA-256 `69940a20ab9abb31a03fcefe6de92a16ed474bbdff3288498851afc12a834261`，33,280 字节，2016-05-20 22:58:15）。文中提到该木马含 Carberp 开源木马代码、已编译 Windows 与 OS X 版本、多版本多种 C&C 连接方式并做反分析。
- **持久化（Office test）**：释放器把 `btecache.dll` 路径写到 `HKEY_CURRENT_USER\Software\Microsoft\Office test\Special\Perf` 的默认 REG_SZ 值（原文值形如 `C:\Users\sunqiang\AppData\Roaming\btecache.dll`）；Office 每次启动都会加载该键指向的 DLL，与宿主进程一同运行。
- **btecache.dll 的门控与加载链**：`DllMain` 在 `fdwReason==1`（PROCESS_ATTACH）时 `GetModuleFileNameW` 取自身路径并用 `wcstr` 与 `L"WINWORD.EXE"` 比较（只在 Word 进程中继续），`CreateMutexW(0,0,L"ASLIiasiuqpssuqkl713h")` 且 `GetLastError()!=183` 判互斥体是否已存在；`GetEnvironmentVariableA("ALLUSERSPROFILE")` 后 `lstrcatA` 拼接 `\` + `svchost.dll`（`strcpy(String2,"svchost.dll")`），并把导出名 `begin` 一并传入辅助函数（反编译显示 `begin='igeb'` 与路径被拷到全局缓冲区）；随后把自身复制到新开辟的内存并经 `CreateRemoteThread` 起新线程（img10 反汇编 `call [esi] kernel32.CreateRemoteThread`），再 `LoadLibraryA(svchost_path)`（`loadLibraryA((int)&path_svchost)`）并用 `GetProcAddress(h, "begin")` 取地址后调用（IDA 导出表显示导出项 `begin` 在 `10006D0A` 序号 1；调试器里 `push 0x9AE368 "begin"` → `call kernel32.GetProcAddress`）。
- **Carberp 同源特征**：`GetKernel32` 不开 `GetModuleHandle`，而是 `mov eax, FS:[0x30]` 取 PEB → `PEB->Ldr` → `InLoadOrderModuleList` 遍历 `LDR_DATA_TABLE_ENTRY` 的 `BaseDllName`，经 `CalcHashW`（字母大小写归一，循环 `v4 ^= __ROL4__(v5,7)` 风格哈希）比对 `0x4B1FFE8E` 命中 kernel32 基址；API 解析按模块编号 `dwModule` 的 switch（1=kernel32、2=advapi32、3=user32、4=ws2_32、5=ntdll、6=winsta、7=shell32、8=wininet、9=urlmon、10=nspr4 等）和编号索引取函数；字符串/密钥加密用 RC2，密钥 `bRS8yYQ0APq9xfzC`（`sub_10002E30("bRS8yYQ0APq9xfzC", …)` 后 `get_function(147, 1, 0, …)`）。
- **svchost.dll 通信**：创建互斥体 `sSbydFdIob6NrhNTJcF89uDqE2`（调试器 `CreateMutexW` 参数 `InitialOwner=TRUE, pSecurity=NULL`，名字 32 字节），`CreateThread` 起工作线程后进入 `GetMessageA`/`TranslateMessage` 消息循环并循环 `gethostbyname` 判断联网（失败 `Sleep(0x2710)`=10 秒重试）；联网后 WinINet：`InternetOpenA` → `InternetConnectA(host, 0x50=80, …)` → `HttpOpenRequestA` → `HttpSendRequestA`，URL 路径由 `sub_100035A7` 随机生成（原文抓包：`POST /8vIhu/k/5/yOkTd0/u.zip?d=BJd2…`、调试器里 `/Ro/Yf/yLQtGLo.xml/?R=RRPub…`），用 `HttpQueryInfoA(0x20000013)` 取状态码，**200 和 404 都算成功**（只要有响应即认为 internet 通），再进入下一步。
- **C2 回传与信息收集**：直连 C2 `191.101.31.6`（`Host: 191.101.31.6`，`User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1; … .NET CLR 2.0.50727 …)`，`Content-Length: 652`，`Cache-Control: no-cache`，POST 体是自定义加密/类 base64 的密文）。收集项（原文+截图）：`Id` 硬盘序列号（`GetVolumeInformationW(0,0,0,&VolumeSerialNumber,…)`、`sub_10004A65`）、`w:` 两字节（第一字节 OS 版本信息 `sub_100047CC`，第二字节 32/64 位 `sub_10004769`）、随后进程信息（`sub_10004911`，内容如 `[System Process].System.smss.exe.csrss.exe.winlogon.exe.services.exe.lsass.exe.svchost.exe…explorer.exe…`）、`Disk:` 读注册表 `HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum`（`RegQueryValueExA(phkResult,"0",…)` 取默认项值，如 `IDE\DiskVMware_Virtual_IDE_HardDrive___0000001\3030…`）、`build=0x7caa0e19`（木马版本硬编码）、`Inject` 是否注入标志等（部分参数本次未发送）。发送后同样以 200/404 判断 C2 存活；若设置了标志位（本样本未设），会把 C2 `191.101.31.6` 做 BASE64 后写入 `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Servers\Domain`。
- **指令解析**：接收数据解密后与指令串比较（串在样本内用 `xor_dec(ptr,len)` 保存）：`[file]`、`Execute`、`Delete`、`[/file]`、`[settings]`、`[/settings]`，对应文件操作、执行、设置等指令。

## 触发条件

- 受害者收到并打开携带 CVE-2015-1641 漏洞的恶意 RTF（鱼叉邮件附件），或访问 Sedkit 水坑页被 Flash/IE 漏洞命中；利用成功后释放 `btecache.dll` 并写入 `HKCU\Software\Microsoft\Office test\Special\Perf`。
- 之后受害者每次启动 Office（Word）即加载 `btecache.dll`；当前进程必须是 `WINWORD.EXE`，且 `%ALLUSERSPROFILE%\svchost.dll` 已由释放器就位。
- 主机能把域名解析且 80 出站可用（google.com 联网探测），并能连到 C2 `191.101.31.6:80`。

## 利用步骤

1. 在受控环境用 Office 打开样本邮件中的 RTF → CVE-2015-1641 利用释放 `btecache.dll` 与 `svchost.dll`，并把 `btecache.dll` 路径写入 `HKCU\Software\Microsoft\Office test\Special\Perf`。
2. 启动 Word 触发加载 `btecache.dll`：`DllMain` 判 `WINWORD.EXE` → 创建互斥体 `ASLIiasiuqpssuqkl713h` → 拼 `%ALLUSERSPROFILE%\svchost.dll` → 拷贝自身到新内存并起线程 → `LoadLibraryA(svchost.dll)` → `GetProcAddress("begin")` → 调用。
3. `svchost.dll` 创建互斥体 `sSbydFdIob6NrhNTJcF89uDqE2`，起线程循环 `gethostbyname`（10 秒间隔）等联网。
4. 联网后 WinINet POST 到 google.com 的随机路径（如 `/8vIhu/k/5/yOkTd0/u.zip?d=…`），用响应状态（200 或 404）确认外网连通。
5. 向 `191.101.31.6` POST 自定义加密的收集包（OS 版本/位数、进程列表、卷序列号、Disk Enum 注册表值、`build=0x7caa0e19`、Inject 标志等）。
6. 解密 C2 返回数据并按 `[file]`（Execute/Delete）/`[settings]` 指令执行后续文件操作与配置；若标志位置位，把 C2 的 BASE64 写入 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Servers\Domain` 供后续复用。
7. 分析侧：按上述节点对照字符串/互斥体/注册表键/网络特征定位样本与阶段（静态 IDA 分析 + 调试器/C2 流量的核验点）。

## PoC

无 PoC（恶意样本静态分析）。关键 IOC/特征：

```text
btecache.dll   SHA-256 c2551c4e6521ac72982cb952503a2e6f016356e02ee31dea36c713141d4f3785
svchost.dll    SHA-256 69940a20ab9abb31a03fcefe6de92a16ed474bbdff3288498851afc12a834261
HKCU\Software\Microsoft\Office test\Special\Perf   (默认) = ...\btecache.dll
互斥体  ASLIiasiuqpssuqkl713h (btecache.dll) / sSbydFdIob6NrhNTJcF89uDqE2 (svchost.dll)
加载    %ALLUSERSPROFILE%\svchost.dll 导出 begin
C2      191.101.31.6:80  POST（Host: 191.101.31.6；Content-Length: 652）
回写键  HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Servers\Domain
特征常量 GetKernel32 哈希 0x4B1FFE8E；RC2 key bRS8yYQ0APq9xfzC；build=0x7caa0e19
指令    [file] Execute Delete [/file]  [settings] [/settings]（xor_dec 保存）
```

## 变体与关联

- **同组织二阶段**：[[code-analysis-reverse-windows-xagent-loader-modules-persistence]]（X-agent 模块化二阶段样本）、[[code-analysis-reverse-windows-xagent-c2-rc4-custom-base64-protocol]]（X-agent 的 RC4 + 自定义 base64 C2 协议）、[[code-analysis-reverse-windows-graphite-customui-40444-cab-cplapplet-loader]]（同组织 Graphite/APT28 相关样本）。
- **投递漏洞**：CVE-2015-1641 的 RTF 利用见 [[code-analysis-cve-2015-1641-word-displacedbycustomxml-type-confusion-rop]]；同篇还提到 Sedkit 水坑（Flash/IE 漏洞）。
- **变体**：原文称该家族有 Windows 与 OS X 版本、不同版本多种 C&C 连接方式并含反分析；C2 地址可换（写入 `Internet Settings\Servers\Domain` 后可复用）；`build` 字段为版本硬编码。
- **边界**：结论来自 IDA 截图与原文描述，自定义加密算法原文未展开，未运行动态验证（confidence=medium）。

## 检测与防御

- **检测**：
  - 注册表监控 `HKCU\Software\Microsoft\Office test\Special\Perf` 出现 DLL 路径；`WINWORD.EXE` 加载 `%ALLUSERSPROFILE%\svchost.dll` 或 `%APPDATA%\btecache.dll` 一类非 System32 的 DLL。
  - 进程/互斥体：`ASLIiasiuqpssuqkl713h`、`sSbydFdIob6NrhNTJcF89uDqE2`。
  - 网络：Word/svchost 进程发起对 google.com 的随机路径 POST（路径形如 `/<随机>/<随机>/<名>.zip|.xml?<参数>=<base64 样>`，状态码 404 也继续）；连接 `191.101.31.6:80`；Host 头与 UA 为伪装的 IE/.NET 组合。
  - 样本签名：`btecache.dll` / `svchost.dll` 的 SHA-256；GetKernel32 哈希常量 `0x4B1FFE8E`、RC2 密钥 `bRS8yYQ0APq9xfzC`。
- **防御**：
  - 及时打 CVE-2015-1641（Word/OLE 相关）补丁；邮件网关拦截/沙箱检测带 exploit 的 RTF 附件，警惕鱼叉邮件与漏洞包水坑站。
  - 监控/禁用 Office test 键：`Office test\Special\Perf` 非正常情况不应存在，可下发检测与清除；限制 Office 进程从用户可写目录加载 DLL。
  - 出站管控：封禁 C2 IP/域名；限制 Workstation 服务按需向外部 80 端口主动发起非业务连接；对 Office 进程异常网络行为告警。
  - 清除顺序：删除注册表键与释放文件、结束相关进程，再做主机取证。
