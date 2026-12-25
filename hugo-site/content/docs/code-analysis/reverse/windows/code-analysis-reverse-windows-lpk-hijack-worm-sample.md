---
id: code-analysis-reverse-windows-lpk-hijack-worm-sample
title: LPK 劫持蠕虫样本逆向：服务持久化 + IPC$ 弱口令横向 + 向 rar/zip 注入 lpk.dll + 三 C2 指令调度
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: lpk-hijack-worm-sample-reverse
tags:
- windows
- malware
- lpk
- dll-hijack
- worm
- persistence
- ipc
- rat
- c2
- reverse-engineering
- upx
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V892
  verified_at: '2026-11-17T06:41:41+08:00'
  notes: 已对照原文全文与44张图片逐张核对：图01 VT 48/56 与 SHA256/52.50KB 及标签（MicroFake.ba/Dinwod.R107037/Staser.apzjs/Nitol.b）；图02 进程树（3601.exe 隐藏 cmd、自拷贝、改代理）；图03 三域名；图04 流程图；图05-08 火绒剑注册表/进程(winrar/cmd)/文件/网络监控；图09 SysWOW64\hra33.dll；图10 UPX 3.96w 脱壳与 PEiD VC6；图11 PEID；图12 ADVAPI32 导入表；图13/20 WinMain 服务判断 Ghijkl Nopqrstu Wxy；图14 ADVAPI32 动态解析；图15 CopyFileA 到 C:\windows\xqjnjyg.exe；图16 sub_406C30(0x1A)+97 随机名；图17 CreateServiceA 参数 2 自启+ChangeServiceConfig2A 描述；图18/19 服务与 Description 注册表；图21 sub_40561A 释放 hra%u.dll、sub_4053A6/sub_4034E5、四线程（IPC 弱口令/sbcq.f3322.org/www.520123.xyz/www.520520520.org:9426）；图22 sub_40355B cmd del 自身+IDLE 优先级；图23 资源释放 hra%u.dll；图24 ImagePath 读取；图25 BeginUpdateResource/UpdateResource 服务名；图26 用户名/密码字典（与卡片一致）；图27 gethostbyname 网段与弱口令爆破；图28 \IP\admin$\g1fd.exe、C$\NewArean.exe、D$/E$\g1fd.exe、at +2 分钟；图29-41 线程指令：首字段>6 进 switch、0x10 GetTempPath+GetTickCount+URLDownloadToFileA+WinExec、0x12/0x6 mutex+%c%c%c%c%c%c.ccn.exe 下载更新+关服务删键自毁、0x14 iexplore、0x2/0x4 socket、0x3 GET %s HTTP/1.1 头与大量&混淆；图42-44
    hra33.dll DllEntryPoint fdwReason==1、exe 目录投放 lpk.dll(属性7)、rar/zip<0x32000000 时 sub_1000142B winrar x/a -r -ep1 注入 lpk.dll+RD /s /q。均与卡片一致。修正：0x10 原写『下载到 %TEMP%\<随机>.exe』，原文/图29/32 为 GetTempPath+GetTickCount 拼接路径、无 .exe 扩展名依据，已改为如实描述。无组件版本区间，未设 affected_versions 正确。dedup：与 winrar-cli exe 感染型蠕虫、Brambul SMB 蠕虫等为不同样本/机制，非重复；dup-scan 无本篇 pair。未验证点：未运行样本复现。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-lpk-hijack-worm-sample/
draft: false
kb_aliases:
- lpk劫持样本分析
- LPK 劫持蠕虫
- hra33.dll
- Ghijkl Nopqrstu Wxy 服务
- lpk.dll 压缩包注入
- IPC$ 弱口令蠕虫
---

## 一句话结论

一个 UPX 加壳、VC6 编写的 52.5KB Windows 蠕虫/RAT（VT 48/56 检出），首次运行创建名为 `Ghijkl Nopqrstu Wxy` 的自启动服务、把随机命名的子体拷贝到 `C:\Windows\`、加注册表后删除母体；子体释放并加载 `hra33.dll`，由 DLL 遍历磁盘在含 exe 的目录投放 `lpk.dll`、并把 `lpk.dll` 解压注入到 rar/zip 压缩包内实现 LPK 劫持传播；同时四线程并发——一线程用内置用户名/密码字典对局域网 `IPC$`/`admin$`/`C$`/`D$`/`E$` 共享弱口令爆破并用 `at` 计划任务拉起病毒，另三线程连接 `sbcq.f3322.org`、`www.520123.xyz`、`www.520520520.org:9426` 上报 CPU/内存/网卡/系统信息并接收指令（下载执行、更新自毁、弹 IE、socket 操作、HTTP GET 发包）。

## 原理

- **持久化**：`WinMain` → `WSAStartup` 后检查服务 `Ghijkl Nopqrstu Wxy` 是否存在；不存在则 `GetModuleFileNameA`/`GetWindowsDirectoryA` 判断是否在系统目录，用 `sub_406C30(0x1A)+97` 生成 6 位 a-z 随机名 + `.exe`，`CopyFileA` 到 `C:\Windows\<随机>.exe`；`OpenSCManagerA`/`CreateServiceA`（参数 2 = 开机自启）创建服务、`ChangeServiceConfig2A` 写描述，`StartServiceA` 启动，`RegSetValueExA` 在 `HKLM\SYSTEM\CurrentControlSet\Services\Ghijkl Nopqrstu Wxy\Description` 写描述，最后 `ShellExecuteA "cmd /c del <母体> > nul"` 删除自身并把优先级降为 IDLE。
- **二次运行与服务入口**：服务存在时打开互斥体 `Ghijkl Nopqrstu Wxy`（防多开），释放 PE 资源 `hra%u.dll`（即 hra33.dll）到 `System32`（32 位）/`SysWOW64`（64 位），用 `BeginUpdateResourceA`/`UpdateResourceA` 把服务名写入 DLL 资源；`LoadLibraryA("hra33.dll")` 加载后创建 4 个线程。
- **LPK 劫持传播**：hra33.dll 的 `DllEntryPoint` 在 `fdwReason==1` 时取模块路径、判断病毒文件存在，创建 `.TMP`/互斥体/事件后启动线程遍历文件：遇到 `.exe` 就在同目录 `CopyFileW` 一份 `lpk.dll`（并将属性设为隐藏/系统/只读 7）；遇到 `.rar`/`.zip`（大小 <0x32000000）先 `cmd /c v... lpk.dll | find /i "lpk.dll"` 检查包内是否已有，再调用 `sub_1000142B` 用 WinRAR 解压 → 添加 `lpk.dll` → `a -r -ep1` 重新压缩 → 删临时文件；最后用自身替换原 `lpk.dll`。Windows 加载器对 `lpk.dll` 等系统 DLL 存在当前目录优先加载的历史行为，用户运行被感染目录中的 exe 或解压带毒压缩包即被劫持执行。
- **弱口令横向**：线程 1 内置用户名列表（administrator/test/admin/guest/alex/home/love/xp/user/game/123/nn/root/movie/time/yeah/money/xpuser/hack/enter）与密码列表（password/111/123456/qwerty/test/abc123/memory/home/12345678/love/bbbbbb/xp 等），`gethostbyname` 取本机网段后逐 IP 尝试 IPC$ 连接；成功后 `CopyFileA` 把病毒投递到 `\\IP\admin$\g1fd.exe`、`\\IP\C$\NewArean.exe`、`D:\g1fd.exe`、`E:\g1fd.exe`，最后 `at \\IP HH:MM <exe>`（当前时间 +2 分钟）安排计划任务执行。
- **C2 与指令调度**：线程 2/3/4 分别连接 `sbcq.f3322.org`、`www.520123.xyz`、`www.520520520.org:9426`（第三个地址在样本中以字符串 `"1NTUHRYRExYRExYREx3c0eQJChcRFUM="` 混淆存储，分析时解密得到）。连接成功后 `sub_4060F0` 读取注册表 `~MHz`（CPU 型号）、`GetSystemInfo`、`GlobalMemoryStatusEx`（内存）、`GetAdaptersInfo`（网卡），把信息发往 C2 后循环接收指令（首字段 >6 进入 switch）：
  - `0x10`：`GetTempPathA` + `GetTickCount` 拼出临时路径，`URLDownloadToFileA` 下载到该文件（无固定扩展名），`WinExec` 执行（下载执行）。
  - `0x12`：打开/释放互斥体，随机生成 `.ccn.exe` 下载更新，成功后关闭服务、删注册表服务键、删旧文件，`WinExec` 新文件并 `ExitProcess`（更新自毁）。
  - `0x14`：`ShellExecuteA` 打开 `iexplore.exe`（弹窗/推广）。
  - `0x6`：与 0x12 相同的更新逻辑。
  - `0x2`/`0x4`：初始化 socket；`0x3`：`sub_403280` 发包函数，伪造 `GET %s HTTP/1.1` 请求头（`Accept: image/gif,...`、`User-Agent: Mozilla/4.0 (compatible; MSIE ...)`、`Host`、`Connection: Keep-Alive`），并用大量 `&` 字符混淆 URL/参数。
- **样本识别**：UPX 3.96 加壳（`upx -d` 脱壳后 PEID 识别 Microsoft Visual C++ 6.0）；VT 48/56 报毒，标签含 `Trojan/Win32.MicroFake.ba`、`Dropper/Win32.Dinwod.R107037`、`TR/Staser.apzjs`、`Trojan.Win32.Nitol.b`。

## 触发条件

- 用户运行样本（邮件/下载/共享目录中的 exe）并具备管理员权限（创建服务、写 `C:\Windows`、注册表）。
- 首次运行落地服务与子体后自删除；此后随系统启动。
- 局域网内其他主机开启 IPC$/admin$ 共享且存在内置字典匹配的弱口令，且 `at` 计划任务服务可用。
- 受害者访问/运行被感染目录中的 exe 或解压被注入 lpk.dll 的压缩包。
- C2 域名可达（可出网），才能接收指令。

## 利用步骤

1. 查壳与脱壳：PEID 识别 UPX，`upx -d 3601.exe` 脱壳后再看导入表（ADVAPI32 的服务/注册表 API、WS2_32、SHELL32）。
2. 动态行为：火绒剑观察服务创建、`C:\Windows\<随机>.exe` 落地、cmd 进程、网络连接。
3. 静态分析：IDA 进入 WinMain 分析 `sub_405A52`（服务存在判断）、`sub_405B6E`（随机名+CopyFile+CreateService+注册表）、`sub_40355B`（cmd 删除自身）；二次运行分析 `sub_40561A`、`sub_4053A6`（释放资源 hra33.dll 与 UpdateResource）、4 个线程与指令 switch。
4. 分析 hra33.dll：DllMain → 遍历文件 → `lpk.dll` 投放与压缩包注入（`sub_1000142B` 的 WinRAR 命令）。
5. 提取 IoC 与字符串解密（如 `1NTUHRYRExYRExYREx3c0eQJChcRFUM=` → `www.520520520.org:9426`）。
6. 手工查杀：结束进程、删除服务 `Ghijkl Nopqrstu Wxy` 与注册表键、删除服务对应随机名 exe、删除 `C:\Windows\System32\hra33.dll`、删除各目录与压缩包内的 `lpk.dll`。

## PoC

```text
样本 IOC：
MD5    304bbe0e401d84edf63b68588335ceb6
SHA-1  8389fb0466449755c9c33716ef6f9c3e0f4e19c8
SHA-256 1f3e836b4677a6df2c2d34d3c6413df2c5e448b5bc1d5702f2a96a7f6ca0d7fb
大小 53760 bytes（52.50 KB）
服务名 Ghijkl Nopqrstu Wxy；母体落地 C:\Windows\<随机6字母>.exe；DLL hra33.dll / lpk.dll
C2: sbcq.f3322.org、www.520123.xyz、www.520520520.org:9426
```

```text
hra33.dll 压缩包注入命令（对应原文 sub_1000142B）：
cmd /c v... lpk.dll | find /i "lpk.dll"     # 检查包内是否已有
<winrar> x ...                               # 解压
<winrar> a -r -ep1 <包> <目录>\lpk.dll       # 重新打包并加入 lpk.dll
cmd /c RD /s /q <临时目录>                    # 删除临时文件
```

```text
弱口令传播命令（示意）：
CopyFileA 自身 -> \\<IP>\admin$\g1fd.exe
CopyFileA 自身 -> \\<IP>\C$\NewArean.exe / D$\g1fd.exe / E$\g1fd.exe
at \\<IP> <HH>:<MM+2> <exe>
```

## 变体与关联

- LPK 劫持属于 DLL 搜索顺序/当前目录优先加载类问题；同类样本常把 `lpk.dll` 改名伪装为 `ws2_32.dll`、`version.dll` 等。相关 DLL 侧加载/劫持逆向见 [[code-analysis-reverse-windows-silverfox-cef-helper-dll-sideload-inflation]]、[[code-analysis-reverse-windows-signed-exe-runtime-download-tampered-dll-export-hijack]]。
- 同一家族的持久化/横向手法（服务自启、at 计划任务、admin$ 共享拷贝）可与 [[pentest-persistence]] 目录内服务/计划任务卡对照。
- 样本整体分析流程（查壳-动态-IDA）可参考 [[code-analysis-reverse-windows-pe-static-triage-imports-strings-behavior]]。

## 检测与防御

- 检测：服务名 `Ghijkl Nopqrstu Wxy` 及注册表 `SYSTEM\CurrentControlSet\Services\Ghijkl Nopqrstu Wxy`；`C:\Windows` 下随机 6 字母 exe；`System32/SysWOW64\hra33.dll`；大量目录与压缩包内新增 `lpk.dll`；`cmd /c del` 自身删除行为；对 445 的批量 IPC$ 登录与 `at \\host` 调用；C2 域名 DNS 请求与异常 HTTP GET。
- 检测（主机）：文件完整性监控 exe 同目录 lpk.dll、压缩包内 lpk.dll；服务创建审计（事件 7045）；注册表服务键监控；EDR 拦截 `CopyFile` 到 `C:\Windows` + `CreateService` + `cmd del` 组合。
- 防御：禁止弱口令/空口令共享，禁用不必要的 IPC$/admin$ 与 at 计划任务；限制普通用户创建服务；开启 Windows 更新（LPK 加载相关问题在安全 DLL 搜索模式/补丁后缓解）；邮件与下载管控；最小权限运行。
- 响应：按查杀步骤清理服务/注册表/文件/压缩包，排查局域网内已被弱口令横向的主机，轮换口令。
