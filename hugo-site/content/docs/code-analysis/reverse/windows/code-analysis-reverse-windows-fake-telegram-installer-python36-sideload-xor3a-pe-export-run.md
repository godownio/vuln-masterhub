---
id: code-analysis-reverse-windows-fake-telegram-installer-python36-sideload-xor3a-pe-export-run
title: 仿冒 Telegram 安装包的双阶段白加黑加载链：python36.dll 伪装 Python 运行库，RWX 内存异或 0x3A 解内嵌 PE 调导出 run，再落盘 lum_sdk32.dll.dat shellcode 拉起 UPX 载荷服务持久化
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: fake-installer-python36-sideload-xor-embedded-pe-export-run-two-stage-service
tags:
- windows
- dll-sideload
- fake-installer
- xor
- embedded-pe
- in-memory-execution
- anti-debug
- anti-vm
- service-persistence
- malware-analysis
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1151
  verified_at: '2026-12-13T11:48:38+08:00'
  notes: 已对照原文全文与 34 张图片逐张核对；双阶段白加黑、反调试反虚拟机门控、RWX 异或 0x3A 解内嵌 PE、导出 run@0x10003C60、netsh 断网、二阶段 brd_sdk_* 伪 SDK 与 UPX 载荷、svchost 服务参数均与截图一致；验证时按图 24 与 IDA 标题将投放文件名 illuminati.exe 更正为 luminati.exe；样本分析未实际运行，confidence 保持 medium 合理
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-fake-telegram-installer-python36-sideload-xor3a-pe-export-run/
draft: false
kb_aliases:
- 仿冒 Telegram 中文版安装包
- python36.dll 白加黑
- Py_Main 导出侧加载
- 异或 0x3A 内嵌 PE
- 导出函数 run 内存执行
- lum_sdk32.dll 伪广告 SDK
- 双阶段 DLL 侧加载
- svchost -k netsvcsvcs 服务持久化
---

## 一句话结论

仿冒 Telegram 中文版的安装包在安装脚本 `[Run]` 中启动安装目录下的 `loFsoirtplugLaer.exe`，宿主静态导入同目录的恶意 `python36.dll`（伪装 Python 3.6 运行库、导出 Py_Main 等、带无效第三方签名），形成白加黑：该 DLL 先做反调试/反虚拟机门控，再把内嵌的异或 0x3A 加密 PE 解密到 RWX 内存并调用导出函数 `run` 执行；`run` 在管理员检查后用 `netsh` 逐一禁用全部网络接口（断网窗口），向 `C:\Windows\Temp` 与 `C:\` 落盘 `luminati.exe`、`lum_sdk32.dll`、`lum_sdk32.dll.dat` 后恢复网卡；二阶段由 `luminati.exe` 侧加载伪装成广告 SDK 的 `lum_sdk32.dll`，读取 `.dat` 中的 shellcode 执行，最终拉起 UPX 加壳载荷，以 `svchost.exe -k netsvcsvcs` 服务参数完成持久化。

## 原理

- **白加黑为什么成立**：数字签名只保护被签名的 PE 文件自身，宿主 EXE 运行时按同目录优先加载依赖 DLL。攻击者保留外观正常的宿主程序 `loFsoirtplugLaer.exe`（96KB），把恶意模块命名为宿主本来就会加载的 `python36.dll`（约 1,007KB）放到同一安装目录，进程/模块层面看到的是“正常程序加载 Python 运行库”。
- **伪装 Python 运行库**：`python36.dll` 是 CPython 3.6 的真实运行库名，`Py_Main` 是其标准导出；宿主的导入表直接引用 `python36.dll!Py_Main`。恶意 DLL 复刻了这一导出面（另外导出 N1、N2… 一组函数，入口地址 0x000B0D10 附近），使文件列表、导入表与模块名都像正常的 Python 程序。
- **签名伪装**：恶意 DLL 附带第三方公司（深圳市某软件公司）的代码签名，但签名无效且证书已过期（签发 2023-02-16 至 2024-02-17），只对“看有无签名”的粗检有迷惑作用；二阶段的 `lum_sdk32.dll` 同样带另一家（广西某网络科技公司）的无效签名。
- **反分析门控**：DLL 入口先调用 `IsDebuggerPresent`、检查 PEB 标志（NtGlobalFlag 位）、`NtQueryInformationProcess(ProcessDebugPort)` 查调试端口，并用 `GlobalMemoryStatusEx` 物理内存阈值（小于 0x80000000 即 2GB 视为虚拟机）与 `cpuid` 指令做环境检查，命中异常则退出，避免分析环境中暴露后续行为。
- **内嵌 PE 解密执行**：DLL 数据区携带异或 0x3A 加密的完整 PE；运行时用 `NtAllocateVirtualMemory`（保护值 0x40 = PAGE_EXECUTE_READWRITE）分配内存，把密文拷贝进去就地按字节 `xor 0x3A`，解密后内存中出现 `MZ`/`PE` 头（截图中可见 DOS 头与节表），再按导出名找到 `run`（导出表地址 0x10003C60）直接调用。单字节异或足以抹掉静态可见的 MZ 特征且实现极简，是这类加载器的常用最低成本混淆。
- **run 的提权与断网**：`run` 先 `IsUserAnAdmin`，非管理员时 `GetModuleFileNameW` 取自身路径、`Sleep` 后重新拉起自身并退出（尝试以管理员身份重跑）；随后 `GetAdaptersAddresses` 枚举全部网卡，逐个执行 `cmd /c netsh interface set interface "<名称>" admin=disable` 断开网络（目的推断为在落盘窗口规避依赖联网的云端查杀/在线鉴定与上报，见关联卡），完成文件投放后再以 `admin=enable` 恢复。
- **对抗安全软件**：`run` 中还用 `CreateFileW` 打开设备并 `DeviceIoControl`（IOCTL 0x90018/0x9001C）与驱动通信，配合遍历火绒、360 等安全软件进程，通过驱动下发指令对抗安全软件（原文叙述较略，驱动文件身份未给出）。
- **二阶段白加黑与 shellcode**：投放的 `luminati.exe`（200KB）侧加载 `lum_sdk32.dll`（344KB，导出 `brd_sdk_*` 一组酷似广告 SDK 的接口并带无效签名），后者读取同目录的 `lum_sdk32.dll.dat`（30KB，文件开头即 `55 8B EC` 的 shellcode 而非 PE），分配内存后执行；shellcode 解析导入后调用 `CreateProcessA` 等拉起 UPX 加壳的最终载荷（PE32、基址 0x10000000、UPX 3.95、时间戳 2022-07-14）。
- **服务持久化**：最终载荷解析命令行参数：`Install`、`Puppet`、`-svc`、`-Auto` 分别走安装/傀儡/服务/自动分支，服务形态以 `svchost.exe -k netsvcsvcs` 的命令行注册，实现重启后持续运行，后续对受害者进行远控窃密。
- **边界**：完整行为需要管理员权限（断网、服务安装）；无权限时先尝试提权重启。逐阶段文件落地与网络恢复都留下了可检测的痕迹。

## 触发条件

- 用户从非官方渠道下载并运行仿冒安装包（Inno 类安装脚本，属性页伪装成 Telegram Setup、98.7MB）。
- Windows 系统，默认安装到 `C:\Program Files (x86)\Telegram\`，安装脚本 `[Run]` 以 nowait 拉起宿主 EXE。
- 宿主与恶意 DLL 同目录；具备管理员权限时完整执行断网、落盘与服务安装，否则先尝试提权重启。
- 分析场景：可对样本做静态/动态分析，切勿在生产环境运行。

## 利用步骤

（样本分析的链还原）

1. 安装脚本把 `loFsoirtplugLaer.exe`、`python36.dll`、`Telegram.exe`、`unins000.*` 等复制到安装目录，`[Run]` 启动宿主，同时启动 `Telegram.exe` 保持“正常应用”的假象。
2. 宿主导入 `python36.dll!Py_Main`，恶意 DLL 加载并执行入口。
3. DLL 入口做反调试（IsDebuggerPresent、PEB 标志、DebugPort）与反虚拟机（内存 <2GB、CPUID）门控。
4. `NtAllocateVirtualMemory` 分配 RWX，拷贝内嵌密文并 `xor 0x3A` 解密出 PE，调用导出 `run`。
5. `run` 检查管理员权限，非管理员则重拉自身；然后枚举网卡并 `netsh ... admin=disable` 断网。
6. 在 `C:\Windows\Temp` 生成三个数字文件名（200KB/344KB/30KB），复制/改写为 `luminati.exe`、`lum_sdk32.dll`、`lum_sdk32.dll.dat`（含 `C:\lum_sdk32.dll`），并通过 CreateFileW 向系统目录写文件。
7. 恢复全部网卡（`admin=enable`）后退出首阶段。
8. `luminati.exe` 侧加载 `lum_sdk32.dll`；DLL 读取同目录 `.dat`，把 shellcode 读入内存执行。
9. shellcode 经 `CreateProcessA` 拉起 UPX 载荷；载荷按参数分支，以 `svchost.exe -k netsvcsvcs` 服务持久化并进入远控窃密阶段。

## PoC

无 PoC（文章为样本分析，未提供可执行载荷）。可复核的关键特征：

```text
宿主/模块：C:\Program Files (x86)\Telegram\loFsoirtplugLaer.exe 导入 python36.dll!Py_Main
恶意 DLL：python36.dll 导出 Py_Main(序号 993) 与 N1/N2... 组；签名"此数字签名无效"
解密：内嵌 PE 逐字节 xor 0x3A；NtAllocateVirtualMemory 保护 0x40(RWX)；调用导出 run @0x10003C60
断网：cmd /c netsh interface set interface "<name>" admin=disable → 落盘 → admin=enable
驱动 IOCTL：DeviceIoControl 0x90018 / 0x9001C（与其通信对抗安全软件）
二阶段：luminati.exe + lum_sdk32.dll（导出 brd_sdk_*，伪广告 SDK 签名）+ lum_sdk32.dll.dat（shellcode 55 8B EC）
最终载荷：UPX 3.95 加壳 PE32，基址 0x10000000，时间戳 2022-07-14
服务：svchost.exe -k netsvcsvcs，参数 Install/Puppet/-svc/-Auto
IOC：SHA256 669db5bbaf621c8db4bda2973be525b8f2b61fe3345a7f80782dba3477361151、
     5aec74894fcaadba8e9aecff2358542d258238ad02c151fc1fcf89493e63ce10；IP 27.124.43.22
```

## 变体与关联

- 同类“伪 Python 运行库”侧加载：`pentest-c2-python24-dll-pymain-scheduled-task-sqmdat-loader`（python24.dll + Py_Main + sqm.dat 计划任务链），本卡是 python36.dll + 安装脚本 + 异或内嵌 PE 另一种组合，触发条件与载荷形式不同。
- 签名安装包侧加载：`code-analysis-reverse-windows-3cx-signed-installer-ffmpeg-dll-sideload-rc4-memory-dll`（3CX ffmpeg.dll + RC4 + FEEDFACE），与本卡同为白加黑 + 加密内嵌 PE，但宿主/解密/导出调用方式不同。
- 内嵌 PE 内存加载：`code-analysis-reverse-windows-lz4-embedded-pe-rwx-memory-loader`、`code-analysis-reverse-windows-darkgate-marker-xor-keyindex-manual-pe-loader` 等同类手法的不同实现。
- 断网窗口投放：见本批 `code-analysis-reverse-windows-netsh-disable-nic-window-drop-evade-cloud-av`。
- 反调试/反虚拟机组合：`code-analysis-reverse-anti-debug-memory-temp-file-time-seeded-vm-checks`、`code-analysis-reverse-anti-debug-sandbox-environment-checks` 覆盖同类检查项。
- 服务持久化：`code-analysis-reverse-windows-festi-dropper-driver-service-selfdelete` 等。

## 检测与防御

- 文件与安装：非官方来源的“Telegram 中文版”安装包；安装目录同时出现 `python36.dll` 与陌生宿主 EXE，且 `python36.dll` 不在 Python 安装目录、签名无效或已过期。
- 进程/模块：非 Python 进程加载 `python36.dll` 并导入 `Py_Main`；模块随后分配 RWX 内存、出现 `MZ` 头并调用无文件背书的导出 `run`。
- 行为：`netsh interface set interface ... admin=disable` 与随后的 `admin=enable` 成对出现，且父进程为非常规程序；`C:\Windows\Temp` 出现数字文件名的大文件并被复制到 `C:\`；`luminati.exe`/`lum_sdk32.dll`/`lum_sdk32.dll.dat` 组合；`svchost.exe -k netsvcsvcs` 的异常服务注册。
- 防御：只从官方渠道安装软件；启用 EDR 对 DLL 侧加载、RWX + 自行解密 PE、导出函数直接调用、netsh 断网、异常服务创建的检测；应用白名单与签名校验（含吊销/过期检查）；限制普通用户修改网络接口与服务注册的权限。
- IOC：上列 SHA256 与 IP 27.124.43.22 可做回溯排查（时效性有限）。
