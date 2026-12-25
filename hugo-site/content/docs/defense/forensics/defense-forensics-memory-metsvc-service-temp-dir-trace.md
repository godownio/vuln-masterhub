---
id: defense-forensics-memory-metsvc-service-temp-dir-trace
title: 内存取证识别 Meterpreter metsvc 服务持久化：svcscan 见服务名 metsvc、Binary Path 在用户 Temp 随机目录且带 service 参数、Display Name 显示为 Windows Biometric Service
type: scenario
domain: defense
path: defense/forensics
technique: memory-metsvc-service-persistence-trace
tags:
- forensics
- memory
- volatility
- metsvc
- meterpreter
- persistence
- service
- svcscan
- dlllist
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:43:44+08:00'
  notes: 已对照原文全文与关键图（21 svcscan 输出）核对：Service Name metsvc、Binary Path 位于用户 Temp 随机目录且带 service 参数、Display Name 为 Windows Biometric Service、metsvc.exe pid 1656、dlldump 主模块 DllBase is paged、module.1656.3d626d28.77c90000.dll 送检 Yandex 1/66 均与原文一致；主机名/用户名/随机目录名等真实 IOC 已匿名化为占位符；dedup 候选非同链。未本地复跑。
url: /docs/defense/forensics/defense-forensics-memory-metsvc-service-temp-dir-trace/
draft: false
kb_aliases:
- metsvc 服务 痕迹
- Meterpreter metsvc 持久化
- Windows Biometric Service 伪装
- Temp metsvc.exe service
- svcscan metsvc
- metsvc.exe 内存取证
---

## 一句话结论

Meterpreter 的 metsvc 持久化会注册一个名为 `metsvc` 的服务：二进制是用户 Temp 随机目录下的 `metsvc.exe`，由服务管理器以 `"...\metsvc.exe" service` 拉起，显示名可显示为系统内置服务名（原文为 `Windows Biometric Service`）。内存镜像中用 `svcscan` 看服务名/Binary Path/Display Name、`pslist | grep met` 或 `psxview` 看 `metsvc.exe` 进程（原文 pid 1656）、`dlllist -p 1656` 看命令行与模块、`dlldump` 导出模块送检，即可确认该持久化。

## 原理

- **metsvc 是什么**：Metasploit Meterpreter 的服务型持久化组件——把 metsvc.exe 放到目标机并注册为 Windows 服务，服务启动时 `metsvc.exe service` 重新拉起 Meterpreter 监听。
- **内存中的服务痕迹**：Windows 服务记录（services 数据库/服务结构）在内存里可被 Volatility `svcscan` 解析。原文 `svcscan | grep met` 输出：`Service Name: metsvc`；`Binary Path: "C:\Users\<user>\AppData\Local\Temp\<随机>\metsvc.exe" service`；`Display Name: Windows Biometric Service`。显示名与系统内置的生物识别服务同名，但二进制路径却在用户 Temp 随机目录、还带 `service` 参数——名称与路径不符即为伪装信号。
- **进程与模块**：`pslist | grep met` / `psxview` 能看到 `metsvc.exe`（原文 pid 1656，两次快照记录）；`dlllist -p 1656` 给出完整命令行（Temp 路径 + `service` 参数）和加载模块（自身 + ntdll/kernel32/KERNELBASE/WS2_32/msvcrt/RPCRT4/WINSTA/ADVAPI32/sechost 等）。
- **模块导出送检**：`dlldump -p 1656 -D dump` 时主模块报 `Error: DllBase is paged`（PE 头所在页被换出），其余模块导出为 `module.1656.<hash>.<Base>.dll`；原文把 `module.1656.3d626d28.77c90000.dll` 送 VirusTotal，Yandex 报 `Trojan.Spybot!1EZau1tAxdQ`（1/66）。注意 dump 出的系统 DLL 送多引擎常出现单引擎误报，需结合来源进程与行为判断。
- **同镜像旁的佐证**：被注入的 svchost.exe（pid 620）`handles -t file` 里可见指向 `\Device\HarddiskVolume1\Windows\Temp\<随机名>` 的文件句柄；`malfind -p 620` 见 `PAGE_EXECUTE_READWRITE` 注入区；`netscan` 有指向外部的 ESTABLISHED 连接。

## 触发条件

- 目标 Windows 主机被 Meterpreter 的 metsvc 方式持久化（服务已注册）；
- 拿到内存镜像（DumpIt 等制作）且 profile/符号匹配；
- 攻击方未清理该服务/文件，或内存中仍保留服务记录。

## 利用步骤

1. `python vol.py -f <image> --profile=<profile> svcscan | grep -i met`：看 `Service Name: metsvc`、Binary Path（用户 Temp 随机目录 + `service`）、Display Name（原文 `Windows Biometric Service`）。
2. `pslist | grep -i met` 与 `psxview`：找 `metsvc.exe` 进程（原文 pid 1656）。
3. `dlllist -p 1656`：看 Command line 与模块；`dlldump -p 1656 -D dump` 导出模块（主模块可能报 DllBase is paged）。
4. 导出的模块或进程内存送 VirusTotal / strings 分析（原文 Yandex 报 Trojan.Spybot，单引擎谨慎采信）。
5. 交叉验证：`malfind` 找被注入进程、`netscan` 看外联、`handles` 看 Temp 文件句柄；内存中的路径用于磁盘侧清理（删服务、删 Temp 文件）。

## PoC

```bash
python vol.py -f image.raw --profile=Win7SP1x86 svcscan | grep -i met
# Service Name: metsvc
# Binary Path: "C:\Users\<user>\AppData\Local\Temp\<random>\metsvc.exe" service
# Display Name: Windows Biometric Service

python vol.py -f image.raw --profile=Win7SP1x86 pslist | grep -i met      # metsvc.exe pid 1656
python vol.py -f image.raw --profile=Win7SP1x86 dlllist -p 1656
python vol.py -f image.raw --profile=Win7SP1x86 dlldump -p 1656 -D dump
# 主模块: Error: DllBase is paged ；其余: module.1656.<hash>.<Base>.dll
```

## 变体与关联

- 关联：[[defense-detection-memory-yara-meterpreter-metsrv-reflectiveloader-stdapi]]（同镜像的另一手法：yarascan + YARA 规则直接命中 Meterpreter 的 metsrv.dll/ReflectiveLoader/stdapi_ 特征）。
- 关联：[[defense-forensics-memory-netscan-malfind-dump-injected-process]]（netscan→malfind→dump 的注入进程定位）、[[defense-forensics-volatility2-cmdline-hashdump-netscan-triage]]（Volatility2 内存排查组合）。
- 关联：[[defense-incident-response-windows-persistence-triage-run-schtask-service]]（Run 键/计划任务/服务三面排查）。
- 变体：Meterpreter 持久化也可走 Run 键、计划任务、WMI 等；服务名/显示名/路径可被攻击者改；服务被删后内存仍可能残留记录或进程。
- 边界：镜像未包含服务数据库页、服务已卸载且进程退出时 svcscan/pslist 看不到，需转查磁盘注册表与服务配置。

## 检测与防御

- 检测：服务二进制路径位于用户 Temp/AppData 等可写目录且带 `service` 等参数；显示名与系统服务重名但路径不符；服务安装事件（7045）与 Temp 目录可执行文件创建。
- 防御：最小权限、限制服务创建、EDR 监控 Temp 可执行文件与外联；应急时先取内存镜像再停服务、删文件。
- 取证注意：dump 出的系统 DLL 在多引擎上常被单个引擎误报，需结合来源进程与行为判断；`dlldump` 主模块 DllBase is paged 时可改用 `memdump`/`procdump`。
