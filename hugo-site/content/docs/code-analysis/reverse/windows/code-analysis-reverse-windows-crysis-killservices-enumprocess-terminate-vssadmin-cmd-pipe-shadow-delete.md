---
id: code-analysis-reverse-windows-crysis-killservices-enumprocess-terminate-vssadmin-cmd-pipe-shadow-delete
title: CrySiS 变种对抗清理：EnumService+StopService 停 Windows Update/Security Center/WMI 等服务，CreateToolhelp32Snapshot 按名单杀 outlook/postgres/mysqld/sqlserver 进程，CreatePipe+CreateProcessW 向 cmd.exe 标准输入写 "mode con cp select=1251 + vssadmin delete shadows /all /quiet + exit" 删卷影
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: crysis-stop-services-terminate-processes-vssadmin-cmd-stdin-pipe-shadow-delete
tags:
- windows
- ransomware
- malware-analysis
- crysis
- anti-forensics
- shadow-copy
- vssadmin
- service-stop
- process-termination
- createpipe
- cmd-stdin
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1471
  verified_at: '2026-12-21T13:36:49+08:00'
  notes: 已对照原文及图 11/14 核对：EnumServiceAndStop 中 EnumServiceFunc 加 lStrCmpService 加 StopService（每项 44 字节 0x2C）、CreateToolhelp32Snapshot 按名单杀进程、CreatePipe/CreateProcessW 向 cmd.exe 标准输入写 mode con cp select=1251、vssadmin delete shadows /all /quiet、exit（栈上 comspec 与 C:\Windows\system32\cmd.exe 截图），与原文一致；未本机复跑；frontmatter 无 sources/source_url。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-crysis-killservices-enumprocess-terminate-vssadmin-cmd-pipe-shadow-delete/
draft: false
kb_aliases:
- CrySiS 对抗清理
- vssadmin delete shadows /all /quiet
- cmd.exe 管道写命令删卷影
- mode con cp select=1251
- 停服务杀进程名单
- 勒索加密前清理
- CreatePipe CreateProcessW 写 stdin
---

## 一句话结论

CrySiS 变种在加密前按名单停服务、杀进程——`EnumServiceFunc` + `lStrCmpService` 匹配后 `StopService`（Windows Update/wuauserv、Security Center/wscsvc、Windows Management Instrumentation/Winmgmt、Diagnostic Service Host/WdiServiceHost、VMWare Tools 等），`CreateToolhelp32Snapshot(2,0)` + `Process32First/Next` 匹配后终止（outlook、postgres、mysqld-nt、mysqld、sqlserver、1c8.exe、1cv77.exe 等）——再用两次 `CreatePipe` + `CreateProcessW(%comspec%)` 把 `mode con cp select=1251` / `vssadmin delete shadows /all /quiet` / `exit` 写进 cmd.exe 的标准输入，删光卷影副本使系统还原失效；加密前后各执行一次。

## 原理

- **停服务**（图 10，`EnumServiceAndStop`）：`EnumServiceFunc(0, &v3)` 枚举服务数组（每项 0x2C 字节），对每个服务名 `lStrCmpService(a1, name) > -1` 命中即 `StopService(handle)`；原文列出的目标：Windows Driver Foundation / User mode Driver Framework（wudfsvc）、Windows Update（wuauserv）、Security Center（wscsvc）、Windows Management Instrumentation（Winmgmt）、Diagnostic Service Host（WdiServiceHost）、VMWare Tools（VMTools.Desktop）、Window Manager Session Manager 等。
- **杀进程**（图 13/15，`EnumProcessAndTerminate`）：`CreateToolhelp32Snapshot(2, 0)` → `Process32FirstFunc/Process32NextFunc` 遍历 → `lStrCmpService(a1, v5) > -1` → `sub_407F90`（终止进程）→ `CloseHandle`。名单在内存中解密（图 13 字符串）：`1c8.exe;1cv77.exe;outlook.exe;postgres.exe;mysqld-nt.exe;mysqld.exe;sqlserver.exe;…`——集中为数据库与邮件客户端，防止文件被占用无法加密。
- **删卷影（cmd stdin 管道）**（图 11/12/14/15）：
  1. `CreatePipeFunc` 建两组管道，`SetHandleInformationFunc(h, 1, 0)` 让子进程继承读端；
  2. `CreateProcessW(v17, 0, 0, 0, 1 /*bInheritHandles*/, 0, 0, 0, &v11, &v18)` 启动 `%comspec%`（栈上明文 `C:\Windows\system32\cmd.exe`，另有 `%comspec%`）；
  3. `WriteFileFunc(v9, v10, lstrlenW(v10), v0, …)` 把命令脚本写进子进程 stdin。
  写入内容（OllyDbg 栈/栈参数截图）：

  ```text
  mode con cp select=1251
  vssadmin delete shadows /all /quiet

  exit
  ```
  实测进程树（Process Explorer，图 15）：`cmd.exe(2676)` → `vssadmin.exe(4000)`，命令行 `vssadmin delete shadows /all /quiet`。
- **为什么用 stdin 管道**：把多行脚本原样喂给 cmd，避免命令行引号/转义问题；先 `mode con cp select=1251` 切代码页，避免非西里尔/非英文代码页下命令串被 cmd 误解析。
- **调用时机**（图 37 主流程）：`StopServiceAndTerminateProcess(); CopyFileAndSetAutoRun(); DeleteShadows(); … CryptWNetResource; CryptDriverFiles; … DeleteShadows();` —— 加密前后各删一次卷影（中途若生成新还原点也被清掉）。

## 触发条件

- 样本以管理员权限运行（StopService 与 vssadmin 删卷影需高权限）。
- 目标机器存在匹配名单的服务/进程（命中才停/杀）。
- 系统存在卷影副本/系统保护（没有卷影时 vssadmin 也会正常返回）。

## 利用步骤

1. 枚举服务，按名单 `StopService`（wuauserv、wscsvc、Winmgmt、WdiServiceHost、wudfsvc、VMTools.Desktop 等）。
2. `CreateToolhelp32Snapshot(2,0)` 遍历进程，按名单终止（outlook.exe、postgres.exe、mysqld*.exe、sqlserver.exe、1c8.exe、1cv77.exe 等）。
3. `CreatePipe` ×2 → `CreateProcessW("%comspec%")` → `WriteFile` 写 `mode con cp select=1251` + `vssadmin delete shadows /all /quiet` + `exit` 到 stdin → 等子进程退出 → `CloseHandle`。
4. 加密本地盘与网络共享。
5. 加密后再次执行 `DeleteShadows()`。

## PoC

无 PoC（样本行为分析）。等价的手工复现内容（效果与样本写入 cmd stdin 的脚本相同）：

```bat
mode con cp select=1251
vssadmin delete shadows /all /quiet
exit
```

（`vssadmin list shadows` 可用于确认卷影已被清空。）

## 变体与关联

- 同一样本其他环节：持久化与勒索页 [[code-analysis-reverse-windows-crysis-mutex-selfcopy-run-startup-info-hta-mshta-rundll32-persistence]]；加密方案 [[code-analysis-reverse-windows-crysis-184-byte-key-block-2xu2rv-trailer-id-java-file-encryption]]；API 名动态解析 [[code-analysis-reverse-windows-crysis-decryptfuncaddress-loadlibrarya-getprocaddress-api-name-table]]。
- 库内同类删卷影实现：GandCrab 4.3 `ShellExecuteW` 调 wmic [[code-analysis-reverse-windows-gandcrab43-kill-list-mutex-wmic-shadow-avdriver-ioctl]]；Ryuk 的 taskkill/vssadmin 批处理 [[code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos]]；Snake4444 临时 BAT [[code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics]]。
- 变体：`vssadmin delete shadows /all /quiet` 可换成 `wmic shadowcopy delete`、PowerShell `Get-WmiObject Win32_ShadowCopy | Remove-WmiObject` 或 `vssadmin resize shadowstorage`。

## 检测与防御

- 检测：`cmd.exe → vssadmin.exe` 父子进程与 `delete shadows` 命令行；`mode con cp select=` 后紧跟 vssadmin 的命令写入；短时间内大量 StopService / TerminateProcess（尤其对数据库、邮件、更新服务）。
- 防御：对 vssadmin 等工具做应用控制（AppLocker/WDAC 限制仅管理员可用）；启用离线/异地备份（卷影只是本机快照，不能作为唯一恢复手段）；EDR 监控批量服务停止、进程终止与卷影删除；Windows 事件日志 4688/4689/1102 与 Sysmon 进程创建。
