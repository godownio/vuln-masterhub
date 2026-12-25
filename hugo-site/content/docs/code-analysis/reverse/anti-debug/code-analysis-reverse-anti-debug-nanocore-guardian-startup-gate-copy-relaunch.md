---
id: code-analysis-reverse-anti-debug-nanocore-guardian-startup-gate-copy-relaunch
title: NanoCore 守护进程启动门禁：Mutex 单实例 + 轮询等待 Avast snxhk.dll 卸载 + 自身路径校验失败即复制到 ScreenToGif 目录重启
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: nanocore-guardian-startup-gate-self-copy
tags:
- windows
- dotnet
- anti-analysis
- anti-av
- self-copy
- evasion
- nanocore
- malware-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1370
  verified_at: '2026-12-18T17:39:48+08:00'
  notes: 已对照原文及 10 张图核对：Mutex 单实例、GetModuleHandle("snxhk.dll")+Sleep(500) 轮询等 Avast 卸载、%AppData%\Microsoft\Windows\ScreenToGif\netprotocol.exe 路径门禁、写 MyDocuments\man.log 后 File.Move 自我迁移、ProcessStartInfo WindowStyle=Hidden 启动并 ProjectData.EndApp()、taskkill 无法结束 PID 3428、HKCU Run DHCP Manager、Logs 下 KB_*.dat 键盘记录均一致；边界已按图 06 截图修正为 Environ("USERPROFILE") 拼接 Appu 替换串再拼 Microsoft\Windows\ScreenToGif\netprotocol.exe（结果即 %AppData%\Roaming 下该路径）；未设 affected_versions 正确；dedup 候选均为 related 非同链
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-nanocore-guardian-startup-gate-copy-relaunch/
draft: false
kb_aliases:
- netprotocol.exe 路径门禁
- ScreenToGif 目录伪装
- 等待 snxhk.dll 卸载
- Avast 模块轮询
- Mutex 单实例检查
- 自我复制重启
- 自身路径校验
---

## 一句话结论

NanoCore 的守护阶段（dll.exe）在解压并注入 RAT 前先过三道门：用 Mutex 保证单实例；循环 `GetModuleHandle("snxhk.dll")` + `Thread.Sleep(500)` 等 Avast 模块卸载后才继续；并校验当前进程完整路径是否为 `%AppData%\Microsoft\Windows\ScreenToGif\netprotocol.exe`——不是就把自己复制到该路径改名 `netprotocol.exe` 隐藏启动，再 `ProjectData.EndApp()` 结束旧进程。

## 原理

- **单实例 Mutex**：守护进程 main 开头创建 Mutex 并检查是否已存在，确保系统只跑一个实例。
- **等待 Avast 模块卸载**：`avast()` 循环调用 `RunPE.GetModuleHandle("snxhk.dll")`（P/Invoke kernel32!GetModuleHandle），句柄非零就 `Thread.Sleep(500)` 继续等；`snxhk.dll` 是 Avast 注入进程的模块，等它不在时才继续，避开 Avast 模块驻留时段。
- **自身路径门禁 + 自我迁移**：比较当前进程完整路径与 `%AppData%\Microsoft\Windows\ScreenToGif\netprotocol.exe`：
  - 相等 → 继续：解压资源得 NanoCore，并 RunPE 注入第二个 netprotocol.exe。
  - 不相等（例如仍在 `%temp%\CUVJN.exe`）→ 把自身复制到 `%AppData%\Microsoft\Windows\ScreenToGif\netprotocol.exe`，再 `Process.Start` 隐藏启动新副本（WindowStyle Hidden），最后 `ProjectData.EndApp()` 结束旧进程。
- **为什么这样做**：路径门禁让真正的载荷只在“看起来正常”的路径运行（ScreenToGif 是正常 GIF 录制工具，`%AppData%\Microsoft\Windows\` 下目录也像系统目录）；旧进程退出后初始投递的 %TEMP% 文件不再被占用；重启后自启动项指向该路径，状态一致。
- 随后：`RunPE.doIt()` 以 `CreateProcessA` 挂起启动新的 `netprotocol.exe` → `WriteProcessMemory` 写入 NanoCore → 修改线程上下文入口点 → `ResumeThread` 运行；NanoCore 落在 `%AppData%` 随机 GUID 目录的 `DHCP Manager\dhcpmgr.exe`，写 HKCU Run 的 "DHCP Manager" 自启动项，并把键盘记录存到 `Logs` 下按用户名分目录、文件名伪装成 `KB_*.dat` 的 Windows 更新日志。

## 触发条件

- 多阶段 .NET 加载链：宏/下载器把加载器放到 %TEMP% 后运行，加载器解出带上述门禁的守护进程。
- 分析者能观察进程路径、模块列表（GetModuleHandle）等运行时信息（Process Explorer/ProcMon/dnSpy 调试）。

## 利用步骤

1. 运行样本，用 Process Monitor 观察 `%temp%\CUVJN.exe` 把自身字节写到 `MyDocuments\man.log` 再 `File.Move` 到 `%AppData%\Microsoft\Windows\ScreenToGif\netprotocol.exe`，随后 `Process.Start` 新进程、旧进程退出。
2. 绕过路径门禁：提前在该路径放置/启动副本，或在调试器里把路径比较结果改为真，让原进程继续。
3. 若 `snxhk.dll` 已加载，样本停在 Sleep 循环；调试时跳过循环或停用 Avast。
4. 通过门禁后继续跟踪：gzip 解压资源得 NanoCore；RunPE 注入第二个 netprotocol.exe；随后写自启动项。

## PoC

无 PoC（原文为动态分析记录与截图；无独立可执行脚本）。

## 变体与关联

- 组合环境门禁类卡：[[code-analysis-reverse-anti-debug-asyncrat-environment-gate-failfast]]、[[code-analysis-reverse-anti-debug-sunburst-multilayer-environment-gate]]。
- 进程自拷贝/重命名相关：[[pentest-c2-av-selfdefense-copy-binary-temp-dir-bypass]]。
- 后续 RunPE 注入：[[pentest-c2-windows-process-hollowing-pe-injection]]、[[pentest-c2-managed-runpe-reflection-newpe2-aspnet-compiler]]。
- 前置资源加载器：[[code-analysis-reverse-windows-dotnet-resource-chunk-xor-latebinding-invoke]]。
- 边界：原文的 ProtectMe（`ZwSetInformationProcess` class 33 + 值 0x8000F129）防杀机理不明确（公开头文件 class 33 为 ProcessIoPriority），未并入本卡。原文代码用 `Interaction.Environ("USERPROFILE") + "\\Appùming".Replace("ù", "Data\\Roa") + "\\Microsoft\\Windows\\ScreenToGif\\netprotocol.exe"` 拼接目标路径（即 `%USERPROFILE%\AppData\Roaming\Microsoft\Windows\ScreenToGif\netprotocol.exe`，与 `%AppData%` 等价）。

## 检测与防御

- 检测：`%AppData%\Microsoft\Windows\ScreenToGif\` 出现 `netprotocol.exe`；HKCU Run 出现 "DHCP Manager"；进程对 `snxhk.dll` 轮询 `GetModuleHandle`；从 %TEMP% 自我复制到 AppData 的进程链。
- 防御：宏禁用与受保护视图；限制 %AppData% 与 %TEMP% 下可执行文件执行；EDR 关注“自我复制后重启”的进程树。
- 清除（原文步骤）：删 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 的 "DHCP Manager" 值 → 重启 → 删 `%AppData%\Microsoft\Windows\ScreenToGif` 与随机 GUID 的 AppData 目录。
