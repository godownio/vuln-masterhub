---
id: code-analysis-reverse-windows-crysis-mutex-selfcopy-run-startup-info-hta-mshta-rundll32-persistence
title: CrySiS 变种持久化与勒索展示：Global\syncronize_<id> 互斥体防多开，自拷贝到 System32/AppData/两个 Startup 目录，Run 键注册本体与 mshta.exe 拉起 Info.hta，再经 mshta/rundll32 OpenAs_RunDLL 弹勒索页
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: crysis-mutex-selfcopy-run-startup-info-hta-mshta-rundll32-persistence
tags:
- windows
- ransomware
- malware-analysis
- crysis
- persistence
- mutex
- registry-run
- startup-folder
- info-hta
- mshta
- rundll32
- ransomware-note
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1471
  verified_at: '2026-12-21T13:36:42+08:00'
  notes: 已对照原文并抽查图 06/40 核对：CreateMutexW 的 Global\syncronize_2XU2RVA 互斥体、四目录自拷贝（System32/AppData/Startup/Common Startup）、HKLM Run 注册本体与 mshta.exe 拉起 Info.hta、mshta/rundll32 OpenAs_RunDLL 弹勒索页，机制与原文一致；IOC 邮箱已去活为 debugs[@]protonmail[.]com；未本机复跑；frontmatter 无 sources/source_url。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-crysis-mutex-selfcopy-run-startup-info-hta-mshta-rundll32-persistence/
draft: false
kb_aliases:
- CrySiS 变种持久化
- Global\syncronize_ 互斥体
- Info.hta 自启动
- mshta.exe Info.hta
- rundll32 OpenAs_RunDLL Info.hta
- 勒索信息 Info.hta
- 2XU2RV.exe
- AC8D65A2
---

## 一句话结论

CrySiS 家族新变种（加密后缀 `.java`）运行后先以 `Global\syncronize_<随机ID>` 互斥体防多开，把自身（如 `2XU2RV.exe`）与勒索页 `Info.hta` 复制到 `%windir%\System32`、`%appdata%`、用户 Startup、Common Startup 四个目录，并在 `HKLM\...\CurrentVersion\Run` 注册本体路径与 `mshta.exe "...\Info.hta"` 启动项；随后用 mshta.exe 与 `rundll32.exe shell32.dll,OpenAs_RunDLL` 打开 Info.hta 弹勒索页面（受害者 ID `AC8D65A2`，联系邮箱 `debugs[@]protonmail[.]com`）。

## 原理

- **互斥体防多开**：`CreateMutexW(NULL, FALSE, L"Global\syncronize_2XU2RVA")`（OllyDbg 参数截图；名中随机 ID 与释放的 exe 名 `2XU2RV.exe` 同源）。Global\ 前缀保证跨会话唯一，已存在实例时走退出分支，避免重复加密/重复弹窗。
- **四目录自拷贝**：原文列出 %windir%\System32、%appdata%、%sh(Startup)%（用户 Startup）、%sh(Common Startup)%（公共 Startup）。资源管理器截图：`Users\panda\AppData\Roaming` 与 `Start Menu\Programs\Startup` 下同时出现 `2XU2RV.exe` 与 `Info.hta`。
- **注册表 Run 键持久化**（HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run，regedit 截图）：
  - `2XU2RV.exe` = `C:\Windows\System32\2XU2RV.exe`（本体登录自启）
  - 值名 `C:\Users\panda\AppData\Roaming\Info.hta` = `mshta.exe "C:\Users\panda\AppData\Roaming\Info.hta"`
  - 值名 `C:\Windows\System32\Info.hta` = `mshta.exe "C:\Windows\System32\Info.hta"`
  
  即以 Info.hta 全路径做值名、`mshta.exe` 做解释器，登录后即弹勒索页；反汇编中可见 `push "Software\Microsoft\Windows\CurrentVersion\Run"` 注册表写入序列与栈上的 `C:\Windows\System32\crysis.exe`。
- **勒索页 Info.hta**：HTML 应用，页面正文（截图）："All your files have been encrypted!"、受害者 ID `AC8D65A2`（要求写进邮件标题）、邮箱 `debugs[@]protonmail[.]com`、"Free decryption as guarantee"（可免费试解 5 个 <10MB 文件）、比特币购买指引、"Do not rename encrypted files" 等警告。
- **弹窗进程**（Process Explorer 截图）：多条 `mshta.exe "…\Info.hta"`（System32、AppData\Roaming、用户 Startup、Common Startup 等路径），以及 `rundll32.exe C:\Windows\system32\shell32.dll,OpenAs_RunDLL C:\Users\Administrator\AppData\Roaming\Info.hta`（`OpenAs_RunDLL` 按关联方式打开 Info.hta）。

## 触发条件

- 样本以管理员/高权限运行（写 HKLM Run 键、System32、Common Startup 均需提权）。
- Windows 主机（原文样本 PE32；截图环境含 Windows 7 SP1 路径与 ACDSee5 目录）。
- 系统自带 `mshta.exe` 与 `shell32.dll` 的 `OpenAs_RunDLL` 可用（默认可用）。
- 该家族主要经 RDP 弱口令爆破植入（原文背景，非本卡手法）。

## 利用步骤

1. 执行样本 → `CreateMutexW(L"Global\syncronize_<id>")` 防多开。
2. 复制自身到 System32 / AppData\Roaming / 用户 Startup / Common Startup，并在同目录释放 `Info.hta`。
3. 写 HKLM Run 键：本体路径一项；每个 Info.hta 复制点各一项 `mshta.exe "<hta 路径>"`。
4. 加密完成后（及每次登录时）由 mshta.exe / `rundll32 shell32.dll,OpenAs_RunDLL` 打开 Info.hta 弹勒索页。
5. 勒索页给出受害者 ID 与邮箱，进入赎金谈判。

## PoC

无 PoC（样本行为分析）。原文截图观察到的键值与命令行：

```text
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
  2XU2RV.exe = C:\Windows\System32\2XU2RV.exe
  C:\Users\panda\AppData\Roaming\Info.hta = mshta.exe "C:\Users\panda\AppData\Roaming\Info.hta"
  C:\Windows\System32\Info.hta = mshta.exe "C:\Windows\System32\Info.hta"

mshta.exe "C:\Users\Administrator\AppData\Roaming\Info.hta"
rundll32.exe C:\Windows\system32\rundll32.exe C:\Windows\system32\shell32.dll,OpenAs_RunDLL C:\Users\Administrator\AppData\Roaming\Info.hta
```

## 变体与关联

- 同一样本其他环节：对抗清理 [[code-analysis-reverse-windows-crysis-killservices-enumprocess-terminate-vssadmin-cmd-pipe-shadow-delete]]；加密方案与密钥块 [[code-analysis-reverse-windows-crysis-184-byte-key-block-2xu2rv-trailer-id-java-file-encryption]]；API 名动态解析 [[code-analysis-reverse-windows-crysis-decryptfuncaddress-loadlibrarya-getprocaddress-api-name-table]]。
- 关联：SWIFT 勒索持久化+勒索展示 [[code-analysis-reverse-windows-swift-ransomware-startup-wallpaper-oeminfo-legalnotice]]、Ryuk HKCU Run 自启 [[code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos]]、GandCrab 4.3 互斥体 [[code-analysis-reverse-windows-gandcrab43-kill-list-mutex-wmic-shadow-avdriver-ioctl]]。
- 变体：Run 键可放 HKCU；Info.hta 可换 .wsf/.js/其他 HTA；解释器可换 wscript/explorer 打开。

## 检测与防御

- 检测：Run 键出现 `mshta.exe "...*.hta"` 或值名是 `.hta` 全路径；System32/AppData/Startup 出现 6 字符随机名 exe + Info.hta 组合；互斥体名 `Global\syncronize_*`；磁盘出现 `*.id-<8hex>.[email].java`。
- 防御：RDP 不对公网开放、强口令 + MFA；限制用户对 HKLM Run 的写权限（最小权限运行）；监控/禁用 mshta.exe；重要数据离线备份；EDR 对 CreateMutexW 特定命名与 Run 键批量写入告警。
