---
id: defense-incident-response-wannacry-pre-encryption-manual-cleanup
title: WannaCry 加密前黄金窗口的手工清除：断网开机 → 显示隐藏文件 → 结束 mssecsvc.exe/tasksche.exe 进程树 → 删除 c:\windows 下 mssecsvc.exe、tasksche.exe、qeriuwjhrf 三文件 → netstat 复核 445 外联
type: scenario
domain: defense
path: defense/incident-response
technique: wannacry-pre-encryption-manual-cleanup
tags:
- wannacry
- ransomware
- incident-response
- windows
- ms17-010
- mssecsvc
- tasksche
- cleanup
- ioc
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1518
  verified_at: '2026-12-22T09:13:57+08:00'
  notes: 已对照原文核对：三阶段与 kill switch 行为（连接成功退出/失败继续）、参数个数分支、黄金时间、断网开机、显示隐藏文件、结束 mssecsvc.exe/tasksche.exe 进程树、删除 c:\windows 下三文件、netstat 复核、rar 改 .exe 备份、Wana Decryptor 窗口边界均与原文一致；已按规则将原文中的真实 IOC（kill switch IP 与域名、三文件 MD5、病毒服务名）移出卡片，卡内不再含具体 IOC；12 张外链图未本地化，confidence=medium 合理
url: /docs/defense/incident-response/defense-incident-response-wannacry-pre-encryption-manual-cleanup/
draft: false
kb_aliases:
- WannaCry 手工清除
- WannaCry 加密前应急
- WannaCrypt 黄金两小时
- mssecsvc.exe 结束进程树
- tasksche.exe 删除
- qeriuwjhrf
- 勒索病毒加密前清除
---

## 一句话结论

WannaCry 从落地到开始加密之间有约两小时「黄金时间」：发现主机出现大量 445 外联（`netstat -an` 里的 SYN_SENT）或 `mssecsvc.exe`/`tasksche.exe` 进程时，立刻拔网线、显示隐藏文件，在任务管理器结束 `mssecsvc.exe` 与 `tasksche.exe` 的进程树，并删除 `c:\windows` 下 `mssecsvc.exe`、`tasksche.exe`、`qeriuwjhrf` 三个文件（反复结束-删除直到删净），再用 `netstat -an` 确认没有对外 445 连接，即可在加密前救回系统；桌面一旦出现 Wana Decryptor 窗口则已进入加密阶段，此方法不再适用。

## 原理

- 感染条件（原文）：Windows 7 以上系统感染几率较高；开放 445 端口的主机会被快速感染；内网补丁更新不及时。
- 三个阶段与 kill switch（原文）：蠕虫先释放 `mssecsvc.exe` 并访问固定 URL（原文给出该 URL 的 IP 与域名，此处不复述）：连接成功则退出程序，连接失败则继续攻击；随后判断参数个数，小于 2 进入安装流程，大于等于 2 进入服务流程；最后进入加密阶段并弹出勒索界面。
- 为什么加密前能清掉：原文强调加固只对未感染计算机有用、对已感染计算机无用；一旦加密完成只剩交赎金或重装两条路。加密开始前结束进程并删除三文件可中止加密，原文称这段时间为「黄金时间」。
- 为什么要反复：`mssecsvc.exe` 与 `tasksche.exe` 会互相拉起，结束一次后可能再次启动，所以要「结束进程树」并反复结束、删除，直到删净；新变体文件名可能变化，方法相同，删新生成的文件即可。
- 文件（原文）：`mssecsvc.exe` 3636KB；`tasksche.exe` 3432KB；`qeriuwjhrf` 3432KB（原文给出三个文件各自的 MD5，此处不复述）。三文件一般位于 `c:\windows`。
- 感染症状（原文）：`netstat -an` 看到主机不停对外发送 445 的 SYN_SENT 包；Autoruns 可见病毒服务（原文给出服务名，此处不复述），文件时间戳 2010-11-20 17:03；任务管理器可见 `mssecsvc.exe`、`tasksche.exe`。
- 备份：有条件时用 Linux 启动盘启动，先 U 盘备份文件；没有 U 盘可先把要备份的文件压缩为 rar 再把扩展名改成 .exe（原文做法）。
- 边界：只适用于勒索软件尚未加密系统时。若桌面出现黄色小图标、红色英文背景、带锁图片弹窗（Wana Decryptor 2.0），说明已被加密，应改用安全厂商的勒索恢复工具（原文称越早恢复成功率越高）或备份恢复/重装。

## 触发条件

- Windows 主机（Win7 及以上风险较高）出现大量 445 端口 SYN_SENT 外联、`mssecsvc.exe`/`tasksche.exe` 进程、`c:\windows` 下上述三文件，或 Autoruns 中时间戳 2010-11-20 17:03 的可疑服务。
- 尚处于加密前窗口：桌面未出现 Wana Decryptor 窗口，文件尚未被加密。
- 具备本地管理员权限（结束进程、删文件），或可用 Linux 启动盘/PE 离线处理。
- 仅限授权应急响应/自查；处置前先断网隔离，避免继续向同网段传播。

## 利用步骤

1. 断网隔离：开机前拔掉网线（原文：人走关机则第一时间拔网线再开机），处置全程不联网。
2. （可选）若熟悉 Linux：刻 Linux 启动盘启动系统，先用 U 盘备份文件，再做清理。
3. 显示隐藏文件：资源管理器 → 工具 → 文件夹选项 → 去掉「隐藏受保护的操作系统文件（推荐）」、选「显示隐藏的文件、文件夹和驱动器」、去掉「隐藏已知文件类型的扩展名」。
4. 结束进程：任务管理器 → 进程 → 找到 `mssecsvc.exe` 和 `tasksche.exe` → 右键「结束进程树」；病毒会反复启动，动作要快、反复结束。
5. 删除文件：到 `c:\windows` 按时间排序（一般显示当天或较新时间），删除 `mssecsvc.exe`、`tasksche.exe`、`qeriuwjhrf` 三个文件；删不掉或又启动就来回结束与删除，直到删净；遇变体则删新生成的文件。
6. 复核网络：`netstat -an` 再看，无对外 445 连接即恢复正常。
7. 备份：用 U 盘备份系统与重要文件；无 U 盘则压缩为 rar 后把扩展名改为 .exe。
8. 在干净机器下载 Autoruns、Process Explorer 刻盘带到感染机辅助排查与清除。
9. 清理完成后做端口加固、开启防火墙、更新补丁（见关联卡）。

## PoC

```bat
:: 定位文件：系统目录按时间排序 / 全盘查找
cd c:\windows\
dir /od /a *.exe
dir /od /s /a tasksche.exe
dir /od /s /a mssecsvc.exe

:: 查看 445 外联（大量 SYN_SENT 即感染）
netstat -an | find "445"
```

```text
原文文件特征
mssecsvc.exe   3636KB
tasksche.exe   3432KB
qeriuwjhrf     3432KB
（原文给出三文件各自 MD5，此处不复述）
文件时间戳 2010-11-20 17:03（原文给出病毒服务名，此处不复述）
kill switch：mssecsvc.exe 访问固定 URL（原文给出其 IP 与域名，此处不复述），连接成功则退出、失败则继续
```

## 变体与关联

- WannaCry 完整行为链与 ATT&CK 映射（攻击侧分析）：[[defense-incident-response-wannacry-behavior-chain-attack-mapping]]。
- 同文配套的端口加固：[[defense-hardening-windows-close-445-135-139-smb-netbios-dcom]]。
- 通用勒索加密前反取证与加密后收尾：[[defense-incident-response-ransomware-pre-encryption-cleanup]]、[[defense-incident-response-ransomware-post-encryption-sdelete-wipe-cleanup]]。
- 勒索家族指纹与解密渠道：[[defense-incident-response-ransomware-family-fingerprint-triage]]。
- 变体：文件名变化时按「进程树 + c:\windows 新增 exe + 445 外联」的特征处理；已加密则走备份恢复/恢复工具路线。

## 检测与防御

- 检测：`netstat -an` 出现大量 445 SYN_SENT；进程 `mssecsvc.exe`/`tasksche.exe`；可疑服务（原文给出服务名，此处不复述；时间戳 2010-11-20 17:03）；`c:\windows` 新增 exe；文件命中原文给出的 MD5；桌面出现 Wana Decryptor 窗口。
- 防御：及时安装 MS17-010 补丁（Windows Update 或安全厂商的补丁工具）；关闭 135/139/445（见配套卡）；开启系统自带防火墙；安装杀毒软件并及时升级病毒库；不打开来历不明文件；谨慎使用 U 盘（在 U 盘建 autorun.inf 文件夹）；用安全厂商的漏洞免疫/检测工具自查。
