---
id: defense-incident-response-hvv-pre-inspection-windows-linux-baseline
title: 护网前 Windows/Linux 主机后门自查基线：启动项、临时目录、进程网络、隐藏账号、计划任务与 webshell
type: scenario
domain: defense
path: defense/incident-response
technique: hvv-pre-inspection-host-baseline
tags:
- incident-response
- windows
- linux
- persistence
- triage
- webshell
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V926
  verified_at: '2026-11-17T21:11:57+08:00'
  notes: 已对照原文（xz 8864，Firebasky，2021-04-07）全文与全部 18 张图核对：Startup/msconfig/Run 键（图1-2）、%temp%、三时间（图3）、netstat/tasklist（图4-5）、at 弃用与 schtasks（图6-7）、补丁（图8）、/tmp 粘滞位与 init.d、stat 三时间（图9-11）、find -mtime/-ctime（图12-13）、netstat -pantl、w、crontab -h 无效、update-rc.d、echo $PATH（图14-18）均一致。提取员三处纠正确认成立：tasklist 无法杀进程应 taskkill /PID /T /F；crontab 无 -h（图16 截图即显示 invalid option）；shadow 中 !/* 为锁定、空字段才是空口令。dedup top 候选为 Windows 持久化排查、Linux Web 入侵排查清单等，属 related 非同链，卡内已互链。未验证点：未在真实主机复跑排查命令。
url: /docs/defense/incident-response/defense-incident-response-hvv-pre-inspection-windows-linux-baseline/
draft: false
kb_aliases:
- 护网前主机自查
- HVV 主机排查
- Windows/Linux 后门排查清单
---

## 一句话结论

护网值守前对自有 Windows/Linux 主机做一轮“后门位置”基线自查：Windows 侧核对启动项（Startup 目录 / msconfig / Run 键）、%temp% 下的可执行文件、文件三时间倒挂、`netstat -ano`→PID→`tasklist` 连接进程、计划任务、`$` 结尾隐藏账号与补丁缺失，并用 D盾 扫 WebShell；Linux 侧核对 /tmp 与 /etc/init.d、近期修改/新增的 php 文件、777 权限、`netstat -pantl` 外联、`last`/`w` 登录、passwd/shadow 中的 UID0 与空口令账号、history、crontab、`update-rc.d` 自启与 `$PATH` 异常，最后用 rkhunter 兜底。核心思路是攻击者落地后必然在“自启面、文件面、账号面、网络面、命令面”留下痕迹，逐层与业务基线比对。

## 原理

- **攻击者存活依赖固定入口**：重启后要存活就必须写自启项（Run 键、Startup 目录、计划任务、服务、SysV init 脚本、crontab）；要交互就必须开监听或主动外联；要复用访问就必须留账号或改认证文件。因此按这些入口枚举，比漫无目的翻文件高效。
- **Windows 启动项是三个等价入口**：`shell:startup` 指向的用户 Startup 目录、`msconfig`（新系统跳转任务管理器启动页签）、注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`（及 HKLM 同名键与 RunOnce）。HKCU 键登录用户可写，是用户态持久化的首选；启动页签里会出现名称、发布者与启用状态，发布者空白或路径在用户可写目录的可疑。
- **%temp% 对登录用户可写**：恶意安装器/木马常把 exe、dll、sys 先落到 `C:\Users\<user>\AppData\Local\Temp` 再执行；异常大的临时文件可能是打包、加密或窃密数据的中间产物。按类型与大小排序后对可疑文件做哈希与多引擎复核。
- **NTFS 三时间与倒挂信号**：文件有创建、修改、访问时间（访问时间默认关闭更新），资源管理器默认展示修改时间。攻击者伪造时间戳时常只改 mtime，于是出现“修改时间早于创建时间”的倒挂；但要注意复制、解压、下载同样会造成 mtime 早于创建时间，该信号只能作为弱线索，需结合路径、签名与哈希。
- **netstat 的 PID 是网络面枢纽**：`netstat -ano` 列出连接与属主 PID，`ESTABLISHED` 链到陌生 IP/非常规端口后，用 `tasklist /svc /fi "PID eq <pid>"`（或 `wmic process where ProcessId=<pid> get ExecutablePath,ParentProcessId,CommandLine`）还原程序路径与父进程；正常业务进程不应主动外联 VPS 常用端口。
- **隐藏账号的原理**：`net user test$ test /add` 中 `$` 后缀使账号不在 `net user` 列表和登录界面显示，但仍可用 `net localgroup administrators` 与注册表 SAM、`Winlogon\SpecialAccounts\UserList` 看到；加入管理员组后即成为持久后门。只查图形化用户面板容易漏。
- **Linux /tmp 与 init.d 是高价值位置**：/tmp 权限 `drwxrwxrwt`（sticky），任意用户可写可执行，是提权与落地首选；`/etc/init.d` 存放 SysV 服务管理脚本，Debian/Ubuntu 上配合 `rc*.d` 软链开机启动，攻击者写入脚本后 `update-rc.d` 启用即可持久化。
- **近期变更与权限筛查**：`find -mtime 0` 找 24 小时内内容修改的文件、`-ctime 3` 找 72 小时内元数据（权限/属主/inode 变化）变更的文件；`-perm 777` 找所有人可写的 php，WebShell 常被顺手 chmod 777。
- **UID0 与空口令**：/etc/passwd 第三个字段为 0 的任意账号都等价 root；/etc/shadow 第二字段 `!` 或 `*` 表示锁定，空字段表示空口令；`ls -l /etc/passwd` 权限异常（如 777）本身也是篡改信号。
- **PATH 劫持面**：PATH 决定命令搜索顺序，攻击者向 `/etc/profile`、`~/.bashrc` 追加非常规目录并放同名伪造命令（ls/ps/netstat），可让排查命令失真；`echo $PATH` 出现业务无关目录即需核对。
- **rkhunter 兜底**：对系统命令做 md5 校验、查 rootkit 特征与敏感目录异常，能发现被替换的 ps/netstat/ls 等用户态后门，弥补手工排查被“假命令”欺骗的问题。

## 触发条件

- 护网/攻防演练前、日常巡检或主机交接时，需要对 Windows/Linux 主机做后门与入侵痕迹自查。
- 具备管理员/root 权限与远程 shell、RDP 或控制台访问。
- 有正常业务基线（账号、开放端口、服务、计划任务、启动项清单）可对照；无基线时按“陌生路径、近期变更、权限过宽”三条经验规则判断。
- 主机未被 rootkit 完全隐藏（存在内核级隐藏时需离线取证或 EDR 辅助）。

## 利用步骤（排查顺序）

Windows：

1. 启动项：`shell:startup` 打开 Startup 目录；`msconfig`（或任务管理器“启动”页签）；`reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run"`，同查 HKLM 的 Run/RunOnce。
2. 临时目录：打开 `%temp%`，按类型筛 exe/dll/sys、按大小排序找异常文件，计算哈希后多引擎复核。
3. 浏览器痕迹：查浏览历史、下载记录与 Cookie，攻击者常用浏览器从 VPS 下载载荷。
4. 文件时间：对可疑文件右键属性，对比创建/修改时间是否倒挂，并核对数字签名与哈希。
5. 最近打开：查看 `C:\Users\<user>\Recent`，攻击者打开过的文件可能留在记录里。
6. 网络与进程：`netstat -ano | find "ESTABLISHED"` 取远端 IP 与 PID；`tasklist /svc /fi "PID eq <pid>"` 或 `wmic process where ProcessId=<pid> get ExecutablePath,ParentProcessId,CommandLine` 还原程序；确认恶意后 `taskkill /PID <pid> /T /F` 结束进程树（`tasklist` 只能查看，不能关闭进程）。
7. 计划任务：`schtasks /query /fo LIST /v` 全量导出后筛非 Microsoft 路径、SYSTEM 运行、分钟级重复的任务；旧系统的 `at` 已弃用，统一用 schtasks 或图形化任务计划程序。
8. 账号：`net user`、`net localgroup administrators` 找 `$` 结尾或陌生账号；同时查注册表 SAM 与 `Winlogon\SpecialAccounts\UserList`，防止被隐藏项欺骗。
9. 补丁：`systeminfo` 查看已装补丁列表与系统版本，对照缺失的严重补丁；卸载列表可看第三方软件版本。
10. WebShell：用 D盾等静态查杀工具扫描 Web 根目录，结果需人工复核（规则误报/漏报都存在）。

Linux：

11. 敏感目录：`ls -lat /` 确认 /tmp 粘滞位；`ls -la /etc/init.d`、`ls -la /etc/rc*.d` 找异常脚本与软链；`stat <file>` 看三时间。
12. 近期变更：`find ./ -mtime 0 -name "*.php"`（24 小时内修改）、`find ./ -ctime 3 -name "*.php"`（72 小时内元数据变更）、`find ./ -iname "*.php" -perm 777`。
13. 网络：`netstat -pantl` 看 ESTABLISHED/LISTEN 与 PID，异常外联用 `lsof -i :<port>`、`ps aux | grep <pid>`、`ls -l /proc/<pid>/exe` 核实。
14. 登录：`last -i | grep -v 0.0.0.0` 筛非本地登录，`w` 看当前会话来源。
15. 账号：`grep "0:0" /etc/passwd`、`awk -F: '$3==0{print $1}' /etc/passwd` 查 UID0；`awk -F: 'length($2)==0 {print $1}' /etc/shadow` 查空口令（`!`/`*` 为锁定）；`ls -l /etc/passwd /etc/shadow` 看权限。
16. 历史命令：`history` 与 `/root/.bash_history`，重点 wget/curl 下载、ssh 内网连接、tar/zip 打包、修改 ps/netstat 等命令替换行为。
17. 计划任务：逐用户 `crontab -l -u <user>`（`crontab -h` 不是有效选项），关注 `while true`、下载执行、写文件条目。
18. 自启：`/etc/init.d/<prog> status` 查异常服务，`update-rc.d <prog> disable` 取消开机自启（`enable` 恢复）。
19. 环境变量：`echo $PATH`，核对 `/etc/profile`、`~/.bashrc` 是否被追加非常规目录。
20. 兜底：`rkhunter --check --sk` 做命令完整性、rootkit 与敏感目录检查。

## PoC

```bash
# Windows 网络面
netstat -ano | find "ESTABLISHED"
tasklist /svc /fi "PID eq 4836"
# Linux 排查最小集
awk -F: '$3==0{print $1}' /etc/passwd
find /var/www -mtime 0 -name "*.php"
netstat -pantl
last -i | grep -v 0.0.0.0
```

## 变体与关联

- [[defense-incident-response-windows-persistence-triage-run-schtask-service]]：Windows Run 键/计划任务/服务的深入排查方法，对应本清单第 1、7 步。
- [[defense-incident-response-windows-cli-only-triage-command-matrix]]：无 GUI 时的日志、进程树与模块反查扩展。
- [[defense-incident-response-linux-web-intrusion-triage-checklist]]：Linux Web 入侵排查的完整版，本清单 Linux 部分与其高度重叠，实际处置以其为准。
- [[defense-incident-response-dshield-level-webshell-triage]]：D盾分级扫描的具体用法与误报复核。
- [[defense-incident-response-bash-history-hydra-useradd-uid0]]：history 取证定位爆破与建号。
- 变体：发行版差异（Debian/Ubuntu 的 init.d+update-rc.d vs CentOS 的 chkconfig/rc.d）；Windows Server 无图形界面时全部命令可换成 PowerShell/wmic 等价写法。

## 检测与防御

- 检测：对本清单各面建立基线（启动项、计划任务、服务、账号、监听端口、Web 目录文件哈希），定期 diff；FIM/auditd 监控 /etc、Web 目录与 /tmp；EDR 监控 Web 进程起 shell、Temp 目录可执行文件落地、非工作时段账号创建。
- 防御：最小权限与最小服务；限制 %temp% 与 /tmp 执行（AppLocker/SRP、tmp noexec）；禁用不必要启动项与计划任务；补丁与 WAF；SSH 限源、密钥登录、禁用空口令；日志集中到远端防清除。
- 响应：先固定证据（history、netstat、ps、计划任务导出）再处置；先断进程/自启再删文件；处理完重启复查并轮换凭据。
