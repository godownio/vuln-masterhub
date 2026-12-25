---
id: code-analysis-reverse-windows-gandcrab43-kill-list-mutex-wmic-shadow-avdriver-ioctl
title: GandCrab V4.3 对抗与清理：39 项进程黑名单 TerminateProcess、Global\<20hex>.lock 互斥体、ShellExecuteW 调 wmic 删卷影，以及对 \\.\AntiStealth_V3LITE30F 驱动发 DeviceIoControl 0x82000010/0x8200001E 请求
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: gandcrab43-kill-list-mutex-wmic-shadow-avdriver-ioctl
tags:
- windows
- ransomware
- malware-analysis
- anti-forensics
- process-termination
- mutex
- shadow-copy
- wmic
- deviceiocontrol
- av-evasion
- gandcrab
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T19:00:47+08:00'
  notes: 已对照原文与图 21/22/27/58-60 核对：39 项黑名单（cmp 0x27）lstrcmpiW+OpenProcess(1,0,pid)+TerminateProcess、wsprintfW Global\%s.lock+CreateMutexW+GetLastError==5/0xB7、GetSystemDirectoryW+lstrcatW+ShellExecuteW 删卷影、\\.\AntiStealth_V3LITE30F 与 DeviceIoControl 0x82000010（8 字节含 0xDEADBEEF）/0x8200001E（0x200 字节 3/255/3/255→0x20 字节）均一致；修正：截图互斥体名 8F5BDDB9B36E150B5F2C 为 20 位 hex（imul 0x14），已将 12hex/12 位 hex 改为 20；未复现
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-gandcrab43-kill-list-mutex-wmic-shadow-avdriver-ioctl/
draft: false
kb_aliases:
- 进程黑名单终止
- Global .lock 互斥体
- wmic 删卷影
- AntiStealth_V3LITE30F
- DeviceIoControl 攻击杀软驱动
- '0x82000010'
- '0x8200001E'
- 勒索软件对抗清理
---

## 一句话结论

GandCrab V4.3 在加密流程前后做三件对抗与清理：① 枚举进程并用 lstrcmpiW 与 39 项黑名单（SQL 服务、Office、邮件、浏览器等）比较，命中就 OpenProcess(1,0,pid)+TerminateProcess 结束；② 启动早期用 `Global\<20位hex>.lock` 命名的互斥体（CreateMutexW，GetLastError==5 或 0xB7 即判定已有实例）；③ 加密后 ShellExecuteW 调 wmic 删卷影，并打开 `\\.\AntiStealth_V3LITE30F` 设备，先 DeviceIoControl(0x82000010) 传含 0xDEADBEEF 的 8 字节，再 DeviceIoControl(0x8200001E) 传 0x200 字节（前 4 个 DWORD 为 3/255/3/255）收 0x20 字节输出——原文解读为对抗杀毒软件驱动。

## 原理

- **进程黑名单（img 21/22）**：遍历进程 → lstrcmpiW 与列表比较 → OpenProcess(1, 0, pid) → TerminateProcess → CloseHandle。原文列表（照录，含重复项）：msftesql.exe、sqlagent.exe、sqlbrowser.exe、sqlwriter.exe、oracle.exe、ocssd.exe、dbsnmp.exe、synctime.exe、agntsvc.exeisqlplussvc.exe、xfssvccon.exe、sqlservr.exe、mydesktopservice.exe、ocautoupds.exe、agntsvc.exeagntsvc.exe、agntsvc.exeencsvc.exe、firefoxconfig.exe、tbirdconfig.exe、mydesktopqos.exe、ocomm.exe、mysqld.exe、mysqld-nt.exe、mysqld-opt.exe、dbeng50.exe、sqbcoreservice.exe、excel.exe、infopath.exe、msaccess.exe、mspub.exe、onenote.exe、outlook.exe、powerpnt.exe、steam.exe、sqlservr.exe、thebat.exe、thebat64.exe、thunderbird.exe、visio.exe、winword.exe、wordpad.exe。
- **互斥体（img 27）**：`wsprintfW("Global\\%s.lock")` 拼名（截图 `Global\8F5BDDB9B36E150B5F2C.lock`）→ CreateMutexW → GetLastError；等于 5（ERROR_ACCESS_DENIED）或 0xB7（ERROR_ALREADY_EXISTS）时走已存在分支，防重复感染/重复加密。
- **删卷影（img 58）**：GetSystemDirectoryW 取系统目录 → lstrcatW 拼命令行 → `ShellExecuteW(0, "open", ..., ...)` 调 wmic.exe 删除磁盘卷影副本；原文：「通过 ShellExecuteW 函数调用 wmic.exe 程序，删除磁盘卷影操作」。
- **杀软驱动 IOCTL（img 59/60）**：`CreateFileW(L"\\\\.\\AntiStealth_V3LITE30F", 0, 3, 0, 3, 0, 0)` 打开设备；VirtualAlloc(0, 0x200, 0x3000, 4) 取输入缓冲；第一次 `DeviceIoControl(hDev, 0x82000010, in=8字节, out=0, ...)`，输入首 DWORD 为 0xDEADBEEF（-559038737）；第二次 `DeviceIoControl(hDev, 0x8200001E, in=0x200字节, out=buf, 0x20, ...)`，输入前 4 个 DWORD 置 3、255、3、255。原文称「对抗杀毒软件，对杀毒软件的相关驱动进行攻击 DeviceIoControl 请求」；样本中另有 "hey ahnlab, score - 1:1. 0day exploit f..." 字符串，指向安博士（AhnLab）V3 Lite 的 AntiStealth 驱动。
- **目的**：终止会占用被加密文件的数据库/办公/邮件进程；互斥体防重复运行；删卷影让系统还原/备份失效；向杀软驱动发特定 IOCTL 干扰其监控（原文未展开驱动侧行为）。

## 触发条件

- 进程终止在加密启动前/加密期间执行；互斥体在 payload 早期（CIS 门控之后）创建；wmic 删卷影与 AV 驱动 IOCTL 在加密完成之后执行；
- 杀软驱动 IOCTL 需目标机器装有对应驱动并存在该设备对象，否则 CreateFileW 失败直接返回（img 59 的 `if (hDevice == -1) return 0`）。

## 利用步骤

1. 在 OpenProcess / TerminateProcess 下断，dump 被比较的进程名与命中项（img 21/22）。
2. 在 CreateMutexW 下断，读 wsprintfW 传入的名字（`Global\<20位hex>.lock`，截图 Global\8F5BDDB9B36E150B5F2C.lock）；在 GetLastError 与 5 / 0xB7 比较处看分支。
3. 加密完成后在 ShellExecuteW 处看参数（GetSystemDirectoryW 拼出的 wmic 命令行），确认删卷影。
4. 在 CreateFileW 处看设备名 `\\.\AntiStealth_V3LITE30F`；在两次 DeviceIoControl 处记录控制码 0x82000010 / 0x8200001E、输入 0xDEADBEEF 与 3/255 填充、输出 0x20 字节。
5. 用设备名与 IOCTL 码到驱动侧核对目标与语义（原文未给驱动分析）。

## PoC

无 PoC（原文为反汇编/伪代码截图）。逻辑骨架：

```
HANDLE m = CreateMutexW(NULL, FALSE, L"Global\\8F5BDDB9B36E150B5F2C.lock");
if (GetLastError() == 5 || GetLastError() == 0xB7) return;     // 已有实例

for (pid in processes)
  if (lstrcmpiW(name, blacklist[i]) == 0) {
    HANDLE h = OpenProcess(1, 0, pid);
    TerminateProcess(h, 0);
    CloseHandle(h);
  }

/* ... encrypt ... */

ShellExecuteW(0, L"open", wmic_cmd_line, NULL, NULL, 0);        // 删卷影

HANDLE d = CreateFileW(L"\\\\.\\AntiStealth_V3LITE30F", 0, 3, 0, 3, 0, 0);
if (d == INVALID_HANDLE_VALUE) return 0;
void *buf = VirtualAlloc(0, 0x200, 0x3000, 4);
DWORD in8[2] = {0xDEADBEEF, ...};
DeviceIoControl(d, 0x82000010, in8, 8, NULL, 0, &ret, 0);
DWORD in200[4] = {3, 255, 3, 255};
DeviceIoControl(d, 0x8200001E, in200, 0x200, buf, 0x20, &ret, 0);
```

## 变体与关联

- 同一样本其余卡：[[code-analysis-reverse-unpacking-shellcode-hash-api-mem-pe-rebuild-atexit-oep]]、[[code-analysis-reverse-obfuscation-call5-add-esp-jnz-jz-pop-jmp-eax-junk]]、[[code-analysis-reverse-anti-debug-preload-uilanguage-cis-gate-skip-encrypt-selfdelete]]、[[code-analysis-reverse-windows-gandcrab43-host-fingerprint-random-image-url-wininet-post]]、[[code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock]]。
- [[code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics]]：同类勒索样本的临时 BAT 删卷影/清日志/自删。
- [[defense-incident-response-ransomware-post-encryption-sdelete-wipe-cleanup]]：勒索加密后清理（sdelete 等）。
- 变体：删卷影可由 vssadmin、wmic shadowcopy delete、PowerShell 等完成；进程黑名单随版本变化；用互斥体防重复的命名可换成 GUID 或随机串。
- 边界：AV 驱动 IOCTL 的语义（驱动端做什么）原文未分析；黑名单中 `agntsvc.exeisqlplussvc.exe` 等连写疑为原文逗号缺失，照录。

## 检测与防御

- 检测：进程内批量 OpenProcess+TerminateProcess 命中数据库/办公进程；互斥体名以 `Global\` 开头、20 位 hex + `.lock` 结尾；父进程非命令行环境却出现 ShellExecuteW→wmic 删卷影；CreateFile 打开 `\\.\AntiStealth_V3LITE30F` 并紧接 0x82000010/0x8200001E 的 DeviceIoControl。
- 防御：保护卷影（Windows 受控文件夹访问/阻止 vssadmin 与 wmic 删卷影的组策略）；对 wmic 子进程做行为告警；备份离线保存；对可疑驱动句柄访问做内核回调审计（ObRegisterCallbacks）。
- 分析：把 0x82000010 / 0x8200001E 与设备名作为样本指纹，可关联同家族变种。
