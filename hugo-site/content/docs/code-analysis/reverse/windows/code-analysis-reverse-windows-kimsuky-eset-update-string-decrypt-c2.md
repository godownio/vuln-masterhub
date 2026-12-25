---
id: code-analysis-reverse-windows-kimsuky-eset-update-string-decrypt-c2
title: Kimsuky 伪 ESET 升级样本分析：字符 -5 字符串解密、GetProcAddress 动态解析、Run 键/屏保注册表持久化与 WinINET C2 命令执行
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: kimsuky-eset-fake-update-string-decrypt-dynamic-api-c2
tags:
- windows
- malware-analysis
- kimsuky
- apt
- string-decrypt
- dynamic-api-resolution
- run-key
- screensaver
- wininet
- c2
- remote-command
- threat-hunting
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-22'
verification:
  verified_by: verifier-V998
  verified_at: '2026-11-22T00:04:23+08:00'
  notes: 已对照原文及22张图核对：-5字符串解密样例、CreateMutexA GoogleUpdate_01与1379判断、WININET/urlmon/kernel32的GetProcAddress清单、自拷贝APPDATA下eset_update.exe与Run键、ScreenRibbonsDomain写入C2、NOTE参数base64指纹、tiger/lion分派与cmd /c输出重定向均与图文一致。小偏差：sub_402790中if(v0<4)是RegQueryValueExA返回码判断而非长度判断，卡片“长度不足时”表述略不精确，不影响主链；C2解析与NOTE解码未做动态验证。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-kimsuky-eset-update-string-decrypt-c2/
draft: false
kb_aliases:
- Kimsuky
- 金苏基
- ESET 升级伪装
- eset_update.exe
- GoogleUpdate_01
- general-second.org-help.com
- ScreenRibbonsDomain
- 动物名称后缀远控
---

## 一句话结论

一个冒充 ESET 升级程序的 Kimsuky 家族 Windows 远控样本：它用单字节偏移（每字符 -5）解出 DLL/API/注册表路径字符串并 `LoadLibraryA`+`GetProcAddress` 动态解析 WinINET 等敏感 API（隐藏导入表），自拷贝到 `%APPDATA%\eset_update.exe` 并写 HKCU Run 键持久化，采集网卡/IP、磁盘卷序列号、系统版本与位数拼进 C2 URL 的 base64 `NOTE` 参数回传，随后从 C2 取命令经 `rundll32`/`cmd /c` 执行并用 tiger/lion 等动物名后缀与时间戳区分任务（家族标记）；样本同时在 `Screensavers\ScreenRibbonsDomain` 注册表项写入 C2 域名并弹假「安装成功」框。

## 原理

- **伪装与投递**：样本图标与窗口标题伪装成 ESET 升级程序，运行后弹出「The program has been successfully installed! Your computer is safe now.」（`MessageBoxA`，标题 `ESET Update`），降低受害者戒心；样本无壳，可直接 IDA 静态分析。
- **反双开**：`WinMain` 先 `CreateMutexA(NULL,0,"GoogleUpdate_01")`，`GetLastError()==1379`（ERROR_ALREADY_EXISTS）则直接退出，保证单实例运行。
- **字符串解密（字符 -5）**：所有敏感字符串（DLL 名、API 名、注册表路径、命令名）都以明文字符 +5 存储，运行时由 `sub_401040` 逐字符减 5 还原。实测例子：`XhwjjsWnggtsxItrfns` → `ScreenRibbonsDomain`，`XTKY\FWJaRnhwtxtkya\nsit|xaHzwwjsy[jwxntsaXhwjjsx` → `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`，`LttlqjZufjy` → `GoogleUpdate`，`wzsziqq873j` → `rundll32.exe`。偏移量固定且可逆，是给静态查字符串制造噪声的最低成本手段。
- **动态 API 解析**：`sub_4011E0` 解密出 `WININET.dll`、`urlmon.dll`、`kernel32.dll` 名称后 `LoadLibraryA` 加载，再按解密出的函数名用 `GetProcAddress` 逐个取地址：`InternetOpenA`、`InternetCloseHandle`、`InternetConnectA`、`HttpOpenRequestA`、`HttpSendRequestA`、`URLDownloadToFileA`、`DeleteUrlCacheEntryA`、`WinExec`、`CreateToolhelp32Snapshot`、`InternetReadFile`、`InternetQueryDataAvailable`。导入表里因此看不到这些敏感函数，静态特征被削弱（与 Go/加载器动态解析同一思路）。
- **持久化（一）自拷贝 + Run 键**：`sub_403600` 用 `SHGetFolderPathA` 取 `Application Data`（实际落盘 `C:\Users\<用户>\AppData\Roaming\eset_update.exe`），`GetModuleFileNameA` 取自身路径，`strcmp` 判断是否已在该目录，否则 `CopyFile` 自拷贝并用 `RegOpenKeyExA`/`RegSetValueExA` 在 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 写入 `eset_update` 指向自身。
- **持久化（二）Run 键 `GoogleUpdate` + 屏保项**：网络线程里 `sub_931AA0` 再次解密 `GoogleUpdate` 与 Run 键路径写启动项；`sub_402790` 解密 `ScreenRibbonsDomain` 与 `SOFTWARE\Microsoft\Windows\CurrentVersion\Screensavers\ScreenRibbonsDomain`，`RegQueryValueExA` 读该值，长度不足时把硬编码 C2 域名 `general-second.org-help.com` 写入，兼作 C2 配置暂存与屏保属性篡改（文章表述为「达到自启动和修改屏保属性」）。
- **主机指纹**：`sub_401580` 用 `GetAdaptersInfo` 取网卡/网关/IP，`GetVolumeInformationA("C:\\")` 取卷序列号，失败则用 `GetTickCount` 补随机；`sub_401770` 用 `GetVersion`+`GetNativeSystemInfo` 取系统版本与位数，`sprintf("%d.%d : %d.%d|%d|%s\n", ...)` 拼成形如 `6.1 : 9.95|5|v1.0` 的指纹串。
- **C2 信标**：网络线程 `sub_932F30` 设置请求头（UA 伪装 Chrome/60）、协议与 `HTTP/1.1`，`sub_931890` 对指纹做 Base64，`InternetConnectA`+`HttpOpenRequestA` 以 GET 请求 `http://general-second.org-help.com/dl_ex1.png?m=701CE78EC02D&NOTE=<base64(指纹)>`——脏数据藏在「下载图片」的查询串里；`NOTE` 实际为该机 OS 版本/位数/版本号指纹（如 `Ni4xIDogOS45fDV8djEuMAo=` 解出 `6.1 : 9.95|5|v1.0`）。
- **取指令与执行**：`sub_931AA0` 用 `GetSystemDirectoryA` 取系统目录、`GetTempPathA`/`GetTempFileNameA` 在 `%TEMP%` 下拼出 `tmp.LOG` 临时文件；用 `strtok` 按 `|`/`!` 切分服务器下发的字符串，按前缀区分任务（`tiger`/`lion` 等动物名），追加 `(月-日 时-分-秒)` 时间戳后缀，再访问 `http://%s/%s?fn=%s` 把本机信息发给服务器并取回参数，`sprintf("cmd /c %s >%s", ...)` 经 `CreateProcessA` 执行并把输出重定向到临时文件，`Sleep(0x7D0)` 后 `CreateFileA` 读回输出回传；`rundll32.exe` 被用作加载载体的入口。字符串中出现 tiger、wolf、lion 等动物名是 Kimsuky 家族样本的典型标记。

## 触发条件

- 受害者运行伪装成 `ESET Update` 的可执行文件（本样本 MD5 `ae986dd436082fb9a7fec397c8b6e717`）；
- 普通用户权限即可：写 `%APPDATA%`、写 HKCU Run 键/屏保项、出网访问 C2；
- C2 `general-second.org-help.com` 可达（威胁情报标记为 Kimsuky/APT 相关基础设施，注册信息指向 KR）；
- 主机无同名互斥体 `GoogleUpdate_01`（否则样本静默退出）。

## 利用步骤

1. 执行伪装成 ESET 升级程序的主样本（无壳 PE）；
2. `CreateMutexA("GoogleUpdate_01")` 单实例检查通过后，解密字符串并 `LoadLibraryA`+`GetProcAddress` 动态解析 WinINET/urlmon/kernel32 敏感 API；
3. 自拷贝到 `%APPDATA%\eset_update.exe`，写 HKCU Run 键 `eset_update`，弹「安装成功」假窗口；
4. 采集网卡/IP、磁盘卷序列号、系统版本与位数，Base64 编码进 `NOTE` 参数，GET `http://general-second.org-help.com/dl_ex1.png?m=701CE78EC02D&NOTE=...` 回传；
5. 将 C2 域名写入 `Screensavers\ScreenRibbonsDomain` 与 Run 键 `GoogleUpdate` 辅助持久化/配置；
6. 请求服务器获取指令（`http://%s/%s?fn=%s`），按 `tiger`/`lion` 等动物前缀分派，`cmd /c <命令> > %TEMP%\tmp.LOG` 执行并回读输出；`rundll32.exe` 作为后续载荷宿主。

## PoC

字符串解密最小复刻（每个字符 -5，仅演示算法，不含样本）：

```python
def dec(s: str) -> str:
    return ''.join(chr(ord(c) - 5) for c in s)

print(dec("XhwjjsWnggtsxItrfns"))  # ScreenRibbonsDomain
print(dec("LttlqjZufjy"))          # GoogleUpdate
```

关键 IOC / 行为点：

```text
MD5:  ae986dd436082fb9a7fec397c8b6e717
C2:   general-second.org-help.com
URI:  /dl_ex1.png?m=701CE78EC02D&NOTE=<base64("6.1 : 9.95|5|v1.0\n")>
Mutex: GoogleUpdate_01
Files: %APPDATA%\eset_update.exe ; %TEMP%\tmp.LOG
Reg:  HKCU\Software\Microsoft\Windows\CurrentVersion\Run\eset_update
      HKCU\Software\Microsoft\Windows\CurrentVersion\Run\GoogleUpdate
      HKCU\Software\Microsoft\Windows\CurrentVersion\Screensavers\ScreenRibbonsDomain
```

## 变体与关联

- 关联：动态解析隐藏导入表的一般手法见 [[pentest-c2-go-dynamic-loadlibrary-getprocaddress-iat-hide]]；在调试器中用 GetProcAddress 断点捕获隐藏 API 见 [[code-analysis-dynamic-debugging-getprocaddress-breakpoint-hidden-api]]；System32 通配 + 哈希匹配的变体见 [[code-analysis-reverse-obfuscation-wildcard-dll-crc32-resolution]]。
- 关联：屏幕保护持久化家族手法见 [[pentest-persistence-windows-screensaver-registry-backdoor]]（本项目改 `SCRNSAVE.EXE`，本样本改写 `ScreenRibbonsDomain` 存放 C2 域名，键与效果不同）。
- 关联：同族 Kimsuky 协议分析见 [[pentest-c2-kimsuky-powershell-backdoor-rc4-c2-protocol-reimplementation]]、[[pentest-c2-linux-gomir-http-polling-s-prefix-base64-byte-add]]；本样本为该家族 Windows 伪 ESET 投递的一支。
- 变体：字符串偏移量、C2 域名、动物名列表（tiger/wolf/lion…）、`m=` 标识与 `NOTE` 指纹格式均可按样本替换；持久化可能只保留 Run 键或只保留屏保项。

## 检测与防御

- 检测：`%APPDATA%` 下出现与安全软件同名的可执行文件（`eset_update.exe`）并创建 HKCU Run 键；`Screensavers\ScreenRibbonsDomain` 值被改写为外部域名；进程读取卷序列号/网卡信息后立刻 HTTP GET 形如 `/dl_ex1.png?m=...&NOTE=<base64>` 的图片路径；随后 `rundll32.exe`/`cmd /c` 子进程及 `%TEMP%\tmp.LOG` 文件写入。
- 检测：对 Run 键值名做基线（`eset_update`、`GoogleUpdate` 非常规值名）；监控 HKCU Run 与屏保项的写入组合；EDR 规则可用「Run 键写入 + 同进程访问 C2 + rundll32 子进程」序列。
- 防御：邮件/下载网关拦截伪装安全软件更新的可执行文件；限制普通用户对 Run/屏保注册表项的写入；阻断对已知 C2 域名与仿冒域名（`*.org-help.com` 模式）的出网；ATP/威胁情报联动 Kimsuky 域名标签。
