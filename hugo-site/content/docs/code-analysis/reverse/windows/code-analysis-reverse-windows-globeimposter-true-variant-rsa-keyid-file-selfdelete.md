---
id: code-analysis-reverse-windows-globeimposter-true-variant-rsa-keyid-file-selfdelete
title: GlobeImposter .TRUE 早期变种样本行为：AppData 自拷贝 + RunOnce BrowserUpdateCheck 持久化、内存解密排除目录、CryptGenRandom 随机密钥经硬编码 RSA 公钥加密写入 %ALLUSERSPROFILE% 密钥 ID 文件、个人 ID 追加加密文件尾（.TRUE）、how_to_back_file.html 勒索页、%COMSPEC% 自删除
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: globeimposter-true-variant-rsa-keyid-file-exclusion-ransom-selfdelete
tags:
- windows
- ransomware
- reverse-engineering
- malware-analysis
- rsa
- cryptgenrandom
- persistence
- self-delete
- globeimposter
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1477
  verified_at: '2026-12-21T15:58:07+08:00'
  notes: 已对照原文与图 01/03/04/06/08/09/10/12 核对：自拷贝、RunOnce BrowserUpdateCheck、内存解密排除目录、CryptAcquireContextW/CryptGenRandom、%ALLUSERSPROFILE% 约 2KB 密钥 ID 文件、.TRUE 后缀+个人 ID 追加、how_to_back_file.html 勒索页、COMSPEC 自删除均与原文一致；已移除原文无依据的复现机 OS 表述，个人 ID 长度按图 09 更正为约 256 字节；原文密钥长度表述不一致（128 位/256 位 vs RSA-2048）已在正文标注；联系邮箱未入卡；无 CVE、未设 affected_versions；查重仅同族不同变种。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-globeimposter-true-variant-rsa-keyid-file-selfdelete/
draft: false
kb_aliases:
- GlobeImposter .TRUE 变种
- Globelmposter .TRUE 变种
- .TRUE 勒索后缀
- how_to_back_file.html
- YOUR PERSONAL ID 勒索页
- '%ALLUSERSPROFILE% 密钥 ID 文件'
- '%APPDATA% 自拷贝 RunOnce BrowserUpdateCheck'
---

## 一句话结论

GlobeImposter（原文拼作 Globelmposter）2018 年早期的 `.TRUE` 变种：运行后把自身复制到 `%LOCALAPPDATA%`/`%APPDATA%` 并在 `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce` 写 `BrowserUpdateCheck` 自启；遍历磁盘时用内存解密的目录名单（系统目录 + 多家安全/硬件厂商目录）跳过加密；用 `CryptGenRandom` 生成随机密钥并以样本内硬编码 RSA 公钥加密，密文转 ASCII 写入 `%ALLUSERSPROFILE%` 下的长十六进制名「密钥 ID 文件」；文档加密后加 `.TRUE` 后缀并把受害者「个人 ID」追加到每个加密文件末尾；各目录释放 `how_to_back_file.html`（展示 YOUR PERSONAL ID 与邮件联系方式）；收尾用 `%COMSPEC%` 执行 `cmd /c del 自身 > nul` 自删除。

## 原理

- **样本画像**：无内网传播；勒索页取消比特币钱包与洋葱网络地址，只留邮箱联系；原文称使用 RSA-2048 加密、当时无解密工具；该族最早见于 2017-05，本样本为其最新变种。
- **自拷贝（图 01/02）**：先判断 `%LOCALAPPDATA%`/`%APPDATA%` 是否存在，存在则 `PathAddBackslashW` + `PathFindFileNameW` 拼出目标路径后 `CopyFileW(pszPath, v0, 0)` 复制自身（图中目标路径为 `C:\Documents and Settings\Administrator\Application Data\a.exe`，源为桌面上的样本 `a.exe`）。
- **持久化（图 03）**：`RegOpenKeyExW(HKCU, L"...\\RunOnce", 0, 0x20019, &h)` → `RegQueryValueExW(h, L"BrowserUpdateCheck", ..., &cbData=2048)` 读旧值 → `lstrcmpiW` 比较 → 不同才 `RegCreateKeyExW(..., 0x20006, ...)` + `RegSetValueExW(..., REG_SZ, 路径, 2*lstrlenW)`；写入项为 `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce\BrowserUpdateCheck`，实现下次登录自启。
- **排除目录（图 04/05）**：运行时内存中解密出一张目录/文件名字符串表（hex 转储可见 `how_to_back_file`、`Users`、`Windows`、`Microsoft`、`Windows Defender`、`Windows Kits`、`Windows Media Player`、`Windows Phone`、`Silverlight`、`Windows Photo Viewer`、`Portable Devices`、`Windows Sidebar`、`Windows PowerShell`、`System Volume Information` 及多家安全厂商/硬件厂商目录名），遍历时 `FindFileData.dwFileAttributes & 0x10` 判为目录则递归，命中名单的目录不加密；对文件先用 `lstrcmpiW` 排除勒索信名、自身 exe 名（`PathFindFileNameW` 取），`SetFileAttributesW` 处理后进入 `CryptFileFunc` 加密。
- **密钥生成与密钥 ID 文件（图 06/07）**：`CryptAcquireContextW(&hProv, 0, 0, 1 /*PROV_RSA_FULL*/, 0xF0000000 /*CRYPT_VERIFYCONTEXT*/)` → `CryptGenRandom(hProv, dwLen, pbBuffer)` → `CryptReleaseContext`（随机数包装函数，失败返回 -60）。原文描述：随机生成 128 位密钥，用样本内硬编码公钥加密后把密文转 ASCII，写入 `%ALLUSERSPROFILE%`（`C:\Documents and Settings\All Users`）——文件名为长十六进制串、约 2 KB，即「密钥 ID 文件」（图 06：内容为一行 ASCII 十六进制串 + 二进制字节）。
- **个人 ID 与勒索页（图 08-11）**：受害者「个人 ID 序列号」写入每个加密文件末尾；加密后各目录释放 `how_to_back_file.html`（6 KB），页面展示 `YOUR PERSONAL ID`（约 256 字节十六进制串）与 `YOUR FILES ARE ENCRYPTED!`，指示发 1 个加密测试文件 + 个人 ID 到勒索页所列邮箱以获取报价与解密器，并警告不要找其它解密服务。
- **自删除（图 12）**：`GetModuleFileNameW` 取自身路径 + `GetEnvironmentVariableW(L"COMSPEC")` + `lstrcatW` 拼 `/c del <自身> > nul` → `ShellExecuteExW`（`nShow=0`、`fMask=0x40`）→ cmd 删自身（详见 [[code-analysis-reverse-windows-comspec-shell-executeex-self-delete]]）。

## 触发条件

- Windows 主机直接运行样本（不依赖网络传播）；普通用户权限即可写 `%LOCALAPPDATA%`/`%APPDATA%`、HKCU RunOnce 与 `%ALLUSERSPROFILE%` 下文件。
- 待加密目录/文件对当前用户可写。
- 分析侧：动态跟踪需在解密后查看内存明文（排除名单、公钥）；注意运行样本会真实改写文件。

## 利用步骤

1. 观察自拷贝：`GetEnvironmentVariableW(APPDATA/LOCALAPPDATA)` → `PathFindFileNameW`/`CopyFileW`，`%APPDATA%` 出现副本。
2. 观察持久化：`RegQueryValueExW`/`RegSetValueExW` 写 `HKCU\...\RunOnce\BrowserUpdateCheck`。
3. 内存找排除名单：在字符串解密后下断，hex 查看明文（图 04 即内存中的目录字符串表）。
4. 跟随机数/密钥：跟踪 `CryptAcquireContextW`→`CryptGenRandom`→`CryptReleaseContext` 包装函数，确认随机密钥生成。
5. 查看 `%ALLUSERSPROFILE%` 下的长十六进制名文件（约 2 KB）——密钥 ID 文件；查看加密文件 `.TRUE` 后缀与末尾追加的个人 ID。
6. 查看 `how_to_back_file.html` 的 YOUR PERSONAL ID 与联系邮箱。
7. 跟踪收尾自删除：`GetModuleFileNameW` + `COMSPEC` → `ShellExecuteExW` 执行 `cmd /c del 自身 > nul`。

## PoC

无 PoC（恶意样本分析，不提供样本或可执行载荷）。行为链最小化：

```text
自拷贝:  CopyFileW(self, %LOCALAPPDATA%|%APPDATA%\<同名>)            (图 01/02)
持久化:  HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce\BrowserUpdateCheck = <副本路径>  (图 03)
排除表:  内存解密字符串表（系统目录 + 安全/硬件厂商目录 + how_to_back_file 等）           (图 04)
随机数:  CryptAcquireContextW(PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) → CryptGenRandom       (图 07)
密钥ID:  随机密钥经硬编码 RSA 公钥加密 → 转 ASCII → %ALLUSERSPROFILE%\<长十六进制文件名> (图 06)
加密:    跳过排除目录/勒索信名/自身名 → SetFileAttributesW → CryptFileFunc；文件 .TRUE + 尾部追加个人 ID (图 05/08)
勒索页:  how_to_back_file.html：YOUR PERSONAL ID（十六进制）+ 邮件联系说明                   (图 09-11)
自删除:  %COMSPEC% /c del "<自身路径>" > nul  (ShellExecuteExW, nShow=0)                    (图 12)
```

## 变体与关联

- 同族后续变种：[[code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap]]（3.0 方案：随机 GUID 作 AES 密钥 + 受害者端 RSA 密钥对 + 攻击者公钥包私钥、`C:\Users\public\<公钥 SHA256>` ID 文件、`.动物名4444` 后缀、`HOW_TO_BACK_FILES` 勒索信——与本 `.TRUE` 变种的硬编码公钥 RSA 方案不同）。
- 持久化原子卡：[[pentest-persistence-localappdata-browser-update-masquerade-runonce-browserupdatecheck]]。
- 自删除原子卡：[[code-analysis-reverse-windows-comspec-shell-executeex-self-delete]]。
- 家族指纹与处置：[[defense-incident-response-ransomware-family-fingerprint-triage]]。
- 变体：`.TRUE` 后缀为该早期变种的指纹；原文对密钥长度表述不一致（见 notes），移植别名/细节时以样本实测为准。

## 检测与防御

- 检测：文档被批量改为 `.TRUE` 后缀并出现 `how_to_back_file.html`；`%ALLUSERSPROFILE%` 下新增长十六进制文件名、约 2 KB 的文件；HKCU RunOnce 出现 `BrowserUpdateCheck`；`%APPDATA%`/`%LOCALAPPDATA%` 下的自拷贝样本；进程调用 `CryptGenRandom` 后批量改写文档；收尾 `cmd /c del 自身 > nul`。
- 防御（原文建议）：不点来源不明邮件与附件；及时打补丁；重要数据定期做非本地备份；部署终端/服务器安全防护；该族旧变种曾用 RDP 传播，建议关闭对外 RDP 并收紧 445/135/139/3389 等端口与文件共享。
- 应急：保留 `how_to_back_file.html`、`.TRUE` 加密文件与 `%ALLUSERSPROFILE%` 密钥 ID 文件供溯源/取证，勿随意删除。
