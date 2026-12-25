---
id: code-analysis-reverse-windows-cobain-ransomware-tls-callback-api-table-aes-encryption
title: Cobain 勒索样本分析：TLS 回调与回调表动态 API 解析、Crypto++ AES-256 分块加密，文件重命名 .cobain 并写 !!!READ_ME!!! 勒索信
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cobain-ransomware-tls-callback-dynamic-api-cryptopp-aes
tags:
- windows
- ransomware
- malware-analysis
- reverse-engineering
- tls-callback
- dynamic-api-resolution
- cryptopp
- aes-256
- file-encryption
- persistence
- ioc
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1245
  verified_at: '2026-12-14T11:43:07+08:00'
  notes: 已对照原文全文与31张图核对：沙箱检出2/25、KANAL BASE64/RIJNDAEL/SHA1/SHA-256 常量、TLS 回调 sub_41FF4D（fs:[2Ch]，图06）、寄存器+offset 间接调用（图05）、回调表 11 个 locale API 偏移（图12/15）、RtlWakeAllConditionVariable 回调调度（图08）、GetConsoleWindow/ShowWindow（图09）、CreateToolhelp32Snapshot 单实例（图10）、Re_Init32bitKey 32 字节随机密钥（图11）、HKLM/HKCU Run 自启动（图13）、sub_41DFFA Base64Decoder vftable（图14）、ProgramData 下 64 位十六进制 ID 文件（图16）、GetDriveTypeW 0~2 跳过（图17）、勒索信邮箱/ID/Base64 blob（图18）、.cobain/.link.cobain 改名+隐藏（图21-23）、CryptoPP::ArraySink/RandomPool（图24）、Crypto++ 异常字符串（图29）、ReadFile/WriteFile 加解密（图28/30）、010Editor 密文（图31）均一致。修正一处：原理中内存解密函数名 sub_40C0B6 按图06 实为 sub_4DC0B6，已改。原文未还原密钥封装/文件格式、无解密方法（卡片 confidence medium 合理）；恶意样本无 affected_versions；无 sources/source_url。dedup 首候选为卡自身，其余 related/new 非同链；dup-scan 无本卡 pair。未执行样本。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-cobain-ransomware-tls-callback-api-table-aes-encryption/
draft: false
kb_aliases:
- Cobain 勒索
- .cobain 后缀
- cobain_en.exe
- Cobain 样本分析
- '!!!READ_ME!!! 勒索信'
- Cobain 加密流程
---

## 一句话结论

一个 1,583,617 字节的 32 位勒索样本（cobain_en.exe，MD5 57382BDC9BC36731CAF38CC2836D6B3F）用 TLS 回调、对象表「寄存器+offset」间接调用、内存异或解密和回调表动态取 API 指针等手段对抗静态分析；运行后隐藏窗口、做单实例检测、写 HKLM/HKCU Run 自启动、在 C:\ProgramData 落一个以 64 位十六进制 ID 命名的 Base64 密钥/ID 文件，枚举固定磁盘把文件加密后重命名为「原名.cobain」（变种 .link.cobain）并设属性隐藏，每个目录写 !!!READ_ME!!! 勒索信；加密实现为静态链接的 Crypto++（KANAL 检出 Rijndael/Base64/SHA-1/SHA-256 常量），密钥材料每次随机初始化。

## 原理

- **TLS 回调**：`sub_41FF4D` 在 TLS callback 中执行（读取 `fs:[2Ch]` 的 TlsIndex），对全局 `dword_572EE4` 及 `_RTL_CRITICAL_SECTION` 相关数据做检测，使部分反调试/环境检查先于主逻辑运行。
- **间接调用混淆**：内部函数不直接调用，而是从对象/回调表中按「寄存器 + 偏移」取函数指针执行（IDA 伪代码形如 `(*(v2)[16])(v2)`、`(*v11)[8]`），交叉引用断裂，干扰静态分析。
- **回调表动态解析 API**：运行期在内存中填充函数指针表，调用点不出现导入名。原文提取到的表项包括 AreFileApisANSI、CompareStringEx、EnumSystemLocalesEx、GetDateFormatEx、GetLocaleInfoEx、GetTimeFormatEx、GetUserDefaultLocaleName、IsValidLocaleName、LCMapStringEx、LCIDToLocaleName、LocaleNameToLCID 等 locale 类 API，以正常 API 名做掩护规避静态查杀。
- **内存解密与调度**：初始化变量后在内存中异或解密数据（TLS 回调中调用的 `sub_4DC0B6` 等），静态看不到明文字符串；用 `RtlWakeAllConditionVariable` 唤醒等待线程、参数为回调指针来调度后续逻辑。
- **隐藏窗口**：`GetConsoleWindow` + `ShowWindow(hwnd, 0)` 隐藏控制台。
- **单实例检测**：`CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS=2)` 遍历进程，与自身 exe 名比较，已存在则退出。
- **持久化**：向 HKLM 与 HKCU 的 `Software\Microsoft\Windows\CurrentVersion\Run` 写自启动项，值为自身 `.bin` 副本路径加 64 位十六进制 ID 参数（原文实例：`"C:\Users\Desktop\cobain_en.exe.bin" 2253bb7a...c1225833`）。
- **ID/密钥落地**：在 `C:\ProgramData` 创建以同一 64 位十六进制 ID 命名的文件并写入 Base64 数据；勒索信内嵌同一 ID 与 Base64 blob（受害者标识/密钥材料），两者可互相关联。
- **盘符筛选**：`GetLogicalDriveStringsA` 枚举逻辑盘，`GetDriveTypeW` 返回 0~2（未知、可移动磁盘、软盘）的跳过，其余盘符拼接根路径遍历。
- **文件加密链**：遍历目录 → `CreateFileW` 打开源文件 → `GetFileType` 判断跳过字符设备 → `ReadFile` 分块读取 → 加密函数（Crypto++：Base64Decoder/ArraySink/ArraySource/RandomPool、Win32FileLock，`HashTransformation: can't truncate a byte digest` 等异常字符串可佐证）→ `WriteFile` 写回 → `MoveFileExW(COPY_ALLOWED)` 重命名为「原名.cobain」→ `GetFileAttributesExW`/`SetFileAttributesW` 修改文件属性（隐藏/只读）→ 目录下创建 `!!!READ_ME!!!` 勒索信。
- **加密算法结论**：样本静态链接 Crypto++，KANAL 检出 BASE64 table、RIJNDAEL S/S-inv 盒、SHA1 Compress、SHA-256/512 mixing 常量；用 `Re_Init32bitKey` 初始化 32 字节（AES-256）随机密钥，共两组随机密钥。原文未完整还原密钥封装与文件格式，未给出解密方法（作者自述算法分析不系统）。
- **勒索信内容**：英文，称所有文件已被加密、扩展名为 .cobain，要求按指示联系；邮箱 `cobain.ransom@protonmail.com`、`coin.rans@cock.li`，附受害者 ID 与 Base64 串。

## 触发条件

- 在 Windows 环境执行该家族 PE32 样本（cobain_en.exe 及短期迭代的多个变种，原文称约 20 家不同规模公司被勒索）；样本对系统盘/固定盘有写权限、ProgramData 可写。
- 样本为静态链接 Crypto++ 的 VC++ 程序，KANAL 可检出 Rijndael/Base64/SHA 常量；静态字符串经过内存解密，直接搜 IOC 字符串往往无果。
- 分析侧：需要用动态调试（OD/x64dbg）在 `RtlWakeAllConditionVariable`、加密函数、`WriteFile`/`MoveFileExW` 等位置下断，才能还原运行时解密数据与加密链。

## 分析/复现步骤

1. 沙箱运行样本，观察进程行为：文件批量重命名 `.cobain`、注册表 Run 写入、ProgramData 下 64 位十六进制 ID 文件、各目录 `!!!READ_ME!!!`。
2. 用 KANAL 扫加密常量（BASE64/RIJNDAEL/SHA1/SHA-256），判定静态链接 Crypto++ 及所用算法族。
3. IDA 查看 TLS 回调（`fs:[2Ch]`）与「寄存器+offset」间接调用表，标出回调表动态解析的 API 集合。
4. 动态调试：在 `RtlWakeAllConditionVariable` 断点观察回调指针；在 `CreateFileW`/`ReadFile`/加密函数/`WriteFile`/`MoveFileExW` 下断，确认「读取→加密→写回→改名 .cobain→设属性→写勒索信」全链，并从内存提取 Base64 密钥/ID blob。
5. 关联 IOC：ProgramData 的 ID 文件名与勒索信中的 ID/Base64 串一致，可作为同案样本关联依据。

## PoC

无独立 PoC（恶意样本分析，未在本地执行样本）。可复用 IOC：

```text
样本:   cobain_en.exe / cobain_en.exe.bin（PE32, 1583617 bytes）
MD5:    57382BDC9BC36731CAF38CC2836D6B3F
SHA1:   F7BEA0374A2420224BDDD6B3FFBF6989B6599267
CRC32:  BD99E9C7
加密后缀: .cobain（变种 .link.cobain）
勒索信: !!!READ_ME!!!（含 cobain.ransom@protonmail.com / coin.rans@cock.li 与 64 位十六进制 ID）
落地:   C:\ProgramData\<64 位十六进制 ID>（Base64 数据）
自启动: HKLM/HKCU\Software\Microsoft\Windows\CurrentVersion\Run → <自身 .bin 路径> <ID 参数>
```

## 变体与关联

- 同类勒索样本分析：[[code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics]]（运行时字符串解密 + RSA 密钥 + 多线程加密 + 删卷影/清日志 BAT）；加密方案分析：[[code-analysis-reverse-windows-swift-ransomware-x25519-xchacha20-file-encryption]]。
- 家族归因与解密渠道：[[defense-incident-response-ransomware-family-fingerprint-triage]]（按后缀/勒索信/释放路径比对）。
- 变体：原文指出该勒索短期迭代多个变种；后缀有 `.cobain` 与 `.link.cobain`；非最新变种可尝试 360 解密大师等公开解密工具。

## 检测与防御

- 检测：ProgramData 下 64 位十六进制名文件；Run 键出现指向 `.bin` 副本的异常自启动；进程遍历快照做单实例检查、`RtlWakeAllConditionVariable` 回调调度与 `ShowWindow` 隐藏窗口；文件批量改名 `.cobain` 并写 `!!!READ_ME!!!`；内存/静态扫描 Crypto++ Rijndael S 盒与 `HashTransformation` 异常字符串；比对样本哈希 IOC。
- 防御：及时打补丁、关闭被滥用的 135/445 端口；更新杀毒库并定期查杀；重要数据多节点备份；加强人员安全意识（垃圾邮件、共享传输、下载执行）防钓鱼与水坑；对非最新变种可用公开解密工具（如 360 解密大师）尝试恢复。
