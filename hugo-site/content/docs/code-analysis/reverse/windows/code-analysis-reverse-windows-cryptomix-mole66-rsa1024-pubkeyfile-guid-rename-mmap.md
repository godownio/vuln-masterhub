---
id: code-analysis-reverse-windows-cryptomix-mole66-rsa1024-pubkeyfile-guid-rename-mmap
title: Cryptomix .MOLE66 变种加密方案：内嵌 RSA-1024 公钥（公钥文件优先、缺失回退内嵌 PEM）+ CryptoAPI PROV_RSA_AES；CoCreateGuid 字段乘算生成 32 位 hex 随机名 + .MOLE66 后缀；大文件 CreateFileMapping/MapViewOfFile 映射加密，跳过系统文件/已加密文件/勒索信
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cryptomix-mole66-rsa1024-guid-rename-mmap-encrypt
tags:
- ransomware
- windows
- reverse
- cryptomix
- rsa
- cryptoapi
- file-encryption
- mole66
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1468
  verified_at: '2026-12-21T10:28:33+08:00'
  notes: 已对照原文与全部 17 张图核对：内嵌 RSA-1024 PEM 与公钥文件读回回退（img11）、PROV_RSA_AES CryptGenKey/CryptExportKey(PUBLICKEYBLOB)（img16）、FindFirstFileW 跳过名单与 CreateThread/WaitForSingleObject（img14）、CoCreateGuid 字段乘算改名与 CreateFileMappingW/MapViewOfFile(0x2DC6C0) 大文件分支（img15）均一致；审核时将勒索邮箱 IOC 去活为 alpha2018a[@]aol[.]com。dedup 复核 top related 为其他家族/其他机制卡（0.9087/0.9349）与同一样本另一张卡（0.9061），非同链重复。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-cryptomix-mole66-rsa1024-pubkeyfile-guid-rename-mmap/
draft: false
kb_aliases:
- Cryptomix 勒索
- MOLE66 后缀
- _HELP_INSTRUCTIONS_.TXT 勒索信
- RSA1024 公钥文件 保存与读取
- GUID 乘算 随机文件名
- 内存映射 大文件加密
---

## 一句话结论

Cryptomix 家族的 `.MOLE66` 变种把 RSA-1024 公钥以 PEM 形式内嵌在样本中，并先“写公钥文件 → 读回 → 读不到 `-----` 就回退内嵌 PEM”（原文称公钥保存与读取/对比）；加密相关函数用 CryptoAPI 的 “Microsoft Enhanced RSA and AES Cryptographic Provider” 调 `CryptGenKey` + `CryptExportKey(PUBLICKEYBLOB)`；对每个文件先跳过 `.MOLE66`、`ntldr/NTLDR`、`NTDETECT.COM`、`Desktop`、勒索信等名字，再用 `CoCreateGuid` 把 GUID 各字段相乘拼出 `%08X%08X%08X%08X.MOLE66` 新名；较大文件走 `CreateFileW → CreateFileMappingW → MapViewOfFile(0x2DC6C0)` 的映射分块路径调用 `_CryptFunction` 加密。

## 原理

- **公钥来源（公钥文件优先、内嵌 PEM 兜底）**：`_Write_Pub_Key_To_File()` 写公钥文件 → `_Read_Pub_Key_From_File((void **)&lpString1)` 读回 → `if (!StrStrA(lpString1, "-----")) lstrcpyA(u8, "-----BEGIN PUBLIC KEY----- MIGfMA0GCSq...IDAQAB -----END PUBLIC KEY-----")`。也就是读回字符串里没有 PEM 标记（文件缺失/无效）时，用内嵌的 RSA-1024 公钥（base64 以 `MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCpEnzY...` 开头）覆盖缓冲区。原文把这一步表述为“RSA1024 公钥的保存与读取……如果用户电脑中存在公钥文件则进行读取加密公钥，再进行公钥对比”。
- **CryptoAPI 调用（原文图 15 反编译）**：`CryptAcquireContextW(&phProv, 0, L"Microsoft Enhanced RSA and AES Cryptographic Provider", 0x18, 0)`（0x18=PROV_RSA_AES；失败再带 `8`=CRYPT_NEWKEYSET 重试）→ `CryptGenKey(phProv, 1, 0x4000, &phKey)` → `CryptExportKey(phKey, 0, 6, 0, 0, v2)`（6=PUBLICKEYBLOB，先取长度）→ `CryptExportKey(phKey, 0, 6, 0, v4, v2)` 导出公钥 blob，最后 `CryptDestroyKey`/`CryptReleaseContext`。文章称该变种“采用 RSA1024 加密算法”。原文未给出 `_CryptFunction` 内部（对称层、密文附加/密钥封装位置）的细节。
- **不加密的跳过名单**（`FindFirstFileW` 遍历时过滤）：目录（`dwFileAttributes & 0x10`）、`.`/`..`，以及名字包含 `_HELP_INSTRUCTIONS_.TXT`、`ntldr`/`NTLDR`、`.MOLE66`/`.mole66`、`NTDETECT.COM`/`ntdetect.com`、`Desktop`/`DESKTOP` 的条目——保证系统可启动、避免二次加密。
- **新文件名生成**：`SetFileAttributes(&FileName, 0x20)` 去属性 → 名字已含 `.MOLE66`/`.mole66` 则返回 → `CoCreateGuid(&pguid)` → `wsprintfW(&NewFileName, L"%s%08X%08X%08X%08X.MOLE66", &v36, pguid.Data1*pguid.Data2, pguid.Data2*pguid.Data3, pguid.Data1, &pguid.Data4[pguid.Data2*pguid.Data3])`：把 GUID 字段乘算后拼 4 组 `%08X`，即把原文件改名为 32 位十六进制随机串 + `.MOLE66`（截图目录为 `0F3B822A3DAB8D0A867BA941403560D2.MOLE66` 这类名字）。
- **大文件分支**：`if (v1 - 1 > 0x2DC6BF)`（文件大于 0x2DC6C0≈3MB）且 `v1 >= 0x77359400` 时：`CreateFileW(0xC0000000, share=3, OPEN_EXISTING, 0x80)` → `CreateFileMappingW(..., PAGE_READWRITE(4), 0, 0, 0)` → `MapViewOfFile(v19, 6, 0, 0, 0x2DC6C0)`，分配 0x75 与 0x12C 字节缓冲、`_CryptFunction` 处理后再写回；小文件走普通读写分支。
- **逐文件线程与长路径**：`CreateThread(0, 0, CryptThread, &String1, 0, 0)` + `WaitForSingleObject(h, 0xFFFFFFFF)`（全局计数 `dword_40DD78 == 20` 门控）；递归参数为 1 时用 `wsprintfW(L"\\\\?\\%s", ...)` 加 `\\?\` 长路径前缀绕过 MAX_PATH。
- **同一样本的其他动作（背景）**：自拷贝到 `C:\ProgramData\BCC6F26321.exe`（值名/文件名 `BC%08X` 格式的哈希）并写 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 与 `RunOnce`；`CreateMutexW("C6F26321_M66")` 防多开；`ShellExecuteW("cmd", "/C sc stop VVS")`、`cmd /C vssadmin.exe Delete Shadows /All /Quiet`、`cmd /C bcdedit /set {default} recoveryenabled No`、`cmd /C bcdedit /set {default} bootstatuspolicy ignoreallfailures`；勒索信 `_HELP_INSTRUCTIONS_.TXT`（文案与邮箱先 ROT13 式 `_DecryptString` 还原，含勒索邮箱 alpha2018a[@]aol[.]com）。

## 触发条件

- 目标为 Windows 主机，样本以当前用户/管理员权限运行，能读写用户文档与共享目录。
- 能调用 CryptoAPI（advapi32 加密服务）与管理员级命令（删卷影、bcdedit 生效需管理员）。
- 分析侧：需要虚拟机+调试器（IDA/x64dbg）对照反编译片段与目录样本；原文未提供可运行样本或完整加密函数体。

## 利用步骤

1. 样本画像：PE 样本落地后先自拷贝到 `%ProgramData%`（`SHGetSpecialFolderPathW` CSIDL 35）并用 `BC%08X` 值名写 Run/RunOnce，互斥体 `C6F26321_M66` 防重入。
2. 加密前清理：`sc stop VVS` 停备份服务、`vssadmin Delete Shadows /All /Quiet` 删卷影、`bcdedit` 关恢复与忽略启动失败。
3. 公钥准备：`_Write_Pub_Key_To_File` 写文件 → `_Read_Pub_Key_From_File` 读回 → 无 PEM 标记时回退内嵌 RSA-1024 PEM；随后 CryptoAPI `CryptGenKey`/`CryptExportKey(PUBLICKEYBLOB)`。
4. 遍历：`FindFirstFileW` 过滤目录与跳过名单，逐文件 `CreateThread(CryptThread)` + `WaitForSingleObject`。
5. 改名与加密：`CoCreateGuid` 字段乘算拼 `%08X%08X%08X%08X.MOLE66`；大文件 `CreateFileMappingW` + `MapViewOfFile(0x2DC6C0)` 分块 `_CryptFunction`，小文件普通读写。
6. 每个目录写 `_HELP_INSTRUCTIONS_.TXT`（解密后的中英文勒索文案 + 联系邮箱 alpha2018a[@]aol[.]com）。

## PoC

无 PoC（样本分析类，不提供可执行载荷）。原文给出的关键反编译片段（最小整理）：

```c
// 公钥：写文件、读回，无 "-----" 则回退内嵌 PEM
_Write_Pub_Key_To_File();
lpString1 = (LPSTR)GlobalAlloc(0x40, 0x200u);
_Read_Pub_Key_From_File((void **)&lpString1);
if (!StrStrA(lpString1, "-----"))
    lstrcpyA(lpString1, "-----BEGIN PUBLIC KEY----- MIGf...IDAQAB -----END PUBLIC KEY-----");

// CryptoAPI：PROV_RSA_AES + CryptGenKey + CryptExportKey(PUBLICKEYBLOB)
CryptAcquireContextW(&phProv, 0, L"Microsoft Enhanced RSA and AES Cryptographic Provider", 0x18u, 0)
 || CryptAcquireContextW(&phProv, 0, L"Microsoft Enhanced RSA and AES Cryptographic Provider", 0x18u, 8u);
CryptGenKey(phProv, 1u, 0x4000u, &phKey);
CryptExportKey(phKey, 0, 6u, 0, 0, v2);          // 取长度
CryptExportKey(phKey, 0, 6u, 0, v4, v2);         // 导出公钥 blob

// 跳过名单 + GUID 字段乘算改名
if (StrStrW(&String2, L".MOLE66") || StrStrW(&String2, L".mole66")) return 0;
CoCreateGuid(&pguid);
wsprintfW(&NewFileName, L"%s%08X%08X%08X%08X.MOLE66", &v36,
          pguid.Data1 * pguid.Data2, pguid.Data2 * pguid.Data3, pguid.Data1,
          &pguid.Data4[pguid.Data2 * pguid.Data3]);

// 大文件：映射 0x2DC6C0 字节
v19 = CreateFileMappingW(v18, 0, 4u, 0, 0, 0);
lpBaseAddress = MapViewOfFile(v19, 6u, 0, 0, 0x2DC6C0u);
```

IOC：`.MOLE66` / `.mole66` 后缀、`_HELP_INSTRUCTIONS_.TXT`、勒索邮箱 `alpha2018a[@]aol[.]com`（去活）、`C:\ProgramData\BCC6F26321.exe`（`BC%08X.exe` 形态）、互斥体 `C6F26321_M66`、硬编码 RSA-1024 PEM（`MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCpEnzY...`）。

## 变体与关联

- 关联 [[code-analysis-reverse-windows-ransomware-wnetopenenum-share-encrypt-drivetype-loop]]：同一样本的加密范围（盘符 + 网络共享枚举），本卡为加密方案/改名/跳过规则。
- 关联 [[code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap]]：同族“GUID + RSA + 受害者唯一 ID”思路的 GlobeImposter 3.0；本卡用 GUID 乘算仅生成随机文件名。
- 关联 [[code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes]]、[[code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock]]：其他勒索家族的 RSA/密钥方案。
- 关联 [[defense-incident-response-ransomware-pre-encryption-cleanup]]：本样本的 vssadmin/bcdedit/sc stop VVS 清理动作属该卡已覆盖的通用前置清理。
- 变体：Cryptomix 家族历史上加密后缀有 XZZX、X1881、SHARK、SYSTEM 等数十种，勒索邮箱随变种更换。
- 边界：原文未给出 `_CryptFunction` 完整实现与对称层细节；`v1 >= 0x77359400` 的大文件分支条件为反编译原样，实际语义需以样本为准。

## 检测与防御

- 检测：`_HELP_INSTRUCTIONS_.TXT` 与 `.MOLE66` 后缀文件；32 位 hex 随机文件名；程序调用 CryptoAPI RSA 生成/导出 + 对大量文件 `SetFileAttributes` 去属性并改名；子进程 `vssadmin Delete Shadows`、`bcdedit`、`sc stop VVS`；`C:\ProgramData\BC*.exe` 与 HKCU Run/RunOnce 的 `BC%08X` 值；互斥体 `*_M66`。
- 防御：离线/异地备份、卷影副本不可被普通账户删除、限制管理员权限令牌、保留 `_HELP_INSTRUCTIONS_.TXT` 与加密样本作取证、EDR 监控批量文件重命名与 CryptoAPI 调用链。
