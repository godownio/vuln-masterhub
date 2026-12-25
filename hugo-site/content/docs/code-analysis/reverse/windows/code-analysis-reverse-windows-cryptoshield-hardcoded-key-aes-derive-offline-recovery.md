---
id: code-analysis-reverse-windows-cryptoshield-hardcoded-key-aes-derive-offline-recovery
title: CryptoShield 勒索加密与离线密钥恢复：硬编码 RSA 公钥 blob（RC4 混淆）经 SHA-256 + CryptDeriveKey 派生 AES-256 密钥，断网受害机可提取密钥解密
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cryptoshield-hardcoded-key-sha256-keyderive-aes-offline-recovery
tags:
- ransomware
- windows
- reverse
- cryptoshield
- aes-256
- rsa
- cryptoapi
- hardcoded-key
- recovery
- file-encryption
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1529
  verified_at: '2026-12-22T12:05:21+08:00'
  notes: 已对照原文核对：硬编码 RSA 公钥 blob 十六进制（0x114 字节 PUBLICKEYBLOB）、RC4 密钥、SHA-256+CryptDeriveKey(CALG_AES_256)+CryptDecrypt 的 EncryptDecrypt 代码、三遍按大小遍历、ROL7 用户 ID、ExcelFavorite.acl 覆写删除均与原文一致；在线分支恢复边界已改为原文可支撑的表述；厂商名与利用包名未入卡，无网络 IOC。原文 24 处图片为空链接，卡未依赖图内细节。dedup 为 new（无重复/疑似重复），与 CryptoAPI 通用加密恢复卡、Cryptomix 变种卡非同一条链。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-cryptoshield-hardcoded-key-aes-derive-offline-recovery/
draft: false
kb_aliases:
- CryptoShield 勒索
- CryptoShield 解密
- ExcelFavorite.acl
- 离线硬编码密钥恢复
- CryptDeriveKey AES-256
- ROL7 用户标识
- 勒索三遍按大小加密
- 硬编码 RSA 公钥 blob
---

## 一句话结论

CryptoShield 用 AES-256 加密文件，其 AES 密钥并非 RSA 解密所得，而是对 RSA 公钥 blob 前 0x114 字节做 SHA-256 再 `CryptDeriveKey(CALG_AES_256)` 派生：能连 CC 时程序现生成密钥对、把公钥经 RC4 混淆写入 `ExcelFavorite.acl` 上传后覆写两次并删除；断网时改用样本内 RC4 混淆的硬编码公钥 blob（`OJ&*(&218u9yheIUTYEW^&Q` 解密），因此单机离线受害机可从样本提取该 key 用 CryptoAPI 直接解密恢复文件（文章附 EncryptDecrypt 源码）。

## 原理

- **加密范围**：程序不用多线程，按文件大小分三遍遍历文件系统（0-50M、50-100M、100M-256M），每遍遍历盘符 A-Z 中类型为 `DRIVE_FIXED`/`DRIVE_REMOVABLE`/`DRIVE_REMOTE`/`DRIVE_RAMDISK` 的磁盘，按扩展名列表加密、跳过特定目录；超过 256M 的文件不在三遍范围内。
- **用户标识 ID**：由 `ROL7(用户名)` 与第一个磁盘分区的卷标序列号两部分拼成。
- **在线分支（CC 可达）**：程序本地生成 RSA 密钥对，把公钥经 RC4 加密后写入 `ExcelFavorite.acl` 并上传 CC 服务器；随后两次重新生成 `ExcelFavorite.acl` 覆写，再 `DeleteFile` 删除，防止数据恢复软件找回公钥/密钥文件。
- **离线分支（CC 不可达）**：使用文件中硬编码的 RSA 公钥 blob（RC4 混淆，RC4 密钥 `OJ&*(&218u9yheIUTYEW^&Q`；解密后为 0x114 字节的 CryptoAPI `PUBLICKEYBLOB`：`06 02 00 00`+`CALG_RSA_KEYX`+`RSA1`+2048 位+e=65537）。
- **AES 密钥派生（可恢复的关键）**：对遍历到的文件调用加密函数（参数：RSA 密钥 blob、文件内容 buf、文件大小、密文长度），把该 RSA blob 作为 AES-256 的密钥材料；解密程序显示实际派生路径为 `CryptCreateHash(CALG_SHA_256)` → `CryptHashData(keyblob, 0x114)` → `CryptDeriveKey(CALG_AES_256=0x6610)` → `CryptDecrypt`。因为密钥只依赖公钥 blob，离线场景的硬编码 blob 就是可提取的"解密密钥"。
- **持久化与反恢复**：写两个注册表开机启动项；删除系统备份，阻止用户恢复系统。
- **恢复边界**：在线分支中密钥文件（公钥 blob）已被覆写删除、样本内无硬编码 key 可提取，无法恢复；离线分支中密钥文件（硬编码 blob）就在样本里，可提取后解密。

## 触发条件

- 恢复前提：受害机断网或 CC 服务器失效，样本走了硬编码密钥分支（未成功生成/上传在线密钥）。
- 能拿到样本文件以提取硬编码 key blob（或已知其十六进制）。
- 待恢复文件由该 CryptoShield 变种加密。

## 利用步骤

1. 在样本中定位 RC4 混淆的硬编码 RSA key blob（RC4 密钥 `OJ&*(&218u9yheIUTYEW^&Q`），RC4 解密得到 0x114 字节 `PUBLICKEYBLOB`（`RSA1`，2048 位）。
2. 把该 blob 保存为 keyfile（文章给出十六进制，见 PoC）。
3. 用文章附带的 EncryptDecrypt 程序解密：`EncryptDecrypt keyfile encrypted_file plain_file`。
4. 程序内部：读 keyfile 与密文 → `CryptCreateHash(CALG_SHA_256)` → `CryptHashData(phHash, pbRsaContent, 0x114, 0)` → `CryptDeriveKey(hCryptProv, 0x6610, phHash, CRYPT_EXPORTABLE, &hKey)` → `CryptDecrypt(hKey, 0, 1, 0, pbData, &dwDataLen)` → 写出明文。
5. 对多个文件重复；解密前后对比验证。

## PoC

硬编码 RSA 公钥 blob 十六进制（0x114 = 276 字节，`RSA1`/2048 位 PUBLICKEYBLOB）：

```text
06 02 00 00 00 A4 00 00 52 53 41 31 00 08 00 00
01 00 01 00 F3 18 13 A2 19 C1 39 C0 77 F2 97 6C
7E 09 32 52 AF 64 05 3E 49 90 07 C6 4C 18 22 0E
03 C5 9B 44 73 BA 35 EA C1 1B 38 1B 4F 09 D2 A0
16 60 41 FB A1 38 C1 C4 89 CC DE B3 92 7C 91 9F
19 6C AC 5C 94 89 9E 70 E2 AB FF 3D B8 DA 41 8A
3B 38 10 F7 B7 4B E7 94 1F D4 38 B2 5D 41 0A 77
8D F0 95 B7 0D E1 8D 5D B2 AF 28 91 78 61 DE 1F
DE CF EF F7 AA 00 EC DB 10 99 A5 52 7E 84 2B 25
B9 57 0C B7 AB 61 80 19 9A 1C BD CE 3E 30 15 A3
3D C4 68 9A 2A 00 3D 72 0E 25 DD 2B 90 8C 7C 79
85 3F 7B F6 96 C7 94 CF B3 AE 00 E3 58 DC 3C 47
84 55 3D F1 F3 04 EC 5A 05 B0 89 54 60 5D 8C 8F
1C BC 4D 5D C6 99 9B 33 09 6F A0 41 43 0C FC 26
53 70 03 F1 AE F7 83 EF 4B 7E 2F 99 C7 28 43 B0
74 7A B6 0F 83 4C 28 15 C4 95 C8 96 BB FF AE 02
03 48 8A 67 0B E6 4E AD 70 A1 17 95 D4 4C FE F0
F8 40 31 A9
```

解密关键调用（CryptoAPI）：

```c
CryptCreateHash(hCryptProv, CALG_SHA_256, 0, 0, &phHash);
CryptHashData(phHash, pbRsaContent, 0x114u, 0);
CryptDeriveKey(hCryptProv, 0x6610u, phHash, CRYPT_EXPORTABLE, &hKey);
CryptDecrypt(hKey, 0, 1, 0, pbData, &dwDataLen);
```

```text
EncryptDecrypt keyfile encrypted_file plain_file
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-cryptomix-mole66-rsa1024-pubkeyfile-guid-rename-mmap]]（Cryptomix 家族另一变种 .MOLE66：内嵌 RSA-1024 PEM + CryptoAPI 公钥导出，与本文 RC4 混淆硬编码 blob + SHA-256 派生 AES 密钥的方案不同）。
- 关联：[[code-analysis-reverse-windows-dotnet-fixed-key-sha512-aes-iv-ransomware-decrypt]]（固定密钥勒索解密思路）；[[defense-forensics-bianlian-ransomware-hardcoded-aes-cbc-offset-decrypt]]（硬编码 AES 密钥恢复）。
- 关联：[[code-analysis-reverse-windows-cryptoshield-resource-rc4-inmemory-pe-loader]]（同一 CryptoShield 样本的 RC4 资源加载器）。
- 关联：[[code-analysis-reverse-windows-ransomware-large-file-intermittent-encryption-three-128kb]]、[[code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos]]（勒索大文件加密与反恢复动作的通用卡）。
- 边界：在线分支密钥文件被覆写删除、私钥在 CC 端时无法恢复；`>256M` 文件不在加密范围；硬编码 key 若被变种更换需重新提取。

## 检测与防御

- 检测：样本含 RC4 混淆的 0x114 字节 `RSA1` 公钥 blob；字符串 `ExcelFavorite.acl`；两个 Run 键开机启动项；删除系统备份行为；勒索提示文件 `# RESTORING FILES #.HTML` / `.TXT`；按 0-50M/50-100M/100M-256M 三遍遍历磁盘与对 A-Z 盘符的递归。
- 防御/恢复：及时断网隔离受害机，阻止样本走在线密钥分支（离线分支用硬编码 key，可提取解密）；保留样本与加密文件；离线/异地备份；限制写 Run 键与删备份所需权限。
