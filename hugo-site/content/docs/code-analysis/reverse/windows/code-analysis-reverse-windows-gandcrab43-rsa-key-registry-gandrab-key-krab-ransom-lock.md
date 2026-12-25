---
id: code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock
title: GandCrab V4.3 密钥与赎金信息：XOR 5+Salsa20 解出 RSA1 公钥、CryptExportKey 导出 RSA2 私钥存 HKCU\SOFTWARE\keys_data\data，KRAB-DECRYPT.txt 把 {USERID} 填成 ransom_id 并附 BEGIN GANDCRAB KEY，.lock 记感染时间，后缀 .KRAB
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock
tags:
- windows
- ransomware
- malware-analysis
- rsa
- registry
- salsa20
- ransom-note
- file-encryption
- gandcrab
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T19:01:45+08:00'
  notes: 已对照原文与图 28/29、44-57、61 核对：XOR 5+Salsa20 解 RSA1 公钥（0x190000）、CryptExportKey 类型 7→RSA2 私钥 0x015B0000、RegCreateKeyExW HKCU\SOFTWARE\keys_data\data 的 public/private、{USERID}→ransom_id 替换、WriteFile 0x200E 字节 KRAB-DECRYPT.txt、$Recycle.Bin 下 .lock（截图 1a9e9edf1a9e993719.lock，随机 hex 名）、wsprintfW %s.KRAB+MoveFileW 均一致；修正：误记的 GANDRAB 统一为 GANDCRAB（img 48/61）、RAS1→RSA1、Base64 材料首段按图更正为 lAQAPaHS…、.lock 不再写死 16 位、.onion 地址已去活为 hxxp＋[.] 形式；未复现
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock/
draft: false
kb_aliases:
- GandCrab 密钥注册表
- HKCU\SOFTWARE\keys_data\data
- GANDCRAB KEY
- BEGIN GANDCRAB KEY
- KRAB-DECRYPT.txt
- .KRAB 后缀
- '{USERID} ransom_id'
- $Recycle.Bin .lock 感染时间
- '---= GANDCRAB V4 =---'
- '@hashbreaker Salsa20'
---

## 一句话结论

GandCrab V4.3 先对 0x114 字节硬编码数据做 XOR 5，再用 Salsa20（key 串 "@hashbreaker Daniel J. Bernstein let's dance salsa <3"）解出 2048 位 RSA1 公钥；随后以硬编码数据为 key 生成 RSA 密钥对并用 advapi32.CryptExportKey 导出 RSA2 私钥 blob，把 public(RSA1)/private(RSA2) 两枚 REG_BINARY 写入 `HKCU\SOFTWARE\keys_data\data`；勒索信把 `{USERID}` 替换成 ransom_id（示例 4cccd561a9e9938）、将私钥 Base64 材料拼进 `---BEGIN GANDCRAB KEY---` 区块写进每个目录的 KRAB-DECRYPT.txt，用 `C:\$Recycle.Bin\<SID>\` 下的隐藏 .lock 记录感染时间，加密后把文件改名加 `.KRAB` 后缀。

## 原理

- **公钥还原（img 28/29）**：`byte_4170B0` 起 0x114 字节循环 `^= 5`；`sub_408E50(..., "@hashbreaker Daniel J. Bernstein let's dance salsa <3", 0x1F)` 派生 Salsa20 密钥；`sub_40500C(..., 256)` / `sub_405099` 为 Salsa20 加解密；VirtualAlloc(0, 0x114, 0x3000, 4) 后解出 0x190000 处的 RSA1 公钥：`06 02 00 00 00 A4 00 00 52 53 41 31 ... 01 00 01 00 ...`（PUBLICKEYBLOB，RSA1 魔数，2048 位，e=0x10001）。
- **导出私钥（img 44）**：调用 `advapi32.CryptExportKey`，输出缓冲区 0x015B0000 处 blob 头 `07 02 00 00 00 A4 00 00 52 53 41 32`（PRIVATEKEYBLOB，RSA2 魔数），随后 CryptDestroyKey / CryptReleaseContext / VirtualFree 释放。
- **写注册表（img 45/46）**：`RegCreateKeyExW(HKCU, "SOFTWARE\keys_data\data", ..., KEY_ALL_ACCESS)`，在该键下写两个 REG_BINARY：`public`（06 02 00 00 00 A4 00 00 52 53 41 31 …，RSA1 公钥）与 `private`（94 04 00 00 …，RSA2 私钥 blob，约 0x494 字节）。
- **勒索信息拼接（img 47-49、61）**：读取一段 Base64 形态的密钥材料（0x014B0000 内存可见 `lAQAPaHSwtEUzt3K6Tjko3mg...`）→ MultiByteToWideChar → lstrcatW 拼 `---BEGIN GANDCRAB KEY---` 区块；模板里 `{USERID}` 经 lstrcpyW/lstrlenW 循环替换为 ransom_id（示例 `4cccd561a9e9938`）。最终 KRAB-DECRYPT.txt（img 61）以 `---= GANDCRAB V4 =---` 开头，写明文件被加密、扩展名 `.KRAB`、Tor 购买步骤（`hxxp://gandcrabmfe6mnef[.]onion/<ransom_id>`，IOC 已去活）以及底部 `---BEGIN GANDCRAB KEY---` 私钥块，并要求 "DO NOT CHANGE DATA BELOW"。
- **落盘与标记（img 50-57）**：按磁盘/网络共享建线程；跳过目录（`\ProgramData\`、`\IETldCache\`、`\Boot\`、`\Program Files\`、`\Tor Browser\`、`\All Users\`、`\Local Settings\`、`\Windows\`）与文件（desktop.ini、autorun.inf、ntuser.dat、iconcache.db、bootsect.bak、boot.ini、ntuser.dat.log、thumbs.db、KRAB-DECRYPT.html、KRAB-DECRYPT.txt、CRAB-DECRYPT.txt、ntldr、NTDETECT.COM、Bootfont.bin）；每目录 CreateFileW + WriteFile（0x200E 字节）写 KRAB-DECRYPT.txt；在 `C:\$Recycle.Bin\S-1-5-21-…-1000\` 下以 CREATE_NEW + HIDDEN|DELETE_ON_CLOSE 建随机 hex 名 `<hex>.lock` 存感染时间（截图 `1a9e9edf1a9e993719.lock`）；加密后 `wsprintfW("%s.KRAB")` + MoveFileW 改名。
- **设计意图**：每台主机一对密钥（硬编码 RSA1 公钥 + 本机生成的 RSA2 私钥留在注册表），并靠 .lock 防重复感染、skip 列表保系统可用、赎金信中的 GANDCRAB KEY 区块供解密时使用。

## 触发条件

- 样本通过 CIS 门控与互斥体检查后，在开始加密前依次执行：解公钥 → 生成并导出密钥 → 写注册表 → 拼勒索信息；
- 目录遍历线程对每个固定盘/网络共享各起一个，条件见关联卡；
- 需要 HKCU 可写（默认用户权限即可）。

## 利用步骤

1. 在 XOR 循环 / sub_408E50 / sub_405099 处下断，dump 解密后的 RSA1 公钥 blob，确认 `RSA1` 魔数与 2048 位长度。
2. 在 advapi32.CryptExportKey 处下断，记录类型 7（PRIVATEKEYBLOB）与输出缓冲 0x015B0000（RSA2）。
3. 在 RegCreateKeyExW 处下断（HKCU\SOFTWARE\keys_data\data），用注册表编辑器看 `public`/`private` 两个 REG_BINARY 的内容。
4. 在 lstrcatW / lstrcpyW 处看 `---BEGIN GANDCRAB KEY---` 的拼接与 `{USERID}` → ransom_id 的替换。
5. 在 CreateFileW 处记录 KRAB-DECRYPT.txt 与 `$Recycle.Bin\...\*.lock` 的路径和属性（CREATE_NEW、HIDDEN|DELETE_ON_CLOSE）。
6. 在 wsprintfW("%s.KRAB") + MoveFileW 处确认改名；在 lstrcmpiW 循环处 dump skip 目录/文件列表。
7. 收集产物：KRAB-DECRYPT.txt（img 61）、.KRAB 文件、注册表 keys_data\data。

## PoC

无 PoC（原文为调试截图）。关键产物结构：

```
HKCU\SOFTWARE\keys_data\data
  public   REG_BINARY   06 02 00 00 00 A4 00 00 52 53 41 31 00 08 00 00 01 00 01 00 BB EF 02 46 ...   ; RSA1 PUBLICKEYBLOB, 2048-bit, e=65537
  private  REG_BINARY   94 04 00 00 F6 87 4B 0B ...                                                     ; RSA2 PRIVATEKEYBLOB

KRAB-DECRYPT.txt (每目录一份, 0x200E 字节)
  ---= GANDCRAB V4 =---
  Attention! All your files ... extension: .KRAB
  ...
  3. Open link in TOR browser: hxxp://gandcrabmfe6mnef[.]onion/<ransom_id>   ; 原文为明文 .onion，已去活
  ...
  ---BEGIN GANDCRAB KEY---
  <base64>
```

## 变体与关联

- [[code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap]]：同类的 victim RSA 密钥对 + 密钥包裹写法。
- [[code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics]]：另一勒索样本的运行时字符串解密、RSA 密钥与加密行为卡。
- [[defense-incident-response-ransomware-family-fingerprint-triage]]：勒索家族指纹与取证。
- 同一样本其余卡：[[code-analysis-reverse-unpacking-shellcode-hash-api-mem-pe-rebuild-atexit-oep]]、[[code-analysis-reverse-obfuscation-call5-add-esp-jnz-jz-pop-jmp-eax-junk]]、[[code-analysis-reverse-anti-debug-preload-uilanguage-cis-gate-skip-encrypt-selfdelete]]、[[code-analysis-reverse-windows-gandcrab43-host-fingerprint-random-image-url-wininet-post]]、[[code-analysis-reverse-windows-gandcrab43-kill-list-mutex-wmic-shadow-avdriver-ioctl]]。
- 变体：公钥用 RSA1、私钥用 RSA2 是 CryptoAPI blob 的魔数约定；同类样本还会把 private 换成导出 .dat 文件、或把 GANDCRAB KEY 区块换成其他标记；扩展名/勒索信文件名随版本变化。
- 边界：私有块的 Base64 编码/加密细节、Salsa20 nonce 布局原文未展开；`4cccd561a9e9938`、示例注册表数值来自调试环境。

## 检测与防御

- 检测：注册表 `HKCU\SOFTWARE\keys_data\data` 下出现 `public`/`private` 两枚 REG_BINARY；目录中大量 `*.KRAB` 与 `KRAB-DECRYPT.txt`；`$Recycle.Bin` 下出现带隐藏属性、DELETE_ON_CLOSE 的 `.lock` 文件；批量 MoveFileW 改名；内存/静态特征串 "@hashbreaker Daniel J. Bernstein let's dance salsa <3"、"---BEGIN GANDCRAB KEY---"、"---= GANDCRAB V4 =---"。
- 防御：受控文件夹访问阻止非信任进程写 $Recycle.Bin 与批量改名；离线/不可变备份；对 HKCU 敏感键的写入做 EDR 规则。
- 取证：若注册表 `private` 值与勒索信 GANDCRAB KEY 区块仍存在，可用于还原本机密钥上下文；ransom_id 与 .lock 时间可用于家族归档。
