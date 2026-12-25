---
id: code-analysis-reverse-windows-crysis-184-byte-key-block-2xu2rv-trailer-id-java-file-encryption
title: CrySiS 变种加密方案：184 字节密钥块（32B RC4 随机密钥 + 4B GUID + 128B RSA 封装 + 20B 公钥 SHA-1）、文件尾 2XU2RV 元数据（FileName/SHA1/AES_IV/RSA_Key/FileCryptLength），≤0x180000 新建后删原、>0x180000 追加后改名 .id-AC8D65A2.[email].java
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: crysis-184-byte-key-block-2xu2rv-file-trailer-id-java-rename
tags:
- windows
- ransomware
- malware-analysis
- crysis
- file-encryption
- rsa
- rc4
- aes
- key-block
- file-format
- rdtsc
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1471
  verified_at: '2026-12-21T13:37:04+08:00'
  notes: 已对照原文及图 21/22/24/29/33/34 核对：184 字节密钥块（32B RC4 加密随机密钥加 4B GUID 906D7E25h 加 128B RSA 封装 0x24 字节加 20B 公钥 SHA-1，208B 堆上下文与 sub_405690 的 RDTSC+SHA1+RC4）、0x180000 大小分支（CryptFile 新建写密文后删原、CryptFile2 追加后改名）、文件尾元数据布局（小文件多 28 字节头 0/2/0x417AFE0C/0/0x20）、2XU2RV 标记、.id-AC8D65A2.[邮箱].java 命名，均与原文一致；原文正文 GUID 写作 905D7E25h 与图 34 的 906D7E25H 不一致，卡内已注明；IOC 邮箱已去活为 debugs[@]protonmail[.]com；未本机复跑；frontmatter 无 sources/source_url。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-crysis-184-byte-key-block-2xu2rv-trailer-id-java-file-encryption/
draft: false
kb_aliases:
- CrySiS 加密方案
- 184 字节密钥块
- 2XU2RV 文件尾标记
- .id-AC8D65A2.[email].java
- '0x417AFE0C'
- 0x180000 大小分支
- CrySiS 密钥块 GUID 906D7E25
---

## 一句话结论

CrySiS 变种（加密后缀 `.java`）在 main 中构建 184 字节密钥块——32B 随机 RC4 密钥、4B GUID（906D7E25h）、128B RSA 加密的 0x24 字节（32B 密钥 + 4B GUID）、20B RSA 公钥 SHA-1（另有 "2XU2RV" 6B 标记与链式哈希，共占 208B 堆上下文）；加密文件时按 `<=0x180000` 新建文件写入密文+尾部元数据后删原文件、`>0x180000` 原地加密后在文件尾追加元数据并改名（`<原名>.id-AC8D65A2.[debugs[@]protonmail[.]com].java`），文件尾元数据依次为 FileName、2XU2RV、RSA_Pub_Key_SHA1、AES_IV、0、RSA_Encrypted_Key(128B)、FileCryptLength/offset（小文件尾部前还有 28 字节 `0/2/0x417AFE0C/12×0/0x20` 头）。

## 原理

- **184 字节密钥块**（原文图 34 给出的布局，对应 main 里 `v9 = sub_400B50(208)` 的 208B 堆上下文）：
  - `[0:32)` Random_RC4（32 字节）：随机数密钥，经 RC4 处理（`RC4_Crypt_Func(32, v9)`），原文称"前 32 字节存放 RC4 加密后的随机数密钥，该密钥用于之后加密文档"；
  - `[32:36)` GUID 4 字节 = `906D7E25h`（原文正文写 905D7E25h；图 34 标注 906D7E25H），作为唯一标记符；
  - `[36:164)` RSA_Encrypted_Key 128 字节：`RsaEncrypt_Func(v7, &v12, 0x24u, v9 + 36) == 128`——把 32B 随机密钥 + 4B GUID（共 0x24 字节）用 RSA 公钥加密成 128 字节；
  - `[164:184)` RSA_Pub_Key_SHA1 20 字节：`SHA1_Update(..., v6, v11); SHA1_Final(v9 + 164, ...)`，即 RSA 公钥的 SHA-1；
  - 其余：`v9+192` 写 6 字节 `2XU2RV`（sub_401A10 解密出的串），`v9+196` 用 `sub_405840` 对 32B 密钥 + 20B SHA1 + 128B RSA 块 + 6B "2XU2RV" 做链式哈希，`v9+200/204` 存 a1/a2。
- **随机性加强**（图 32 `sub_405690`）：32 字节随机缓冲的两个 DWORD 与 `RDTSC` 时间戳读数异或 → `SHA1` 得 20 字节摘要 → 以摘要为密钥 `RC4_setup/RC4_Crypt` 处理密钥素材并把摘要写回缓冲头部；main 中先 `CallRtlAllocateHeap(20)` 再 `sub_405690(20, v5)`。
- **遍历与过滤**：`FindFirstFileW/FindNextFileW` 递归目录（`v8 & 0x10` 目录位走 `sub_4026C0` 递归）；跳过 `boot.ini;bootfont.bin;ntldr;ntdetect.com;io.sys`（保证系统可启动）；扩展名与内存解密出的数百个后缀白名单比对（`StrCmpFileExt`，图 20 `sub_402100`），命中才加密。
- **大小两分支**（图 22）：`CreateFileW(…, GENERIC_READ, FILE_SHARE_READ|WRITE, …, OPEN_EXISTING, …)` → `GetFileSize` → `if (v14 <= 0x180000) CryptFile(...) else CryptFile2(...)`。
  - **≤0x180000（CryptFile）**：新建文件写入密文并追加尾部元数据（图 23/24），随后 `DeleteFileW` 删除原文件（图 27）。
  - **>0x180000（CryptFile2）**：`CryptMainFunc(v16, v19, 0x1000000u, &v18)` 原地加密（16MB 缓冲），`SetFilePointerEx(…, 2)` 定位文件尾后追加元数据（图 28/29），`SetEndOfFile`，再重命名原文件（图 30：`…sogou_wubi_3.1.0.1751.exe` → 加 `.id-AC8…`）。
- **尾部元数据布局**（图 24 小文件 / 图 29 大文件）：

  ```text
  小文件(<=0x180000): 0x00000000 | 0x00000002 | 0x417AFE0C | 0(12bytes) | 0x00000020 | FileName
                     | 2XU2RV | RSA_Pub_Key_SHA1(20B) | AES_IV(16B) | 0x00000000
                     | RSA_Encrypted_Key(128B) | offset(4B)
  大文件(>0x180000):  FileName | 2XU2RV | RSA_Pub_Key_SHA1(20B) | AES_IV(16B) | 0x00000000
                     | RSA_Encrypted_Key(128B) | FileCryptLength(4B)
  ```

  尾部含 AES_IV 与 RSA 封装的每文件密钥（原文称 CrySiS 为 AES+RSA 加密、目前无法解密）。
- **命名格式**：`<原名>.id-<8位hex>.[<邮箱>].java`，例子 `ACDAppInfo.dll.id-AC8D65A2.[debugs[@]protonmail[.]com].java`；`AC8D65A2` 与勒索页受害者 ID 一致，`.java` 为伪装后缀。栈上可见 `E:\AUTORUN.EXE` → `.id-` → `.[debugs[@]protonmail[.]com]` → `.java` 的拼接（图 21）。
- 注：原文截图同时显示 `ACDSee5.exe` / `*.dll` 等被加密成 `.java`，与其列举的扩展名清单的对应关系以原文为准。

## 触发条件

- 样本高权限运行，枚举本地盘（CryptDriverFiles）与已连接共享（CryptWNetResource）。
- 文件不在系统保留名单（boot.ini 等），且（按原文）扩展名在内存解密出的白名单内。
- 文件大小决定分支：≤0x180000 走新建+删原，>0x180000 走追加+改名。
- RSA 公钥（运行时由 sub_401A10 从加密数据解密得到）用于封装每文件随机密钥。

## 利用步骤

1. 枚举目录（FindFirstFile/FindNextFile，目录位 0x10 递归），跳过 boot.ini/bootfont.bin/ntldr/ntdetect.com/io.sys。
2. 取扩展名与内存解密的白名单比对（StrCmpFileExt），不匹配则不加密。
3. `GetFileSize` 分支：≤0x180000 → CryptFile（新建 `.id-…java`，写密文 + 尾部元数据，删原文件）；>0x180000 → CryptFile2（原地加密，文件尾追加元数据，SetEndOfFile，改名）。
4. 尾部元数据保留 FileName、2XU2RV 标记、公钥 SHA-1、AES_IV、RSA 包装密钥与加密长度，供持私钥者解密。
5. 勒索页展示 ID（AC8D65A2）与邮箱，作为索要赎金的凭证。

## PoC

无 PoC（样本分析）。关键结构（照原文图 24/29/34）：

```text
184 字节密钥块：
  Random_RC4(32B) | GUID(4B)=906D7E25h | RSA_Encrypted_Key(128B) | RSA_Pub_Key_SHA1(20B)

文件尾元数据（大文件）：
  FileName | 2XU2RV | RSA_Pub_Key_SHA1(20B) | AES_IV(16B) | 0x00000000
  | RSA_Encrypted_Key(128B) | FileCryptLength(4B)

文件尾元数据（小文件，多 28 字节头）：
  0x00000000 | 0x00000002 | 0x417AFE0C | 0(12B) | 0x00000020 | FileName
  | 2XU2RV | RSA_Pub_Key_SHA1(20B) | AES_IV(16B) | 0x00000000
  | RSA_Encrypted_Key(128B) | offset(4B)
```

## 变体与关联

- 同一样本其他环节：持久化 [[code-analysis-reverse-windows-crysis-mutex-selfcopy-run-startup-info-hta-mshta-rundll32-persistence]]；对抗清理 [[code-analysis-reverse-windows-crysis-killservices-enumprocess-terminate-vssadmin-cmd-pipe-shadow-delete]]；API 动态解析 [[code-analysis-reverse-windows-crysis-decryptfuncaddress-loadlibrarya-getprocaddress-api-name-table]]。
- 库内同类加密方案卡：GlobeImposter 3.0（GUID+AES+受害者 RSA）[[code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap]]；CryptNet 混合加密 [[code-analysis-reverse-windows-cryptnet-hybrid-encryption-rsa-wrapped-aes-key-iv]]；Cryptomix .MOLE66（GUID 命名文件）[[code-analysis-reverse-windows-cryptomix-mole66-rsa1024-pubkeyfile-guid-rename-mmap]]；SWIFT（X25519/XChaCha20）[[code-analysis-reverse-windows-swift-ransomware-x25519-xchacha20-file-encryption]]。
- 变体/识别特征：`2XU2RV` 6 字节标记、`0x417AFE0C` 常量、`.id-<8hex>.[email].java` 命名、184B 密钥块中的 GUID；换变种时这些字段变化。
- 边界：184B 密钥块与文件尾元数据的落盘关系原文未展开（元数据尾里是 SHA1+AES_IV+RSA_Key，而不是 32B RC4 密钥+GUID 的整块）。

## 检测与防御

- 检测：大量文件改名 `*.id-<8hex>.[<email>].java`；文件尾含 `2XU2RV`/`0x417AFE0C`；`.java` 文件实为高熵密文；勒索页 ID 与后缀前缀一致。
- 防御：离线/异地备份与恢复演练；关闭不必要的共享写权限；RDP 加固；对重要目录启用受控文件夹访问（CFA）；基于蜜罐文件与扩展名批量变化的告警。
