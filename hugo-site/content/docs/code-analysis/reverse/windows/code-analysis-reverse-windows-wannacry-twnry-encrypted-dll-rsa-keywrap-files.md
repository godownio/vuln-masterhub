---
id: code-analysis-reverse-windows-wannacry-twnry-encrypted-dll-rsa-keywrap-files
title: WannaCry 样本级加密链：资源 80A 释放的 t.wnry 是加密 DLL，用内嵌 RSA 公钥解密后跳转导出 TaskStart；per-victim RSA-2048 封装 per-file AES-128，密钥文件 00000000.pky / 0000000.eky / 00000000.res 与免费解密名单 f.wnry
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: wannacry-twnry-encrypted-dll-rsa-keywrap-files
tags:
- ransomware
- wannacry
- rsa
- aes
- cryptoapi
- t-wnry
- taskstart
- key-wrap
- reverse
- windows
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1519
  verified_at: '2026-12-22T09:21:42+08:00'
  notes: 已对照原文核对：资源 80A 释放 t.wnry 加密 DLL、内嵌 RSA 公钥解密后跳转导出 TaskStart、per-victim RSA-2048 封装 per-file AES-128、00000000.pky / 0000000.eky / 00000000.res / f.wnry 与原文一致；本地仅 1 张占位图，40+ 外链图未本地化，结论仅基于原文文字；已按规范移除样本 MD5 等真实 IOC；未设 affected_versions；与既有 WannaCry 行为链卡为 related 非重复。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-wannacry-twnry-encrypted-dll-rsa-keywrap-files/
draft: false
kb_aliases:
- WannaCry 加密链
- t.wnry 加密 DLL
- TaskStart 导出函数
- 0000000.eky 私钥封装
- 00000000.pky 公钥
- 免费解密 f.wnry
- WannaCry 密钥模型
---

## 一句话结论

WannaCry 样本把核心加密逻辑放在加密的 DLL 文件 `t.wnry` 里：样本从自身资源 `80A` 释放出 `t.wnry`，用内嵌 RSA 公钥（CryptoAPI 容器 `PROV_RSA_AES`，类型 0x18）解密后得到导出函数为 `TaskStart` 的 DLL，跳转执行 `TaskStart` 才开始加密；密钥链为 per-victim RSA-2048 密钥对 + per-file AES-128（`CryptGenRandom`），受害者公钥存 `00000000.pky`、用攻击者公钥加密过的受害者私钥存 `0000000.eky`、随机数存 `00000000.res`，另用样本内置的预置密钥对加密少量“可免费解密”文件并把路径写入 `f.wnry`。

## 原理

- **资源释放**：样本无参数运行时创建 `WanaCrypt` 注册表项并写入当前目录，再查找名为 `80A` 的资源释放一批文件（`t.wnry`、`taskdl.exe`、`taskhsvc.exe`、`u.wnry`、`c.wnry`、`msg` 目录等）；`c.wnry` 里硬编码攻击者比特币地址，`msg` 是多语言付款说明。
- **加密核心以加密 DLL 落盘**：`t.wnry` 加密保存；样本先初始化 CryptoAPI 容器（类型 `0x18` = `PROV_RSA_AES`）并导入内嵌 RSA 公钥——原文分析该公钥“主要用于解密内置密文，而非用于加密数据”；随后读 `t.wnry` 解密，dump 出来是 DLL，导出函数 `TaskStart`，样本最终跳到 `TaskStart` 执行。静态查杀看不到明文加密代码。
- **动态导入加密函数**：原文提到“导入加密函数，对抗一些静态查杀”——加密相关 API 不在静态导入表里，运行时再获取。
- **密钥链（`TaskStart` 内）**：
  1. 生成 2048 位 RSA 公私钥对（受害者密钥）；公钥导出到 `00000000.pky`；私钥导出后用攻击者公钥加密，密文追加在末尾，写入 `0000000.eky`；
  2. 另有一对样本内置的预置密钥（对应私钥也在样本内）：加密少量文件做“免费解密”演示，路径记录在 `f.wnry`；
  3. 每个目标文件：`CryptGenRandom` 生成 128 位 AES 密钥 → 用受害者公钥 RSA 加密该 AES 密钥（随文件保存）→ AES 加密文件内容（AES 为静态编译调用，不走动态 API）；
  4. `00000000.res` 存放生成的一些随机数。
- **文件筛选**：按内置扩展名白名单遍历加密（doc/docx/xls/xlsx/ppt/pptx/pdf/jpg/png/zip/rar/7z/sql 及代码、密钥、镜像类等数百个扩展名）。
- **其他动作**：`attrib +h` 隐藏当前目录、`icacls` 给 Everyone 完全控制；`taskdl.exe` 删除临时目录文件；设置自启动；把 `u.wnry` 改名为 `@WanaDecryptor@.exe` 作为解密程序；运行一个 bat 设置文件关联。
- **为什么不可逆**：解密要依次用攻击者持有的主私钥解出 `.eky` 里的受害者私钥，再解 AES 密钥；受害者机上只有公钥。原文还指出该样本没有“连特定网址后停止发作”的开关（与其它报告的样本不同）。

## 触发条件

- Windows 主机被投递或蠕虫感染 WannaCry 样本并执行（原文给出样本 MD5，此处不复述；编译时间 2010-11-21，VC++ 5.0/6.0，无壳；带 `/i` 参数时自拷贝为 `tasksche.exe` 到 `C:\Intel\<随机>` 并以服务启动，无参数直接走加密流程）。
- 样本能从资源 `80A` 释放文件并解密 `t.wnry`，CryptoAPI 可用。

## 利用步骤

1. 无参数启动：创建 `WanaCrypt` 注册表项并写当前目录；从资源 `80A` 释放 `t.wnry` / `taskdl.exe` / `taskhsvc.exe` / `msg` / `c.wnry` / `u.wnry` 等。
2. `attrib +h` 隐藏目录、`icacls` 授权 Everyone:F；动态导入加密函数。
3. CryptoAPI 容器 `PROV_RSA_AES`（0x18）+ 导入内嵌 RSA 公钥，读 `t.wnry` 解密 → DLL 导出 `TaskStart` → 跳转执行。
4. 生成受害者 RSA-2048 对 → `00000000.pky`（公钥）/ `0000000.eky`（攻击者公钥加密的私钥）；`00000000.res` 存随机数。
5. 遍历扩展名白名单文件：`CryptGenRandom` AES-128 → 受害者公钥 RSA 封装 AES key → AES 加密文件；预置密钥对加密“免费解密”文件并把路径写入 `f.wnry`。
6. 启动 `taskdl.exe` 清临时文件、设置自启动、`u.wnry` 改名 `@WanaDecryptor@.exe` 并展示勒索界面。

## PoC

无 PoC（原文是样本逆向分析，未给可运行代码或脚本）。可由原文复原的密钥文件/流程要点：

```text
00000000.pky  受害者 RSA-2048 公钥（导出）
0000000.eky   受害者私钥，经攻击者公钥 RSA 加密后追加保存
00000000.res  随机数
f.wnry        可"免费解密"文件的路径列表
t.wnry        加密的加密核心 DLL（内嵌 RSA 公钥解密，导出 TaskStart）
```

## 变体与关联

- 既有卡：`defense-incident-response-wannacry-behavior-chain-attack-mapping`（ATT&CK 行为链映射：服务持久化、删卷影、AES/RSA 双层密钥、Tor C2、MS17-010 横向）——本卡补的是样本级细节：`t.wnry` 加密 DLL / `TaskStart`、`.pky`/`.eky`/`.res`/`f.wnry` 密钥文件与免费解密机制。
- 同类密钥模型卡：`code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes`（三层密钥模型）、`code-analysis-reverse-windows-cryptnet-hybrid-encryption-rsa-wrapped-aes-key-iv`。
- 资源加密 DLL 加载：`code-analysis-reverse-windows-trickbot-rsa-resource-dll-shellcode-main-loader`。
- 边界：原文截图多为外链（未本地化），本地仅一张占位图（微信“未经允许不可引用”）；结论来自原文文字描述，无法逐图复核。

## 检测与防御

- **文件/内存**：监控 `00000000.pky` / `0000000.eky` / `00000000.res` / `f.wnry` / `t.wnry` / `taskdl.exe` / `taskhsvc.exe` / `@WanaDecryptor@.exe` 落地与 `.WNCRY` 后缀。
- **API**：`PROV_RSA_AES` 容器 + `CryptGenRandom` + RSA 封装 AES key 的序列；动态解析加密 API 的行为。
- **行为**：资源 `80A` 释放 + `attrib +h` / `icacls Everyone:F` + 服务创建；打 MS17-010 补丁、禁用 SMBv1。
- **恢复**：`.eky` 需要攻击者私钥，无私有密钥不可解密；重点在预防与备份。
