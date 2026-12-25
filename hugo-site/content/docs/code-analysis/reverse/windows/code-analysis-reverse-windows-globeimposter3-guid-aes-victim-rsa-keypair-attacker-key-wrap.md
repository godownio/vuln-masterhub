---
id: code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap
title: GlobeImposter 3.0 加密方案：随机 GUID 作 AES 密钥 + 受害者端 RSA 密钥对，攻击者公钥加密受害者私钥（用户唯一 ID），加密文件 = AES 密文 + 用户唯一 ID + 受害者公钥加密的 GUID
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap
tags:
- windows
- ransomware
- reverse-engineering
- malware-analysis
- rsa
- aes
- key-management
- globeimposter
- dynamic-decryption
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:16:55+08:00'
  notes: 已对照原文与图 01-09 核对：加密流程（随机 GUID 作 AES 密钥、受害者端 RSA 密钥对、受害者公钥加密 GUID、文件组成=密文+用户唯一ID+受害者公钥加密的GUID）与图 01/02 一致；动态解密攻击者 RSA 公钥与过滤关键词（图 04：Windows/Microsoft/Program Files/AppData/Intel/NVIDIA/System Volume Information 等及 .Horse4444/HOW_TO 开头）、GetDriveTypeA cmp 2/3/4（图 07/08）、Users\public 下公钥 SHA256 文件名 ID 文件（图 06，哈希值本身未入卡）均一致；攻击者私钥解开用户唯一ID 得受害者私钥 由图 02 推得；未运行样本
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap/
draft: false
kb_aliases:
- GlobeImposter 3.0 加密流程
- .Horse4444 后缀
- 动物名+4444 后缀
- 用户唯一 ID
- 用户机器 RSA 密钥对
- GUID 作 AES 密钥
- 攻击者公钥加密受害者私钥
- 用户 ID 文件 Users\public
- HOW_TO_BACK_FILES
---

## 一句话结论

GlobeImposter 3.0 变种（示例后缀 `.Horse4444`）采用“受害者端 RSA 密钥对 + 随机 GUID 作 AES 密钥”的双层混合加密：文件内容用 AES 加密、AES 密钥就是一次随机 GUID；该 GUID 用受害者机器现场生成的 RSA 公钥加密；受害者 RSA 私钥再用样本内嵌（运行时动态解密出的）攻击者 RSA 公钥加密，成为“用户唯一 ID”，与密文一同存放并另存为 `C:\Users\public\<攻击者公钥 SHA256>`；解密必须由持有唯一攻击者 RSA 私钥的一方按“攻击者私钥 → 用户唯一 ID → 受害者 RSA 私钥 → 受害者公钥加密的 GUID → AES 密钥 → 明文”逐层还原，受害者单凭样本与自己的机器无法解密。

## 原理

- **加密流程（原文流程图 1）**：
  1. 生成随机 GUID 作为 AES 密钥，用 AES 算法加密文件内容，得到“被加密后的文件内容”；
  2. 在受害者机器上生成一对 RSA 密钥（用户机器 RSA 私钥 / 用户机器 RSA 公钥）；
  3. 用用户机器 RSA 公钥加密随机 GUID，得到“用户机器 RSA 公钥加密后的 GUID”；
  4. 用攻击者 RSA 公钥加密用户机器 RSA 私钥，得到“用户唯一 ID”；
  5. 加密后的文件组成 = 被加密后的文件内容 + 用户唯一 ID + 用户机器 RSA 公钥加密后的 GUID。
- **解密流程（原文流程图 2）**：从被加密文件提取“用户唯一 ID” → 用攻击者唯一的 RSA 私钥解密 → 恢复“用户机器 RSA 私钥” → 用它解密“用户机器 RSA 公钥加密后的 GUID” → 得到 AES 密钥（GUID） → AES 解密“被加密文件内容”。
- **为什么这样设计能成立**：
  - RSA 公钥可公开、私钥只在攻击者手里；样本只需嵌入攻击者公钥，不必（也不可能）带攻击者私钥。
  - 每台受害者各自生成 RSA 密钥对，受害者 RSA 私钥随即被攻击者公钥包裹为“用户唯一 ID”；攻击者只需保管一把私钥，就能解开所有受害者的唯一 ID。受害者即使完整逆向样本、dump 自己的内存，也拿不到能解开“用户机器 RSA 公钥加密后的 GUID”的受害者私钥（它以密文形式存在，且解开它需要攻击者私钥）。
  - GUID（128 位随机数）作 AES 密钥，明文 AES 密钥不落盘写进密文；不掌握“攻击者私钥 → 受害者私钥 → GUID”这条链就拿不到 AES 密钥，所以同一份样本对不同受害者产生互不相同的密文与密钥。
- **V3.0 相对 V2.0 的变化**：
  - 攻击者 RSA 公钥不再明文写死在代码里，改由样本运行时动态解密得到（反汇编中先调用解密子程序，随后内存中出现十六进制文本形式的公钥，原文图 3）；静态 strings 看不到公钥。
  - 全盘遍历时的过滤/跳过关键词（Windows、Microsoft、Program Files、Program Files (x86)、AppData、Intel、NVIDIA、System Volume Information 等目录名，以及加密后缀/勒索信名等）同样在运行时动态解密（原文图 4）。
  - 加密后的文件后缀改为“.动物名+4444”（示例 `.Horse4444`）。
  - 用户 ID 信息另存为 `C:\Users\public\<攻击者 RSA 公钥的 SHA256>`（64 位十六进制文件名，随攻击者密钥对变化；原文图 6 为其二进制内容视图）。
  - 加密完成后新增自删除，并用临时 BAT 清理 RDP 历史与事件日志（BAT 内容与同族 `.Snake4444` 样本一致，见关联卡）。
- **加密范围**：通过 `GetDriveTypeA` 判断盘符类型，只处理返回 3（DRIVE_FIXED，硬盘）、2（DRIVE_REMOVABLE，移动盘）、4（DRIVE_REMOTE，网络盘）的驱动器（原文图 7/图 8）。

## 触发条件

- 目标为 Windows 主机，样本以当前用户或管理员权限运行，可写 `C:\Users\public` 与 `%LOCALAPPDATA%`，能调用 RSA/AES 相关加密 API（能生成 RSA 密钥对）。
- 存在可枚举的固定盘/移动盘/网络盘，且目标文档可写。
- 分析侧：要恢复被动态解密的 RSA 公钥与过滤关键词，需在调试器里运行到解密子程序执行之后（或静态还原解密子程序）；要真正解密文件则必须持有攻击者 RSA 私钥，一般不可得。

## 利用步骤

1. **静态定位解密点**：找到调用解密子程序后立即使用明文的代码位置（原文图 4 中 `call <解密子程序>` 后的引用），静态 strings 找不到的 RSA 公钥与跳过关键词就在这里生成。
2. **动态 dump 公钥**：在解密子程序返回后下断，内存中出现十六进制文本形式的攻击者 RSA 公钥（原文图 3），记录下来；对其求 SHA256 即受害者机器 `C:\Users\public` 下的 ID 文件名。
3. **确认文件组成**：对照加密/解密流程图，确认每个加密文件含“AES 密文 + 用户唯一 ID + 用户机器 RSA 公钥加密后的 GUID”三部分；把系统 `C:\Users\public\<SHA256>` 文件作为对照样本。
4. **确认加密范围**：跟踪 `GetDriveTypeA` 调用与 `cmp eax,3 / 2 / 4` 分支（原文图 7），确认固定盘、移动盘、网络盘都会被遍历加密。
5. **尝试解密（仅授权取证）**：按流程图 2 链路：攻击者 RSA 私钥解“用户唯一 ID” → 受害者 RSA 私钥 → 解“用户机器 RSA 公钥加密后的 GUID” → AES 密钥 → 解密文件；没有攻击者私钥时无法解密。
6. **指纹识别**：`.动物名4444` 后缀、`C:\Users\public` 下 64 位十六进制文件名、勒索信（如 `HOW_TO_BACK_FILES` 一类）与运行时解密 RSA 公钥，可作为该族 3.0 变种的识别点。

## PoC

无 PoC（样本分析类场景，不提供可执行载荷）。原文给出的加密/解密流程最小化如下：

```text
加密:
  guid       = 随机GUID                        # AES 密钥
  ct         = AES_encrypt(guid, 文件内容)      # 被加密后的文件内容
  enc_guid   = RSA_encrypt(受害者公钥, guid)     # 用户机器RSA公钥加密后的GUID
  uid        = RSA_encrypt(攻击者公钥, 受害者私钥) # 用户唯一ID
  密文文件   = ct || uid || enc_guid
  C:\Users\public\<SHA256(攻击者公钥)> <- 用户ID信息

解密（需攻击者 RSA 私钥）:
  受害者私钥 = RSA_decrypt(攻击者私钥, uid)
  guid       = RSA_decrypt(受害者私钥, enc_guid)
  文件内容   = AES_decrypt(guid, ct)
```

## 变体与关联

- 同族样本分析：[[code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics]]（`.Snake4444` 变种，运行时字符串解密/RSA 密钥/多线程加密/同一临时 BAT 清痕自删；清理 BAT 细节见该卡，不重复建卡）。
- 其他勒索加密方案对照：[[code-analysis-reverse-windows-cryptnet-hybrid-encryption-rsa-wrapped-aes-key-iv]]（每文件随机 AES key/IV + 硬编码 RSA 公钥封装附文件尾，无受害者端密钥对）、[[code-analysis-reverse-windows-lockyou-c2-rsa-key-aes-iv-prefix-decrypt]]（向 C2 取 RSA 私钥）、[[defense-forensics-chinese-ransomware-rsa-wrapped-aes-cfb-cbc-dual-branch]]（RSA 封装随机口令）。
- 家族指纹：[[defense-incident-response-ransomware-family-fingerprint-triage]]（GlobeImposter：十二生肖+4444 后缀、%AppData%/%LocalAppData%、RDP 爆破）。
- 持久化部分：[[pentest-persistence-localappdata-browser-update-masquerade-runonce-browserupdatecheck]]（本族 3.0 自拷贝 %LOCALAPPDATA% 伪装浏览器更新 + RunOnce BrowserUpdateCheck）。
- 变体：后缀动物名随变种变化（十二生肖等）+ 固定 `4444`；V2.0 及之前把 RSA 公钥写死在样本中，V3 起改为运行时解密；`C:\Users\public` 下 ID 文件名是攻击者公钥的 SHA256，随密钥对变化。

## 检测与防御

- 检测：批量文件被改为 `.动物名4444` 后缀并出现勒索信；`C:\Users\public` 下出现 64 位十六进制文件名的二进制文件；进程枚举盘符时 `GetDriveTypeA` 返回 2/3/4 并批量读写文档；`%TEMP%` 下出现 `tmp*.tmp.bat` 且含 `vssadmin Delete Shadows`/`wevtutil el` 等命令（见关联卡）；HKCU RunOnce 出现 `BrowserUpdateCheck`（见持久化卡）。
- 防御：离线/异地备份；关闭或改 RDP 端口并使用强口令 + MFA（该族主要靠 RDP 弱口令爆破传播）；网络分段；监控对 `C:\Users\public` 与 RunOnce 键的写入；部署受控文件夹访问与 EDR 规则。
- 应急：保留 `C:\Users\public` 下的 ID 文件、加密样本与勒索信，勿随意删除；无攻击者私钥无法自行解密。
