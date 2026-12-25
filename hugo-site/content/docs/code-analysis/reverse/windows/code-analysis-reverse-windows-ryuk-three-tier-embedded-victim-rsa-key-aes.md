---
id: code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes
title: Ryuk 勒索软件三层密钥模型：样本内嵌 per-victim RSA 公钥与用全局密钥预加密的私钥，逐文件 CryptGenKey(AES-256) 并以二层密钥作 hExpKey 经 CryptExportKey 导出——样本复用即 pay-once-decrypt-many
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: ryuk-three-tier-embedded-victim-rsa-key-per-file-aes
tags:
- windows
- ransomware
- malware-analysis
- reverse-engineering
- rsa
- aes
- cryptogenkey
- key-management
- ryuk
- hermes
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:44:02+08:00'
  notes: 已对照原文全文与图 09/10/11 核对：per_victim_embedded_pubkey（0x1400293D0，含 'RSA1',0）与 per_victim_encrypted_privkey（0x140028E20）数据视图、CryptGenKey(CALG_AES_256, r8d=1, hProv) 反汇编（图11）、三层密钥模型与 pay-once-decrypt-many 风险、CryptExportKey 以二层密钥作 hExpKey、WNetOpenEnum/WNetEnumResource 递归枚举网络共享、白名单 Windows/Mozilla/Chrome/RecycleBin/Ahnlab、PUBLIC 与 UNIQUE_ID_DO_NOT_REMOVE、写 Windows 目录失败休眠重试 5 次均与原文一致；原文图10 题注称'公钥'而图内符号名为 encrypted_privkey，卡按私钥表述并保留符号名。匿名化：原文作者/机构名、勒索信真实邮箱与钱包地址均未入卡。未验证点：未验证密钥对跨样本复用；解密路径为按模型推导。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-ryuk-three-tier-embedded-victim-rsa-key-aes/
draft: false
kb_aliases:
- Ryuk 三层密钥模型
- 预置受害者 RSA 密钥对
- per_victim_embedded_pubkey
- per_victim_encrypted_privkey
- 内嵌密钥对 pay-once-decrypt-many
- CryptGenKey AES-256 每文件密钥
- CryptExportKey hExpKey 二层密钥
- RSA1 公钥块
- 勒索软件密钥模型
---

## 一句话结论

Ryuk 采用三层密钥模型：攻击者全局 RSA 密钥对（第一层，私钥不在受害机）→ 每个受害者的 RSA 密钥对（第二层）→ 每个文件用 `CryptGenKey(CALG_AES_256)` 生成的 AES-256 密钥（第三层）；不同寻常的是第二层密钥对不是感染时现场生成，而是**预置在样本里**（`.data` 中 `per_victim_embedded_pubkey` 公钥块 + `per_victim_encrypted_privkey` 已用全局密钥加密的私钥块），AES 密钥经 `CryptExportKey` 直接以第二层密钥作 `hExpKey` 导出并附在密文后——一旦同一密钥对/样本被用于多个受害者，就存在 pay-once-decrypt-many 风险。

## 原理

- **第一层（全局密钥对）**：攻击者持有的全局 RSA 密钥对，公钥用于加密第二层私钥，私钥从不进入受害机。
- **第二层（每受害者 RSA 密钥对）——Ryuk 的异常点**：常规勒索软件在感染期间现场生成受害者的 RSA 密钥对，再用全局公钥加密其私钥传回；Ryuk 则直接使用**提前嵌在样本里的密钥对**：IDA 数据视图可见 `.data:00000001400293D0 per_victim_embedded_pubkey`（以 `db 'RSA1',0` 标识的 RSA 公钥 blob）与 `.data:0000000140028E20 per_victim_encrypted_privkey`（已被全局密钥加密的私钥 blob）。
- **第三层（每文件 AES）**：对每个文件调用 `CryptGenKey(hProv, CALG_AES_256, CRYPT_EXPORTABLE/*1*/, &hKey)` 生成 AES-256 会话密钥（截图反汇编：`mov edx, CALG_AES_256; mov r8d, 1; call cs:yCryptGenKey`）。
- **密钥导出方式**：多数勒索软件用 `CryptExportKey` 输出明文 AES key 再用 `CryptEncrypt` 等加密；Ryuk 则把第二层密钥作为 `hExpKey` 参数传给 `CryptExportKey`，导出结果直接是以受害者 RSA 密钥加密的 key blob，再附加到加密文件末尾（原文表述：作者读取 CryptExportKey 文档后把二层密钥当 hExpKey 使用）。
- **解密路径**：攻击者用全局私钥解出第二层私钥 → 用第二层私钥解出每文件 AES key → 解文件。因此第二层密钥对的安全性与复用情况直接决定"一次付费能否解多个受害者"。
- **pay-once-decrypt-many 弱点**：若相同样本感染多个受害者，或相同密钥对嵌入多个样本，那么拿到一份第二层私钥（如一次付费获得的解密工具/密钥）就能解开所有用同一密钥对加密的受害者文件；若每个新样本都生成新密钥对才是安全模型。
- **加密范围**：加密所有本地驱动器，并额外用 `WNetOpenEnum`/`WNetEnumResource` 递归枚举网络共享（容器则递归），把资源名加入加密列表；白名单目录为 `Windows`、`Mozilla`、`Chrome`、`RecycleBin`、`Ahnlab`——保留浏览器目录是为了让受害者能读勒索信、购买加密货币，Ahnlab（韩国终端防护产品）被列为白名单的原因不明。
- **收尾**：加密完成后破坏内存中的密钥，并执行批处理删除卷影副本与备份（见关联卡 [[code-analysis-reverse-windows-ryuk-taskkill-vssadmin-batch-hkcu-run-svchos]]）。

## 触发条件

- 样本以管理员权限运行时可把 `PUBLIC`（RSA 公钥）与 `UNIQUE_ID_DO_NOT_REMOVE`（硬编码 key）写入 Windows 目录子文件夹；失败会休眠后重试 5 次，仍失败则终止加密流程。
- 分析/取证前提：拿到样本（PE32/PE64 均存在，SHA-256 `8d3f68b16f0710f858d8c1d2c699260e6f43161a5510abb0e7ba567bd72c965b` 为原文脚本标注的样本），在 IDA 中定位 `.data` 中的两个密钥 blob 与 CryptGenKey/CryptExportKey 调用。
- 判定复用危害的前提：同一 `per_victim_embedded_pubkey`/`per_victim_encrypted_privkey` 出现在多个样本中（可比对 blob 字节），或已知一份样本的加密文件曾由同一密钥对加密。

## 利用步骤

1. IDA 打开样本，搜索字符串 `RSA1` 与 `.data` 中非随机分布的公钥 blob（`per_victim_embedded_pubkey`）及高熵私钥 blob（`per_victim_encrypted_privkey`）。
2. 跟踪加密主流程：确认对每个文件调用 `CryptGenKey(..., CALG_AES_256, 1, ...)`，检查 `CryptExportKey` 的第 5 个参数 `hExpKey` 是否为第二层密钥句柄（而非 NULL/明文导出）。
3. 读取被加密文件布局：密文后附加 `CryptExportKey` 导出的 key blob（经第二层 RSA 加密），用于判定每文件密钥保护方式。
4. 跨样本比对两个 blob 的字节/哈希：若相同 → 说明密钥对被复用，存在 pay-once-decrypt-many（可用于评估受害者群体是否共用解密工具/密钥）。
5. 若评估勒索软件自身安全性：核对是否为每样本现场生成密钥对、AES key 是否用二层密钥封装；非现场生成的嵌密钥对即需在报告中指出复用风险。
6. 结合 `CryptGenKey` 高频率调用、白名单目录与网络共享枚举行为做检测规则。

## PoC

IDA 数据视图（原文截图要点）：

```text
.data:00000001400293D0 per_victim_embedded_pubkey    db 6
.data:00000001400293D1                              db 2
...                                                  ; 公钥 blob，内含 'RSA1',0
.data:00000001400293D8 aRsa1                         db 'RSA1',0

.data:0000000140028E20 per_victim_encrypted_privkey  db 7
.data:0000000140028E21                              db 2
...                                                  ; 用全局密钥加密过的私钥 blob
```

每文件 AES 密钥生成（原文截图反汇编）：

```asm
loc_1400049D5:
    lea     r9,  [rsp+250h+hKey]
    mov     edx, CALG_AES_256
    mov     r8d, 1                      ; CRYPT_EXPORTABLE
    mov     rcx, r14                    ; hProv
    call    cs:yCryptGenKey
    test    eax, eax
    jnz     short loc_140004A10
```

原文未给出完整恢复脚本；核心判据是"第二层密钥对在样本内预置、私钥已被全局密钥预加密"。

## 变体与关联

- 关联卡：[[code-analysis-reverse-windows-globeimposter3-guid-aes-victim-rsa-keypair-attacker-key-wrap]]（动态生成受害者 RSA 密钥对 + GUID 作 AES 密钥，攻击者公钥加密受害者私钥，属"现场生成"安全模型）；[[code-analysis-reverse-windows-gandcrab43-rsa-key-registry-gandrab-key-krab-ransom-lock]]（RSA1/RSA2 密钥与注册表存储）；[[code-analysis-reverse-windows-lockyou-c2-rsa-key-aes-iv-prefix-decrypt]]；[[code-analysis-reverse-windows-snake4444-ransomware-string-decrypt-bat-antiforensics]]。
- 同族变体：HERMES 与 Ryuk 使用同一套加密/密钥逻辑（见 [[code-analysis-reverse-windows-ryuk-hermes-same-source-callflow-marker-batch-attribution]]）。
- 边界：本文为静态分析结论，未给出实际解密工具；pay-once-decrypt-many 是否被利用取决于密钥对是否真的跨受害者复用。

## 检测与防御

- **检测**：EDR 监控进程内 `CryptGenKey`/`CryptExportKey` 高频调用与大量文件读写的组合；文件尾出现固定结构 key blob；对 `.data` 段中 `RSA1` 标识与高熵 blob 做 YARA 规则。
- **取证/响应**：比对多个受害者样本的 `per_victim_embedded_pubkey`/`per_victim_encrypted_privkey` blob，评估解密工具/密钥是否可复用；保留加密样本与勒索信做 key 归属分析。
- **防御**：离线备份 + 只读备份介质；阻止对 `vssadmin` 等卷影命令的异常调用；最小权限运行；网络共享访问控制，避免被 `WNetOpenEnum` 枚举后批量加密。
