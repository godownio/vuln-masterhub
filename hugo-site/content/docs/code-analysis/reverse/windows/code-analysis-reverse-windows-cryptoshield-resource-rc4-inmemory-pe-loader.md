---
id: code-analysis-reverse-windows-cryptoshield-resource-rc4-inmemory-pe-loader
title: CryptoShield 勒索加载器：资源段 RC4 加密 PE（首字节非 Z 才解密）解密后在内存加载并跳 OEP
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: cryptoshield-resource-rc4-decrypt-inmemory-pe-loader
tags:
- ransomware
- loader
- rc4
- resource
- pe
- in-memory-load
- windows
- reverse
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1529
  verified_at: '2026-12-22T12:05:18+08:00'
  notes: 已对照原文核对：资源名、首字节非 Z 才 RC4 解密、RC4 密钥、解密结果为 PE、内存加载跳 OEP 均与原文文字一致；原文 24 处图片为空链接无截图可看，卡未依赖图内细节（并注明原文未给内存加载 API 与 Z 分支语义）；已删去原文未述的「磁盘不落地」措辞。dedup 为 new（无重复/疑似重复），与资源异或 .NET 加载器等 related 卡非同一条链。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-cryptoshield-resource-rc4-inmemory-pe-loader/
draft: false
kb_aliases:
- CryptoShield loader
- 资源段 RC4 解密 PE
- RC4 内存加载 PE
- BKJSYHFIOAJSHBGYHFJHASIODFJHAHIJOSKLFAS
- 勒索软件加载器
- 资源段加载器
---

## 一句话结论

CryptoShield 勒索样本是一个不足 100K 的 loader：它从自身资源段读取名为 `BKJSYHFIOAJSHBGYHFJHASIODFJHAHIJOSKLFAS` 的加密数据，判断首字节不是 `Z` 时用 RC4（密钥 `P*2&%@jJFHSUFH3`）解密出真正的勒索 PE，再在内存中加载该 PE 并跳到其 OEP 执行。

## 原理

- **资源段藏载荷**：可执行文件把加密后的勒索程序作为资源（类型名 `BKJSYHFIOAJSHBGYHFJHASIODFJHAHIJOSKLFAS`）保存，静态查杀只能看到 loader 本体。
- **首字节标记**：读取资源后判断第一个字节是否为字符 `Z`（0x5A）；不是则进入解密流程（原文未说明 `Z` 分支含义，可能是已解密/占位标记）。
- **RC4 解密**：解密算法为 RC4，密钥 `P*2&%@jJFHSUFH3`；解密后的内容为合法 PE 文件，可 dump 出来留作后续分析。
- **内存加载跳 OEP**：程序在内存中加载解密出的 PE，并跳到该 PE 的 OEP（入口点）处执行，由真正的勒索程序扫描磁盘加密文件。
- 该 loader 起"壳"的作用：加密资源 + 内存加载避开静态特征。

## 触发条件

- 分析侧：拿到 CryptoShield 样本（PE，<100K，含上述资源名）。
- 运行侧：样本被执行即走 资源读取 → 判定 → RC4 解密 → 内存加载 流程。

## 利用步骤

1. 用资源查看工具/IDA 定位资源 `BKJSYHFIOAJSHBGYHFJHASIODFJHAHIJOSKLFAS`，dump 出加密数据。
2. 校验首字节是否为 `Z`；非 `Z` 则用 RC4 密钥 `P*2&%@jJFHSUFH3` 解密。
3. 解密结果应为 PE（MZ 头），保存为文件供静态分析。
4. 动态调试：在内存加载与跳 OEP 处下断，dump 内存中的勒索 PE，与静态解密结果比对。
5. 转入勒索主体分析（用户 ID 生成、加密流程、密钥产生）。

## PoC

无 PoC（样本分析类，不提供可执行载荷）。关键要素：

```text
资源名: BKJSYHFIOAJSHBGYHFJHASIODFJHAHIJOSKLFAS
首字节判定: 0x5A ('Z') → 不在此分支；否则 RC4 解密
RC4 密钥: P*2&%@jJFHSUFH3
解密结果: PE 文件（勒索主体），内存加载后跳 OEP
```

## 变体与关联

- 关联：[[code-analysis-reverse-windows-native-resource-xor-dotnet-ransomware-loader]]（原生加载器从资源异或解密 .NET 勒索模块）；[[code-analysis-reverse-windows-loader-pre-main-stub-xor-decrypt-hash-api-rsrc]]（资源段 + XOR + 哈希解析 API）；[[code-analysis-reverse-windows-lz4-embedded-pe-rwx-memory-loader]]（内嵌压缩 PE 内存加载）。
- 关联：[[code-analysis-reverse-windows-cryptoshield-hardcoded-key-aes-derive-offline-recovery]]（本样本解密出的勒索主体的加密与离线恢复）。
- 边界：原文未给出 loader 的具体内存加载 API 与 PE 映射方式；`Z` 首字节分支语义未说明。

## 检测与防御

- 检测：样本中出现资源名 `BKJSYHFIOAJSHBGYHFJHASIODFJHAHIJOSKLFAS`；对资源做 RC4 解密后出现 PE 头；内存中出现匿名可执行 PE 映像；`P*2&%@jJFHSUFH3` 字符串。
- 防御：静态查杀结合资源解密/内存扫描；EDR 监控进程内加载 PE 与跳 OEP 行为；备份优先。
