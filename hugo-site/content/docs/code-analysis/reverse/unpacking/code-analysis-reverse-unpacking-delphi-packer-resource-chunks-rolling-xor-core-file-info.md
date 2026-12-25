---
id: code-analysis-reverse-unpacking-delphi-packer-resource-chunks-rolling-xor-core-file-info
title: Delphi 加壳器 PE 资源分块藏载荷的静态提取：位图资源按 ID 存放，首 16 字节生成滚动 XOR key 解出 CORE_FILE_INFO（dwStartResourceId/dwNumberOfResources/dwChunkSize/dwSkipBytes/byDecryptionKey[0x10]/dwCoreFileSize/dwFileInResourceId），按块拼接后再滚动 XOR 还原载荷
type: scenario
domain: code-analysis
path: code-analysis/reverse/unpacking
technique: delphi-packer-resource-chunk-rolling-xor-core-file-info-extraction
tags:
- unpacking
- windows
- pe-resource
- rolling-xor
- delphi-packer
- malware-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1426
  verified_at: '2026-12-20T13:48:21+08:00'
  notes: 已对照原文与图06/07核对：位图资源 ID 706-727 连续（语言 1033）、首 16 字节生成滚动 XOR key、CORE_FILE_INFO 字段（dwNumberOfResources/dwChunkSize/dwStartResourceId/dwSkipBytes/byDecryptionKey[0x10]/dwCoreFileSize/dwFileInResourceId）、按 dwStartResourceId 起读取 dwNumberOfResources 个块后以新密钥二次滚动 XOR、6 个 MD5 均与原文一致；dwSkipBytes 用法原文未展开，已把 PoC 伪代码中臆测的切片写法改为中性表述；未实测。
url: /docs/code-analysis/reverse/unpacking/code-analysis-reverse-unpacking-delphi-packer-resource-chunks-rolling-xor-core-file-info/
draft: false
kb_aliases:
- Delphi 加壳器 资源 载荷 静态提取
- CORE_FILE_INFO 结构
- dwStartResourceId dwNumberOfResources dwChunkSize
- 位图资源 加密 载荷 滚动 XOR
- Delphi Crypter 免杀 解包
- byDecryptionKey 0x10 滚动 XOR
---

## 一句话结论

某个 Delphi 加壳服务（地下论坛售卖的 Delphi Crypter）把原始载荷拆成多个二进制段、以加密内容存进 PE 资源（位图资源，资源 ID 连续）；加壳器按硬编码资源 ID 读取首块资源，用前 16 字节生成 XOR key 对剩余字节做滚动 XOR，解出内部结构 `CORE_FILE_INFO`（含 `dwNumberOfResources`、`dwChunkSize`、`dwStartResourceId`、`dwSkipBytes`、`byDecryptionKey[0x10]`、`dwCoreFileSize`、`dwFileInResourceId`）；之后从 `dwStartResourceId` 起连续读取 `dwNumberOfResources` 个资源、按 `dwChunkSize` 分块拼成缓冲区，再用结构里的新密钥做一次滚动 XOR，即可静态还原出有效载荷可执行文件。

## 原理

- **资源藏匿**：原文样本的资源目录里可见大量资源（Resource Directory Entry ID 706、707… 每个都有语言 ID 1033 的 Resource Data Entry，图 06）；内容为加密过的“位图资源”，字节流呈周期性重复（如图 06 的 0x53 0x44 “SD” 重复），并非真正的位图数据。
- **第一层解密（引导结构）**：加壳器从资源里按硬编码的资源 ID 读取内容；前 16 字节用于生成 XOR key，通过滚动 XOR 方法解密其余字节。
- **解出的内部结构（图 07，原文）**：
  ```c
  struct CORE_FILE_INFO {
      DWORD dwNumberOfResources;
      ...
      DWORD dwChunkSize;
      ...
      DWORD dwStartResourceId;
      ...
      DWORD dwSkipBytes;
      ...
      BYTE  byDecryptionKey[0x10];
      DWORD dwCoreFileSize;
      DWORD dwFileInResourceId;
  };
  ```
  该结构用于引用各种资源 ID 对应的缓冲区（这些缓冲区同样经过加密和混淆）。
- **第二层组装**：从 `dwStartResourceId` 读到 `dwStartResourceId + dwNumberOfResources`，按 `dwChunkSize` 的块信息把各资源内容放到同一缓冲区。
- **第二层解密**：最终数据缓冲区准备好后，用结构中的 `byDecryptionKey` 再做一次滚动 XOR，即可生成有效载荷可执行文件。FireEye 在原文附了静态提取脚本（script.pdf）。
- **加壳器的伪装**：原文图 02 的论坛帖（“[Source] Delphi Crypter for Formbook”）代码注释写明故意 `uses` 引入 Windows/Messages/SysUtils/Variants/Classes/Graphics/Controls/Forms/Dialogs 等默认库与“graphics junks”，让程序看起来像正常窗体应用，转移静态分析注意力（图 01 中 PEStudio 的 Signature 为 Delphi 签名）。
- **家族分布（图 08）**：提取出的未加壳载荷包括 Lokibot（最多）、Pony、NanoCore、ISRStealer、NetWire、AZORult、CoinMiner、Remcos、nJRAT 等，说明这是多家威胁组织共用的“打包即免杀”服务；投递方式为垃圾邮件附件（宏文档或公式编辑器漏洞文档）下载 `http://5.152.203.115/win32.exe`（Lokibot）。

## 触发条件

- 样本由该 Delphi 加壳器打包：PE 带 Delphi 签名、资源目录内存在大量加密的位图资源；
- 需要先定位加壳器的硬编码资源 ID 与 `CORE_FILE_INFO` 结构（或其解密算法）才能静态提取；
- 目的为分析还原被包装的载荷（静态提取，不运行样本）。

## 利用步骤

1. 在资源目录中定位加密位图资源（连续资源 ID 区间，如 706 起）。
2. 按硬编码资源 ID 读取首块资源，取前 16 字节生成 XOR key，对其余字节做滚动 XOR → 得到 `CORE_FILE_INFO`。
3. 读取 `dwStartResourceId`、`dwNumberOfResources`、`dwChunkSize`、`dwSkipBytes`、`byDecryptionKey`、`dwCoreFileSize`、`dwFileInResourceId`。
4. 从 `dwStartResourceId` 开始按 `dwChunkSize` 读取 `dwNumberOfResources` 个资源块并拼接（原文未展开 `dwSkipBytes` 的具体用法）。
5. 用 `byDecryptionKey` 再做一次滚动 XOR → 得到载荷可执行文件（PE）。

## PoC

```text
（原文未给可直接运行的代码，附静态提取脚本 script.pdf；以下为按原文描述的流程伪代码）

blob = resource(hardcoded_id)                     # 首块加密资源
key  = blob[0:16]                                  # 前 16 字节生成 XOR key
core = rolling_xor(blob[16:], key)                # -> CORE_FILE_INFO

buf = b""
for rid in range(core.dwStartResourceId,
                 core.dwStartResourceId + core.dwNumberOfResources):
    buf += resource(rid)   # 按 dwChunkSize 分块拼接（dwSkipBytes 用法原文未展开）

payload = rolling_xor(buf, core.byDecryptionKey)  # 第二层滚动 XOR
# payload 即被包装的可执行文件
```

## 变体与关联

- [[code-analysis-reverse-windows-pe-resource-directory-three-level-tree-parse]]：PE 资源目录三层树解析（类型→ID→语言）用于定位这些资源。
- [[code-analysis-reverse-windows-shellcode-rolling-xor-embedded-cs-pe]]：滚动 XOR 自解密内嵌 PE 的另一实例。
- [[code-analysis-reverse-windows-darkgate-marker-xor-keyindex-manual-pe-loader]]：Delphi 加载器 + 递变 XOR 解 payload 的实例。
- [[code-analysis-reverse-windows-resource-section-embedded-pe-restorator]]：资源节藏内嵌 PE 的提取。
- [[code-analysis-reverse-anti-debug-user-interaction-window-switch-cursor-idle]]：同批样本加壳器的反沙箱用户交互检测。

## 检测与防御

- 检测：PE 资源目录中大量“位图/自定义”资源且内容高熵或呈周期性重复；对资源批量做滚动 XOR 试探性解密；邮件网关拦截带宏/公式编辑器漏洞文档及已知 IOC（原文给出 6 个 MD5：853bed3ad5cc4b1471e959bfd0ea7c7c 等）。
- 防御：及时修补公式编辑器漏洞、禁用宏；沙箱需模拟用户行为（见关联卡）；以静态提取脚本替代动态引爆还原载荷。
