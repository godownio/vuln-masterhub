---
id: code-analysis-reverse-windows-danabot-delphi-junk-api-hash-string-dword
title: DanaBot 反分析三件套：Delphi 垃圾代码（冗余指令/条件/循环）+ Windows API 函数哈希 + 加密字符串以 DWORD 数组存放（key + 替换解密）
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: danabot-delphi-junk-code-api-hash-dword-array-string-decrypt
tags:
- windows
- malware-analysis
- danabot
- banking-trojan
- anti-analysis
- obfuscation
- api-hashing
- string-encryption
- delphi
- reverse-engineering
cve: []
severity: low
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1424
  verified_at: '2026-12-20T12:44:54+08:00'
  notes: 已对照原文核对；三种反分析手法均为原文概括描述（置信度 low 合理），细节（哈希算法/key）原文未给出
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-danabot-delphi-junk-api-hash-string-dword/
draft: false
kb_aliases:
- DanaBot 反分析
- DanaBot 字符串解密
- DanaBot API 函数哈希
- Delphi 垃圾代码
- DanaBot DWORD 数组加密字符串
- DanaBot IDA 解密脚本
- DanaBot 栈垃圾混淆
---

## 一句话结论

DanaBot（Delphi 编写）用三件套对抗逆向与自动化分析：大量**垃圾代码**（额外的指令、条件判断与循环）干扰反编译与控制流理解；**Windows API 函数哈希**——不保留 API 名字符串、运行时解析；**加密字符串**——字符串字符按 DWORD 数组存放，需用 key 和基本替换规则解密（公开分析中已有对应的 IDA Pro Python 解密脚本可还原 loader 与主模块的字符串）。三者叠加使 `strings`、导入表与自动化分析工具拿不到有效信息，必须先做字符串/API 名还原才能定位 C2、CryptDeriveKey 等关键调用。

## 原理

- **垃圾代码**：在真实逻辑之间插入冗余指令、恒真/恒假条件与空转循环（原文称「明显的垃圾代码」），使反编译器生成的控制流图膨胀、真实分支被淹没，也干扰基于反汇编特征的模式匹配。加之 Delphi 编译产物本身与 MSVC 风格的自动化识别不同，进一步增加分析成本。
- **API 函数哈希**：不依赖导入表里的 API 名，函数名以哈希形式存在于代码中，运行时在系统 DLL 导出表中按哈希匹配解析地址（同 Emotet 等家族的做法）。静态看不到 `CryptDeriveKey`、`socket` 等 API 名，导入表也很干净。
- **DWORD 数组加密字符串**：明文字符串不出现在数据段，字符串的字符保存在 DWORD 数组里，用 key 与一套基本替换（substitution）规则解密还原（原文未给出具体 key/替换表，仅说明存在公开的 IDA Pro Python 脚本）。
- **为什么有效**：自动化分析与快速 triage 主要依赖字符串、导入表和可读控制流；这三类手法分别针对这三条通道。对分析者而言，逆向顺序必须是「先去垃圾代码噪声 → 还原字符串/API 哈希解密例程 → 再按语义定位网络与加密调用」。
- **相关物证**：同一分析中 C2 IP 也以 DWORD 常量存放（如 `g_c2_45_77_231_138 dd 8AE74D2Dh`），进一步印证「数据不使用明文/字符串」的整体设计取向。

## 触发条件

- 逆向 DanaBot v2.x（Delphi）样本；静态 `strings`/导入表几乎没有可用信息，函数与数据显得杂乱。
- 需要还原 C2 IP、配置名、API 名称或加密例程，才能继续协议与载荷分析。

## 利用步骤

1. 识别 Delphi 编译特征（RTTI/表单资源、VCL 字符串、Delphi 运行时结构），确认样本族与语言。
2. 在 IDA 中寻找形如 DWORD 数组的密文块及其引用点（解密例程），定位字符串解密函数。
3. 使用公开的 DanaBot 分析脚本（IDA Pro Python 字符串解密脚本、loader/主模块 API 哈希列表与哈希函数脚本）批量还原字符串与 API 名；对 API 哈希建立「系统 DLL 导出名 → 哈希」反查表。
4. 清理垃圾代码噪声：优先跟踪真实调用的 xref（如 CryptDeriveKey、网络发送、文件操作），结合动态调试确认关键路径。
5. 还原出 API 与字符串后，再进入协议分析（183 字节 header）、下发解密（MD5 subheader key）与 C2 列表提取。

## PoC

无独立 PoC（原文未给出哈希算法、key、替换表或脚本代码；需使用公开 IDA 脚本或按样本自行提取解密例程）。可操作的替代：在 IDA 中对 DWORD 数组密文的引用函数下断，观察运行时解密后的缓冲区（内存断点/断点日志）得到明文字符串。

## 变体与关联

- 关联：[[code-analysis-reverse-windows-danabot-c2-ip-dword-decoy-rotation]]（DWORD 常量形式的 C2 IP 与诱饵）、[[code-analysis-reverse-windows-danabot-module-config-decrypt-md5-subheader-key]]（还原 API 后才能定位到的 CryptDeriveKey/AES 逻辑）、[[code-analysis-reverse-windows-danabot-c2-binary-protocol-commands]]（协议还原）。
- 同类手法：[[code-analysis-reverse-obfuscation-emotet-stack-api-hash-export-resolve]]（栈上 API 哈希数组 + 导出表遍历解析）、[[code-analysis-reverse-windows-danabot-c2-ip-dword-decoy-rotation]]。
- 边界：原文对本卡的三种手法只有概括描述（未给算法/参数），本卡置信度低，仅记录该家族的反分析组合与还原顺序。

## 检测与防御

- 检测：Delphi 样本导入表稀疏、字符串熵高/无明文字符串；运行时存在遍历导出表解析 API 的行为；内存中出现动态解密出的字符串（如模块名、配置名）。
- 防御：EDR 以行为而非静态字符串为主（CryptDeriveKey + 443 非 TLS socket + rundll32 组合）；沙箱做内存扫描与 API 调用序列监控；静态侧可对 DLL 导出名哈希遍历做 YARA 匹配。
