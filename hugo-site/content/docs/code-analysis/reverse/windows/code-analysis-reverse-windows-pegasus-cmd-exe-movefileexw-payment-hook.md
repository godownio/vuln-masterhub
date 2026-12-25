---
id: code-analysis-reverse-windows-pegasus-cmd-exe-movefileexw-payment-hook
title: Pegasus 支付拦截模块 mod_KBRI_hd：注入 cmd.exe hook MoveFileExW 分析文件复制中的支付数据，命中即上报 C&C 并按模板即时替换付款信息，经硬编码命名管道 pg<25位十六进制串> 与主模块通信
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: pegasus-mod-kbri-cmd-exe-movefileexw-payment-interception-hook
tags:
- windows
- malware-analysis
- pegasus
- buhtrap
- banking-trojan
- api-hook
- cmd-exe
- payment-fraud
- named-pipe
- reverse-engineering
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1446
  verified_at: '2026-12-21T00:23:25+08:00'
  notes: 已对照原文及图 09 核对：mod_KBRI_hd 注入 cmd.exe 拦截 MoveFileExW 分析复制文件、命中通知 C&C 并可按模板替换付款信息、szStartPattern/szEndPattern 为 <ED101 / </ED101>（图 09 逐字一致）、硬编码命名管道与主模块通信；硬编码管道 IOC 已匿名；原文未展开 hook 实现，未复现。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-pegasus-cmd-exe-movefileexw-payment-hook/
draft: false
kb_aliases:
- mod_KBRI_hd 支付拦截
- Pegasus 支付劫持
- cmd.exe hook MoveFileExW
- 硬编码管道 pg<25位十六进制串>
- ED101 模板标记
- Pegasus 付款信息替换
---

## 一句话结论

Pegasus 的 `mod_KBRI_hd` 模块注入 `cmd.exe`，拦截 `MoveFileExW` 调用来监听所有被复制/移动的文件——银行支付流程会经文件复制传递支付数据；若被复制文件含攻击者感兴趣的支付数据，就通知 C&C 服务器，并具备按模板即时写入/替换付款信息的能力；该模块与主模块通信的命名管道不随机，而是硬编码 `\\.\pipe\pg<25位十六进制串>`（原值已匿名）。

## 原理

- **注入点选择**：`mod_KBRI_hd` 注入 `cmd.exe` 进程——银行支付机制（原文：'这可是银行支付机制的一部分'）在本机经 cmd/文件复制流转支付数据，hook 用户态的命令行进程即可在最贴近"复制文件"的位置观察业务数据。
- **拦截面**：hook `MoveFileExW`（文件移动/重命名/复制 API），分析所有被复制文件的内容。
- **命中判定**：若复制的文件包含攻击者感兴趣的支付数据 → 向 C&C 发送通知；模块还支持"使用模板飞速写入并即时替换付款信息"（对支付数据做替换，即篡改收款信息一类）。
- **搜索模式**：截图里的样本代码注释 `// decrypt pattern signatures`，`szStartPattern = CRSTRA("<ED101 ", ...)`、`szEndPattern = CRSTRA("</ED101>", ...)`——支付数据位于 `<ED101 ` 与 `</ED101>` 标记之间（模板/文件格式标记）。
- **与主模块通信**：通过命名管道 `\.\pipe\pg<25位十六进制串>`（硬编码，非随机生成），与 Pegasus 其他随机命名的管道不同。

## 触发条件

- Pegasus 已感染并在目标进程空间加载 `mod_KBRI_hd`（原文未说明注入方式，只说注入 `cmd.exe`）。
- 受害主机的银行/支付流程通过 `MoveFileExW` 复制或移动含支付数据的文件（带 `<ED101 ... </ED101>` 标记）。
- 管道 `\\.\pipe\pg<25位十六进制串>` 可供模块与主模块建立 IPC。

## 利用步骤

1. `mod_KBRI_hd` 注入 `cmd.exe` 并 hook `MoveFileExW`。
2. 受害者支付业务触发文件复制/移动，hook 截获调用并读取被复制数据。
3. 用模板标记（`<ED101 ` … `</ED101>`）识别支付数据；命中则通知 C&C，并按模板改写付款信息后走原有复制流程写回。
4. 模块经硬编码命名管道 `\\.\pipe\pg<25位十六进制串>` 与主模块交换数据。

## PoC

无 PoC（原文只给出搜索模式代码片段与管道名，hook 实现/模板格式未展开）：

```c
// decrypt pattern signatures
szStartPattern = CRSTRA("<ED101 ", ...);
szEndPattern   = CRSTRA("</ED101>", ...);
```

管道名：`\\.\pipe\pg<25位十六进制串>`

## 变体与关联

- 同篇同族：[[code-analysis-reverse-windows-pegasus-domain-replication-smb-admin-share-wmi-seeded-dropper]]、[[code-analysis-reverse-windows-pegasus-mailslot-credential-broadcast-xor-envelope]]、[[code-analysis-reverse-windows-pegasus-c2-buildchain-hash-des-cbc-egress-working-hours]]。
- 同类支付篡改：[[code-analysis-reverse-windows-payment-qr-realtime-substitution-magnifier]]（屏幕截图替换支付二维码），本卡是"文件复制层 API hook + 模板替换"的另一路。
- 边界：原文对 hook 实现（inline hook/IAT hook？）、模板内容、付款信息替换方式均未展开，细节以原文为准。

## 检测与防御

- **检测**：cmd.exe 内的模块注入与 `MoveFileExW` 的非常规 hook；命名管道 `\\.\pipe\pg<25位十六进制串>` 的存在/连接；被复制文件中出现 `<ED101 `、`</ED101>` 标记且内容与原文不同（付款信息被改）。
- **防御**：对支付数据文件做传输前后完整性/签名校验；限制/监控 cmd.exe 的代码注入与 API hook（EDR）；对银行支付主机做白名单与命名管道枚举；检测随机进程外的管道名。
