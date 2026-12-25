---
id: code-analysis-reverse-anti-debug-panda-banker-ea-marker-self-copy-relaunch
title: Panda Banker 的 NTFS 扩展属性标记自拷贝重启门：NtSetEaFile 写入名为 BEAR 的 1486 字节 EA，原样本退出、副本检测到 BEAR EA 后才创建两个 svchost.exe 并注入
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: panda-banker-ea-marker-self-copy-relaunch
tags:
- windows
- malware-analysis
- reverse-engineering
- anti-debug
- ntfs
- extended-attributes
- ntseteafile
- self-copy
- panda-banker
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1420
  verified_at: '2026-12-20T11:27:39+08:00'
  notes: 已对照原文与图04/05核对：BEAR EA 1486 字节结构、4 个落地文件与副本查 BEAR 后创建 svchost 流程一致；已按原文改为给副本文件写 EA，未实测 EA 行为
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-panda-banker-ea-marker-self-copy-relaunch/
draft: false
kb_aliases:
- 扩展属性 BEAR 标记
- EA marker 自拷贝
- NtSetEaFile 标记
- NtQueryEaFile 重启门
- BEAR EA 1486
- 自拷贝副本判定
- Panda Banker 自我保护
---

## 一句话结论

Panda Banker 启动时先通过 `NtSetEaFile`（原文写作“Ntseteafiles API”）给恶意软件副本文件写入一个名为 `BEAR` 的 NTFS 扩展属性（EA）作为标记，随后原样本退出；副本（如 `blocklist.exe`，261KB，另有 3 个 0 字节文件）在扩展属性中查到 `BEAR` 后，才会继续走「创建两个 `svchost.exe` 并注入」的主流程。用 EA 而非普通文件/注册表键做标记，可把“首次运行的原始文件”和“带标记的副本”区分开，干扰单次运行样本的动态分析与重放。

## 原理

- **写入标记**：调用 `NtSetEaFile`，给恶意软件副本文件写一条 NTFS 扩展属性：
  - `NextEntryOffset = 0`、`Flags = 0x00`、`EaNameLength = 4`、`EaName = "BEAR"`、`EaValueLength = 1486`；
  - `EaValue` 为 1486 字节数据（原文示例开头 `83 18 92 54 cf d7 0d e1 61 21 1e 96 c6 ed 5a f0 …`，文章未说明其内容含义，可能是随机/加密数据）。
  - EA 存储在 NTFS 文件的 `$EA` 属性（`$EA_INFORMATION`/`$EA`）中，不增加文件可见大小，不改变文件数据区哈希（只有 NTFS 支持，FAT/exFAT 不支持）。
- **重启门**：
  1. 首次运行：创建 4 个文件（其中副本/payload 为 `blocklist.exe`），给副本文件设 EA `BEAR`，加载副本后原样本进程退出；
  2. 副本运行：在自身扩展属性中查到 `BEAR` → 创建两个 `svchost.exe` 进程并注入；查不到则不走主流程。
- **为什么这样设计**：
  - 区分原始样本与副本；对“运行一次就退出”的样本，分析者若只分析原始文件或只看首次进程会看不到后续注入行为；
  - EA 对文件工具（哈希、大小、资源管理器）不可见，简单按文件/注册表检查看不到标记；
  - 同一文件多次运行会被 EA 判定为“已标记”，影响行为触发条件。
- **与普通文件标记/互斥体对比**：EA 是文件自身属性，不依赖外部路径或全局内核对象；拷贝文件（保留 EA 的拷贝方式）会带走标记，可作“合法继承”判断。

## 触发条件

- 运行环境：Windows + NTFS 文件系统（EA 支持）；样本对副本文件有写属性权限（通常用户态即可对文件写 EA）。
- 副本文件路径可写（能写入 `$EA`）。
- 分析者分析副本时需确认拷贝方式是否保留 EA（例如复制到其他路径/另外的机器会丢失 EA），否则副本会重新走“首次运行”分支。

## 利用（分析）步骤

1. 在虚拟机中对样本抓 `NtSetEaFile`/`NtQueryEaFile` 调用（API Monitor、x64dbg 断点、ETW），记录 EA 名与长度。
2. 用 `fsutil file queryea <file>` 或解析文件 `$EA` 属性查看 `BEAR` 属性，确认 `EaValueLength=1486` 及数据内容。
3. 对照两次运行/原样本与副本：原样本给副本写 EA 后退出；带 `BEAR` 的副本继续创建两个 `svchost.exe` 并注入。
4. 在分析副本时保留 EA（整卷/原始拷贝，避免跨文件系统复制丢 EA），或在测试时手动构造/删除 EA 以复现分支。
5. 记录 4 个同目录文件（`blocklist.exe` 261KB 与 3 个 0 字节文件：`3561288849sdhlie.uwi`、`data_0.cus`、`xulstore.hye`）作为落地 IOC。

## PoC

无 PoC（原文给出了 EA 结构解析图与调用序列，未提供可执行代码）。

```text
# 标记写入后的 EA 结构（FILE_FULL_EA_INFORMATION 布局，按原文图 05）
NextEntryOffset = 0
Flags           = 0x00
EaNameLength    = 4
EaName          = "BEAR"
EaValueLength   = 1486
EaValue         = 83 18 92 54 cf d7 0d e1 61 21 1e 96 c6 ed 5a f0 ...
```

## 变体与关联

- 变体：用 `Zone.Identifier`（NTFS ADS）、`$EA`、文件 ADS 或注册表键做首次/二次运行标记的思路相近；本卡特指 `BEAR` EA 标记 + 原样本退出 + 副本注入的流程。
- 关联：[[code-analysis-reverse-anti-debug-nanocore-guardian-startup-gate-copy-relaunch]]（Nanocore guardian 式拷贝重启门）、[[code-analysis-reverse-anti-debug-command-line-argument-md5-gate]]（命令行标记门）、[[code-analysis-reverse-windows-panda-banker-c2-url-mt19937-host-fingerprint-xor]]（同一样本的其他手法）。
- 边界：BEAR 的 1486 字节值内容原文未解释；EA 仅在 NTFS 有效；不同拷贝方式可能丢失 EA。

## 检测与防御

- 检测：监控进程对自身文件调用 `NtSetEaFile`/`NtQueryEaFile` 且 EA 名为 `BEAR`（或非常见 EA）；`fsutil file queryea` 审计可执行文件的 EA；进程短命退出后同目录副本再启动并创建 `svchost.exe` 的链式行为；同目录 0 字节文件伴随出现。
- 防御：限制普通用户对可执行文件写 EA（NTFS 权限/ACL）；EDR 对 `NtSetEaFile` 写 EA 的调用告警；对 `svchost.exe` 的子进程/注入行为做规则；对 `BEAR` EA 与 `blocklist.exe` 等落地文件做 IOC 扫描。
