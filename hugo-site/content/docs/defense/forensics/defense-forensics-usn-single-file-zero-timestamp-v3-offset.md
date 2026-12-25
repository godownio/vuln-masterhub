---
id: defense-forensics-usn-single-file-zero-timestamp-v3-offset
title: fsutil usn readdata 单文件 USN 查询的 Time Stamp=0 与 Reason=0 不是时间清零；USN_RECORD_V3 文件名偏移 0x4c，与扩展目录通知 0x54 差 8 字节
type: scenario
domain: defense
path: defense/forensics
technique: usn-single-file-query-zero-timestamp-record-v3-offset
tags:
- forensics
- windows
- ntfs
- usn
- journal
- fileid
- record-parsing
- timeline
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:10:37+08:00'
  notes: 已对照原文核对；单文件 USN 查询零时间戳语义与 V3 偏移 0x4c 与原文一致；已修正结构差异的表述。
url: /docs/defense/forensics/defense-forensics-usn-single-file-zero-timestamp-v3-offset/
draft: false
kb_aliases:
- fsutil usn readdata
- FSCTL_READ_FILE_USN_DATA
- 单文件 USN 查询 零时间戳
- USN_RECORD_V3 FileNameOffset 0x4c
- Time Stamp = 0 1601
- USN Reason 0
- 卷变更日志 改名历史
---

## 一句话结论

对单个文件执行 `fsutil usn readdata <file>`（`FSCTL_READ_FILE_USN_DATA`）看到的 `Time Stamp = 0`（显示 1601-01-01）、`Reason = 0` 是接口语义，不代表时间被清零、更不能证明文件没改过名：该接口返回记录中的 TimeStamp、Reason、SourceInfo 不提供有效历史事件信息，`Usn` 只是该文件最后一次写入 USN 日志对应的值。要还原改名/替换历史必须拿覆盖相应时段的卷级 USN 变更日志；另外 `USN_RECORD_V3` 的文件名偏移是 `0x4c`（FileNameLength=0x10 个字节），与 `FILE_NOTIFY_EXTENDED_INFORMATION` 的 `0x54` 差 8 字节，不能复用同一个 struct。

## 原理

- **接口语义不同**：`FSCTL_READ_FILE_USN_DATA` 是「当前文件状态」查询，返回 FileReferenceNumber、ParentFileReferenceNumber、Usn、TimeStamp、Reason、SourceInfo、SecurityId、FileAttributes、FileNameOffset、FileNameLength、FileName。按文档，单文件读取返回的 `TimeStamp`、`Reason`、`SourceInfo` 不提供有效的历史事件信息；`Usn` 是该文件最后一次写入日志对应的 USN。把 0 当作「被清时间」或「无改名」都是误读。
- **实测输出**：`fsutil usn readdata bird.txt` 显示 `FileRef#` 末尾 `0022000000181ace` 与当前 `bird.txt` 文件 ID 一致、`FileName = bird.txt`、`Usn` 有值，但 `Time Stamp = 0`、`Reason = 0`；`Major Version = 3`，`File Name Offset = 0x4c`，`File Name Length = 0x10`（16 字节正好 8 个 UTF-16 码元，够 `bird.txt`）。
- **两个结构不能混用**：`FILE_NOTIFY_EXTENDED_INFORMATION` 的文件名从 `0x54` 开始；`USN_RECORD_V3` 是 `0x4c`，两者字段布局不同（V3 用 16 字节 `FILE_ID_128` 文件引用号与父引用号；V2 为 8 字节、FileNameOffset 0x3c）。两者都带文件引用号、父目录和文件名，直接复用前文的 struct 就会读偏 8 字节。
- **回放历史要靠卷级日志**：要找出这次改名，需要覆盖对应时段的卷变更日志（USN journal），按卷、文件引用号、父目录分组，再看改名前后名字。只拿到这一条单文件状态查询，只能确认「当前 `bird.txt` 对应这个文件引用号」，不能把此前观察到的四条改名通知补进时间线。
- **为什么值得核对**：`fsutil usn readdata` 的输出很容易被当成「时间戳被清零/文件没有历史」的证据；对取证报告来说，这是把「查询语义未提供」误写成「历史事实为空」。

## 触发条件

- Windows NTFS 卷，需要判断某文件是否改名/被替换及其时间。
- 手头有 `fsutil usn readdata` / `FSCTL_READ_FILE_USN_DATA` 的单文件查询输出（或文件本身），需要核对是否可用作时间线证据。
- 要重建历史时，需卷的 USN journal 在该时段处于启用并保留状态。

## 利用步骤

1. 先看单文件查询的基本字段：`Major Version`（3 即 `USN_RECORD_V3`）、`File Name Offset`、`File Name Length`、`FileRef#`、`Usn`。
2. **不要**拿 `Time Stamp`/`Reason`/`SourceInfo` 做时间或动作结论（0 不是「清零」）；只把 `Usn`、文件引用号、父目录、当前文件名记为「查询时刻状态」。
3. 解析时按版本选结构：V3 的 FileNameOffset 为 0x4c；`FileNameLength` 是字节数，按 UTF-16LE 解码；不要套用 `FILE_NOTIFY_EXTENDED_INFORMATION` 的 0x54。
4. 要查改名/替换历史：改用卷级 USN journal（`FSCTL_QUERY_USN_JOURNAL` / `FSCTL_READ_USN_JOURNAL` 或等价工具），按（卷，FileReferenceNumber，ParentFileReferenceNumber）分组，查看同名/同对象在时段内的记录与名字变化。
5. 若历史日志不存在或未覆盖时段，在报告里明确写「只有当前状态，无法还原改名时间线」，不要用 0 值填补。

## PoC

```text
fsutil usn readdata bird.txt
# File Ref# : ... 0022000000181ace
# File Name  : bird.txt
# Usn        : <非 0 值>
# Time Stamp : 0  (显示为 1601-01-01 —— 不是被清零，是此接口不提供历史时间)
# Reason     : 0
# Major Version = 3
# File Name Offset = 0x4c
# File Name Length = 0x10      # 字节数，UTF-16LE 解码为 "bird.txt"
```

```text
USN_RECORD_V3 固定头 0x4c → FileName；FILE_NOTIFY_EXTENDED_INFORMATION 0x54 → FileName
（两种结构字段布局不同；V3 用 16 字节 FILE_ID_128；V2 为 8 字节、FileNameOffset 0x3c）
```

## 变体与关联

- 关联 [[defense-forensics-readdirectorychangesex-fileid-rename-correlation]]：扩展目录通知（`FILE_NOTIFY_EXTENDED_INFORMATION`，文件名 0x54）是实时订阅，带 FileId；与 USN 日志的记录结构与生命周期都不同。
- 关联 [[defense-forensics-replacefile-handle-path-mmap-fileid-diverge]]、[[defense-forensics-replacefile-zoneidentifier-creation-time-attribution]]：文件替换后的对象/时间归属。
- 变体：USN_RECORD_V2（8 字节文件引用号，FileNameOffset 0x3c）；不同 Windows/ntfs 版本字段宽度不同，解析前先核对 Major Version。
- 边界：单文件查询是状态快照，不能回答「历史上何时改过名」；没有卷级日志时不要重建时间线。

## 检测与防御

- **取证侧**：尽早保全并导出卷级 USN journal（启用/保留时长受系统配置影响），解析时按版本选结构并按文件引用号+父目录关联；把单文件查询定位为「当前状态核对」而非时间线证据。
- **检测侧**：对 NTFS 改名/替换类事件以 USN/目录通知/ETW 多源互补；注意日志被清理、卷未开 journal 的盲区。
- **防御侧**：关键卷保持 USN journal 启用与足够保留；限制可清除/篡改日志的权限，并把日志外送留档。
