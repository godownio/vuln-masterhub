---
id: defense-forensics-fileid-unchanged-content-modified-byte-compare
title: 文件 ID、创建时间、长度与 HostUrl 全一致不等于内容未变：原地单字节修改不改 FileId，必须逐字节/哈希对比基线
type: scenario
domain: defense
path: defense/forensics
technique: fileid-unchanged-content-modification-byte-baseline
tags:
- forensics
- windows
- ntfs
- fileid
- file-identity
- integrity
- byte-compare
- hash
- triage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:10:43+08:00'
  notes: 已对照原文核对；原地改一字节 FileId 不变、0x119 差异、长度 3215 与原文一致。
url: /docs/defense/forensics/defense-forensics-fileid-unchanged-content-modified-byte-compare/
draft: false
kb_aliases:
- FileId 相同 内容不同
- 文件 ID 不能证明内容
- 原地修改不改变 FileId
- 逐字节对比 基线
- 文件名不变 内容改了
- 哈希 基线 比对
---

## 一句话结论

在 NTFS 上原地改写文件内容（不重命名、不替换）不会改变文件 ID、创建时间、`HostUrl` 或长度：实验把下载文件 `proof.txt` 中 `Avian` 的首字母 `A` 改成小写 `a` 后，前后 File ID 一致（同一 `...00181ddd`）、创建时间一致、HostUrl 一致、长度同为 3215，只有与基线副本逐字节比较才发现 `0x119: 41 → 61` 这一处差异。File ID 只区分对象、不承诺内容不变；拿备份的 File ID 去和新下载文件的 File ID 比更是答非所问。

## 原理

- **FileId 标识文件对象（MFT 记录/文件索引），不是内容摘要**：原地写数据只改文件数据区，不换对象，所以 File ID、创建时间等元数据可以完全不变；长度也可以是替换等长（1 个 ASCII 字符换 1 个 ASCII 字符）。
- **实验过程**：重新下载 `rfc1149.txt` 为 `proof.txt`，先与第一组备份 `bird.bak` 逐字节比较确认相同（同一份基准）；然后只在 `proof.txt` 原文件上把标题里 `Avian` 的首字母 `A` 改为 `a`，无重命名、无替换。
- **对照结果**：修改前后 `proof.txt` 自身 File ID 末尾同为 `0010000000181ddd`，创建时间相同，`HostUrl` 相同，长度同为 3215；与基准比较只见 `00000119: 41 61`（原字节 A 与小写 a）。
- **两次比较问的是不同问题**：身份比较用 `proof.txt` 自己修改前后的 ID；内容比较用基准文件 `bird.bak` 与修改后的 `proof.txt`。若拿备份的 ID 与新下载文件的 ID 比（例如 `bird.bak` 的旧下载 ID vs `proof.txt` 自身 ID），比较对象从一开始就错了。
- **回到文件身份卡**：File ID 能把同一名字下先后出现的两份不同文件（替换前后）拆开，但它不能告诉你某一时刻方法体操作数是多少；内容一致与否只能靠字节/哈希基线。

## 触发条件

- 需要证明/排除「文件内容被改过」：样本取证、证据完整性、更新前后核对。
- 只有元数据（File ID、时间、大小、HostUrl）或只有不合适的比较对象（备份 vs 新下载）可用。
- 文件系统允许原地写（同对象）而不触发重命名/替换。

## 利用步骤

1. 先确定基线：在可信时点保存副本并计算哈希（或保留原始字节数组）。
2. 事件/取样后，对同一对象计算哈希，或逐字节与基线比较，标出差异偏移（示例 `0x119`: `41` → `61`）。
3. 不要用 File ID / 创建时间 / 长度 / HostUrl 的「一致」直接推出内容未变。
4. 需要时先用 File ID 确认比较的是同一对象（身份比较），再做字节比较（内容比较），两个结论分开写。
5. 若只有 File ID 信息，只能做「是否同一对象」的映射，涉及内容要看数据本身、USN 日志（DATA_OVERWRITE/DATA_EXTEND 等）或哈希。

## PoC

```text
# proof.txt 与基准 bird.bak 逐字节一致后：
# 原地把 "Avian" 的首字母 A 改为 a
# 修改前后 proof.txt 自身 File ID: ...0010000000181ddd（相同）
# 创建时间相同; HostUrl 相同; 长度同为 3215
# 与基准逐字节对比: 00000119: 41 (A) -> 61 (a)
```

## 变体与关联

- 关联 [[defense-forensics-replacefile-handle-path-mmap-fileid-diverge]]：替换场景中 File ID 变化可以区分对象，但句柄读旧、路径读新，仍要按对象取证。
- 关联 [[defense-forensics-replacefile-zoneidentifier-creation-time-attribution]]：创建时间与 HostUrl 也可能属于「旧对象」，不能作为内容来源的单独依据。
- 关联 [[defense-forensics-usn-single-file-zero-timestamp-v3-offset]]：USN 记录可记录数据修改/覆盖事件；单文件 USN 查询的零值不能当无修改证据。
- 变体：等长替换最不易被长度发现；大范围改写可能只改时间不换对象；哈希/逐字节比较是直接手段。
- 边界：File ID 的稳定性取决于文件系统与操作类型（替换、删除重建、复制到新路径会产生不同对象）；不同副本的 ID 不可直接比较。

## 检测与防御

- **取证/检测侧**：完整性以哈希/签名/字节比对为准，元数据仅做辅助；比较记录里注明「比较的两个对象分别是谁」。
- **防御侧**：对关键文件做基线哈希与周期性校验；监控对敏感文件的写操作（USN/ETW）；备份副本用于对照。
- **分析侧**：输出报告时把「身份一致」与「内容一致」分列，避免用 File ID 一致掩盖内容改动。
