---
id: defense-forensics-replacefile-zoneidentifier-creation-time-attribution
title: ReplaceFile 后的创建时间与 Zone.Identifier/HostUrl 归属被替换目标、正文与 FileId 归属替换源：下载来源与内容分离取证
type: scenario
domain: defense
path: defense/forensics
technique: replacefile-zoneidentifier-creationtime-attribution
tags:
- forensics
- windows
- ntfs
- ads
- zone-identifier
- motw
- replacefile
- fileid
- browser-download
- sysmon
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:10:40+08:00'
  notes: 已对照原文核对；创建时间/Zone.Identifier/HostUrl 归属与两组实验数值(3215/9519/FileId 末位/时间)与原文一致。
url: /docs/defense/forensics/defense-forensics-replacefile-zoneidentifier-creation-time-attribution/
draft: false
kb_aliases:
- ReplaceFile Zone.Identifier 归属
- 文件替换后 HostUrl 还在旧文件
- 创建时间 保留目标 File ID 来自源
- 命名流 同名流不覆盖则保留目标
- 下载来源 与 正文 分离
- Mark of the Web 取证 替换
- Sysmon Event ID 15 Zone.Identifier
---

## 一句话结论

用 `ReplaceFile` 把本地新建文件替换到一份已下载文件的路径后，新路径上的**正文与 File ID 属于替换源（本地文件）**，而**创建时间与未被覆盖的 `Zone.Identifier`（含 `HostUrl`）属于被替换目标（旧下载文件）**；只有替换源自身也带同名流时，保留的才是源的流。因此创建时间、HostUrl 与正文并非三份独立佐证——一次替换就可能同时把本地正文挂在旧下载来源下。读取时 `Zone.Identifier` 是默认流之外的命名流，NTFS 不为每个流单独维护时间。

## 原理

- **ReplaceFile 的继承规则**：`ReplaceFile` 保留**目标原有创建时间**；结果的 **File ID 来自替换来源**；旧目标上的**命名流只有在替换来源中不存在同名流时才保留**。
- **实验一（源没有流）**：在独立浏览器配置中下载 `rfc1149.txt` 为 `bird.txt`（3215 字节，带 `Zone.Identifier`；History 的 `downloads` 记录接收 3215 字节、目标路径以 `\bird.txt` 结尾，URL 末尾 `rfc1149.txt`），再本地新建无 `Zone.Identifier` 的 `note.txt`（正文 `LOCAL NOTE`），用 `[IO.File]::Replace(note.txt, bird.txt, bird.bak)` 替换：
  - 替换后 `bird.txt` 正文是 `LOCAL NOTE`（长度不是 3215）；`bird.bak` 是 3215 字节；
  - `bird.txt` 的创建时间读出来是 02:14:39.2186335 UTC（与 `bird.bak` 一致）；源 `note.txt` 原创建时间 02:16:42 UTC；
  - 原下载文件 File ID 末尾 `...00166389` 出现在 `bird.bak`；本地便笺 File ID 末尾 `...00181ace` 出现在 `bird.txt`；
  - `HostUrl` 仍在 `bird.txt` 上（沿用旧目标），看起来「来源地址 + 创建时间」都指向下载。
- **实验二（源也有流）**：旧 `control.txt`（下载 `rfc1149.txt`）换入 `qos.txt`（下载 `rfc2549.txt`，9519 字节，两侧都有 `Zone.Identifier`、ZoneId 都 3）：替换后备份的 `HostUrl` 指向 1149，目标的 `HostUrl` 指向 2549——源自带同名流时，保留的是源的。
- **流与时间**：先读 `bird.txt` 默认数据流得到 `LOCAL NOTE`；指定 `-Stream Zone.Identifier` 读到的是命名流。NTFS 不按流维护独立的文件时间，仅凭文件创建时间判断 `HostUrl` 的产生时间，会把正文和来源信息混在一起。
- **下载记录关联**：Chromium 系浏览器 History 库的 `downloads` 与 `downloads_url_chains` 按 `id` 关联；目标路径以 `\bird.txt` 结尾可筛出记录。有重定向时一个下载 ID 可对应多条 URL，需看 `chain_index`。
- **进程/时间佐证**：若现场保留 Sysmon Event ID 15（写 `Zone.Identifier` 的事件），可核对写入进程、时间、目标与当时默认流摘要；应找与该笔下载完成附近的记录，而不是看到同名流就选最新一条。

## 触发条件

- Windows NTFS；发生 `ReplaceFile` 类替换（`ReplaceFileW`、.NET `File.Replace`、PowerShell 调 .NET），且被替换目标带 `Zone.Identifier`（下载文件）或替换源自带该流。
- 取证问题是：某路径上文件的「下载来源（`HostUrl`）/创建时间」能否代表当前正文的来源；或判断某默认流内容由哪份文件、哪个进程写入。
- 有浏览器下载记录（`downloads`/`downloads_url_chains`）或 Sysmon 15 等日志可用于交叉印证的场景。

## 利用步骤

1. 替换前记录 `fsutil file queryfileid`（目标与源）、创建时间、`Zone.Identifier` 内容（`Get-Content -Stream Zone.Identifier`）。
2. 执行/还原 `[IO.File]::Replace(source, target, backup)`——注意 .NET `File.Replace` 的参数顺序是「替换源、被替换目标、备份」，与原生 `ReplaceFileW(目标, 源, 备份)` 的实参顺序相反（原文用 .NET 来避开 pywin32 封装的方向问题，按 .NET 文档语义传参即可）。
3. 替换后分别对目标与备份查询 File ID：`FileId` 跟随源的那份、备份留旧目标的 ID。
4. 分别读取目标/备份的默认流正文与 `Zone.Identifier` 流；比较长度与 HostUrl。
5. 用创建时间交叉印证：目标创建时间同备份（旧目标）而非源。
6. 结合浏览器下载记录（按 id 关联 downloads 与 downloads_url_chains，注意 chain_index）或 Sysmon 15 的写入进程与时间做归属；不要把 HostUrl/创建时间直接当成正文来源。
7. 若只拿到「目标 + 备份 + 下载记录」，先核对备份内容是否与下载记录字节数/摘要吻合，再决定从哪份开始分析。

## PoC

```powershell
# 在只放了新下载的 bird.txt 的 NTFS 实验目录里运行
$dir = (Get-Location).ProviderPath
$a = Join-Path $dir 'bird.txt'   # 已下载，带 Zone.Identifier
$b = Join-Path $dir 'note.txt'   # 本地新建，无 Zone.Identifier
$bak = Join-Path $dir 'bird.bak'
Get-Content -LiteralPath $a -Stream Zone.Identifier -ErrorAction Stop
[IO.File]::WriteAllText($b, 'LOCAL NOTE', [Text.Encoding]::ASCII)
fsutil file queryfileid $a
fsutil file queryfileid $b
[IO.File]::Replace($b, $a, $bak)
# 结果：bird.txt 正文=LOCAL NOTE，创建时间与 HostUrl 同 bird.bak（旧下载）；
#       FileID：源 note.txt 的 ID 到了 bird.txt，原下载 ID 到了 bird.bak
```

## 变体与关联

- 关联 [[defense-forensics-fileid-unchanged-content-modified-byte-compare]]：FileId 只能区分对象，不能证明内容未变。
- 关联 [[defense-forensics-replacefile-handle-path-mmap-fileid-diverge]]：替换后的句柄/路径/映射读取归属。
- 关联 [[code-analysis-reverse-windows-replacefile-sharing-violation-share-mode-7]]、[[code-analysis-reverse-windows-pywin32-replacefile-arg-order-reversed]]：替换成功前提与入口参数方向。
- 变体：若替换源自带 `Zone.Identifier`，保留下来的来源/ZoneId 来自源；`Zone.Identifier` 是命名流，流名与内容格式由浏览器/下载器写入，ZoneId 3 表示来自 Internet。
- 边界：判断「当时运行了哪一版」还要看进程创建/模块加载的内容标识（哈希/FileId）；路径相同的加载记录仍可能对应不同对象。

## 检测与防御

- **检测/研判侧**：把「File ID、创建时间、HostUrl、正文长度、备份」分开列证据表；校验下载记录接收字节数与文件长度/摘要、Sysmon 15 的 `Zone.Identifier` 写入事件（进程、时间、目标），不要用单一流/时间戳定结论。
- **防御侧**：不要仅以 `Zone.Identifier`/`HostUrl` 或创建时间作为可信来源或内容来源依据；对来源判定应哈希/签名内容并与下载记录比对；对下载目录/更新路径的替换操作审计。
- **取证侧**：优先保全备份与原始流，记录替换 API 与时间；必要时保留 `Zone.Identifier` 的完整内容（HostUrl、ReferrerUrl 等）。
