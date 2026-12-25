---
id: defense-forensics-replacefile-handle-path-mmap-fileid-diverge
title: Windows 文件替换后的句柄、路径与只读映射身份分离：旧句柄/映射读旧版、按路径重开读新版，用 FileId 与最终路径名定归属
type: scenario
domain: defense
path: defense/forensics
technique: replace-file-handle-path-mmap-fileid-identity-divergence
tags:
- forensics
- windows
- ntfs
- file-identity
- handle
- replacefile
- mmap
- fileid
- triage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:10:24+08:00'
  notes: 已对照原文核对；句柄/路径/映射读取归属、0x250 字节、FileId 与 GetFinalPathNameByHandle 结论均与原文一致，无杜撰。
url: /docs/defense/forensics/defense-forensics-replacefile-handle-path-mmap-fileid-diverge/
draft: false
kb_aliases:
- 文件替换后句柄与路径分离
- ReplaceFile 旧句柄读旧文件
- 替换后按路径读到新文件
- 文件身份与路径分离
- GetFinalPathNameByHandle old.bak
- 只读数据映射跟随文件对象
- NTFS 文件索引 st_ino 替换
---

## 一句话结论

Windows 上 `ReplaceFile` 类替换成功后，同一路径下的文件对象已经换人：替换前打开并保留的只读句柄（以及基于该句柄建立的只读数据映射）仍指向旧文件对象（它现在叫备份名 `old.bak`），按原路径重新打开读到的才是新版。要判断某次读取/分析属于哪一份文件，必须用文件索引（FileId / `st_ino`）加 `GetFinalPathNameByHandle` 逐对象核对，不能延续路径字符串的直觉。

## 原理

- **目录项（路径）与文件对象分离**：文件替换改的是目录项指向（名字→对象），已打开句柄持有的是文件对象引用，不会随目录项更新。因此同一时刻「旧句柄」和「原路径」可以合法地指向两个不同对象，读出的字节也不同。
- **实验事实（NTFS，同卷）**：对一份两级版本可区分的 DLL（`.NET` 方法 `Revision()` 旧版返回 17、新版返回 23），先用 `GENERIC_READ` + 共享模式 `0x7`（READ|WRITE|DELETE）打开旧版并保留句柄，再成功替换；替换后 `os.fstat(旧句柄).st_ino` 与备份 `old.bak` 的文件索引相同、等于替换前的旧索引，原路径重新打开的文件索引等于替换来源（新文件）的索引；同卷（`st_dev` 一致）比较才有效。
- **句柄的最终路径名会变**：`GetFinalPathNameByHandle` 取自文件对象当前所在位置，替换后旧句柄报告的名字是 `old.bak`，不是打开时记下的路径字符串。
- **内存映射也跟着文件对象**：替换前在旧句柄上建立的只读数据映射（`mmap` / `CreateFileMapping(FILE_MAP_READ)`），替换后读取仍是旧内容；映射依附创建时选择的文件对象，目录项换指向不会让它自动转向新文件。注意这是**数据映射、不是镜像加载**：它既不能证明系统加载/执行过哪一版，首次读取也无法证明内核已经把页调入内存；实验只改了名称指向的对象，没有在同一底层文件上做并发写，因此也不能据此断言映射是「快照」。
- **可判别的字节证据**：示例两份 DLL 在文件偏移 `0x250` 起为 `0e 1f 11 2a`（旧，`ldc.i4.s 0x11` → 17）与 `0e 1f 17 2a`（新，`0x17` → 23）：`0e` 是 Tiny 方法头（低两位 `10`，`0x0e>>2=3` 字节 IL），`1f` 是 `ldc.i4.s`，`2a` 是 `ret`，只有 `0x252` 的操作数不同。用偏移直接对比即可确认两条读路径各落在哪一版。
- **能成功替换的前提**：已打开句柄的共享模式需允许替换请求所需的访问（目标角色需要 DELETE，实测共享模式 `0x7` 才能兼容仍打开的只读句柄）；这解释了为什么「关掉句柄后替换成功」并不等于替换必须关句柄。

## 触发条件

- Windows NTFS 卷；文件被同路径替换（`ReplaceFile`/`ReplaceFileW`、`.NET File.Replace` 等）且替换前已有进程持有该文件句柄或基于句柄的数据映射。
- 该句柄的共享模式允许替换完成（含 `FILE_SHARE_DELETE`，例如 `0x7`）。
- 取证/分析目标是：判断某次读取、某份「路径上的文件」到底对应替换前还是替换后的对象。

## 利用步骤

1. **先定身份再读内容**：对仍打开的句柄取文件索引（`GetFileInformationByHandleEx(FileIdInfo)`，或 Python `os.fstat(fd).st_ino`），分别与备份文件、原路径重新打开的文件比较；确认 `st_dev` 同卷。
2. **取最终路径名**：调用 `GetFinalPathNameByHandle` 看该句柄当前对应的名字（替换后旧句柄会显示 `old.bak`），不要用打开时缓存的路径字符串。
3. **两条读取路分开**：沿旧句柄（或替换前建立的只读数据映射）读 → 旧版内容；按原路径重新打开读 → 新版内容。不要把旧句柄当路径的延续。
4. **用判别字节验证**：在已知偏移对比（示例 `0x250:0x254`，`0x11`=17 与 `0x17`=23），确认各路径读到的是哪一版。
5. **下结论时保持身份意识**：后续任何按路径重开的 PE/文件解析都可能落到另一个对象；要分析「当时句柄那份」，就从该句柄读，或从备份 `old.bak` 读。

## PoC

无独立武器化 PoC；最小复现（Python + pywin32，pywin32 312 的 `win32file.ReplaceFile` 前两参顺序与原生相反，故写成 `ReplaceFile(新文件, 旧文件, 备份)` 才对应原生 `ReplaceFileW(旧, 新, 备份)`）：

```python
import os, mmap, msvcrt, win32file as w
h = w.CreateFile(a, w.GENERIC_READ, 7, None, w.OPEN_EXISTING, 0, None)  # a=旧版 Probe.dll
old = os.fdopen(msvcrt.open_osfhandle(h.Detach(), os.O_RDONLY | os.O_BINARY), 'rb', 0)
view = mmap.mmap(old.fileno(), 0, access=mmap.ACCESS_READ)   # 替换前建只读数据映射
w.ReplaceFile(b, a, bak, 0)                                  # 原生 ReplaceFileW(a, b, bak)
# 结果：os.fstat(old.fileno()).st_ino == os.stat(bak).st_ino（旧）
#       os.stat(a).st_ino == 新文件；GetFinalPathNameByHandle -> old.bak
#       old.read -> 0e 1f 11 2a ; Path(a).read_bytes()[0x250:0x254] -> 0e 1f 17 2a
#       view[0x250:0x254] -> 0e 1f 11 2a（旧）
```

## 变体与关联

- 关联 [[code-analysis-reverse-windows-replacefile-sharing-violation-share-mode-7]]：能否在句柄仍打开时替换成功，取决于旧句柄共享模式是否含 `FILE_SHARE_DELETE`（0x7），以及参数方向。
- 关联 [[code-analysis-reverse-windows-pywin32-replacefile-arg-order-reversed]]：pywin32 312 的 `win32file.ReplaceFile` 会把前两个参数反转，不核对方向就会搞反「哪份是旧版」。
- 关联 [[defense-forensics-replacefile-zoneidentifier-creation-time-attribution]]：替换后创建时间与 `Zone.Identifier` 留旧目标，正文/FileId 来自新源。
- 关联 [[defense-forensics-fileid-unchanged-content-modified-byte-compare]]：FileId 只区分对象，不能证明内容未变。
- 变体：重命名、硬链接、符号链接都会造成「路径 ↔ 对象」不一致，同一个思路（按对象/文件索引取证）。内存映射要区分数据映射（本卡）与镜像加载（不能据此推断执行了哪版）。
- 边界：示例是 `ReplaceFile` 语义；覆盖写、`MoveFileEx(MOVEFILE_REPLACE_EXISTING)` 等不同 API 的命名流/时间继承规则需另行验证。

## 检测与防御

- **取证/检测侧**：把日志与文件事件按文件索引（FileId）而非路径关联；对「路径相同但对象不同」的替换用备份/句柄交叉核对；替换类事件关注备份文件（如 `old.bak`）携带的旧 FileId。
- **分析侧**：任何中间结果都标注「读取对象是句柄、路径还是映射」与读取时刻；避免用路径重开覆盖旧句柄的结论。
- **防御侧**：不要以路径字符串作为完整性/身份依据；关键 DLL/配置替换应做句柄级协调与哈希/签名校验；审计替换 API 调用（含备份生成）与调用者权限。
