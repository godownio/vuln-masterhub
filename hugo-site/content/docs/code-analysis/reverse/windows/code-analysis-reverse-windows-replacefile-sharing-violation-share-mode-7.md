---
id: code-analysis-reverse-windows-replacefile-sharing-violation-share-mode-7
title: ReplaceFileW 的 WinError 32 双向共享冲突：目标角色需要 DELETE 访问（旧句柄要共享 0x7），源角色因请求不共享读而无论如何都冲突
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: replacefile-sharing-violation-bidirectional-share-mode
tags:
- windows
- win32
- replacefile
- file-sharing
- handle
- winerror-32
- reverse
- mechanism
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:10:27+08:00'
  notes: 已对照原文核对；三组共享模式(0x7/0x3/0x7)与双向冲突机制、失败不生成备份与原文一致。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-replacefile-sharing-violation-share-mode-7/
draft: false
kb_aliases:
- ReplaceFileW WinError 32
- ERROR_SHARING_VIOLATION 32 文件替换
- FILE_SHARE_DELETE 0x7
- 打开状态下替换文件
- 共享模式 0x3 冲突
- 共享检查双向
- 替换源角色 不共享读
---

## 一句话结论

文件被只读句柄打开时调用 `ReplaceFileW` 报 `WinError 32`，同一个错误码可以来自两个相反方向的共享冲突：打开中的文件若是「被替换目标」，替换请求要读取/重命名它、需要 `DELETE` 访问，旧句柄共享模式缺 `FILE_SHARE_DELETE`（如 `0x3`=READ|WRITE）就冲突；打开中的文件若是「替换源」，`ReplaceFileW` 对该请求不共享读，旧句柄持有的读访问就与新请求冲突，此时把旧句柄共享位加到 `0x7` 也没用。参数方向正确且旧句柄以 `0x7`（READ|WRITE|DELETE）打开时，替换可以在不关闭读句柄的情况下成功，且替换后旧句柄最终路径名变为备份名。

## 原理

- **共享检查是双向的**：CreateFile 的共享语义要求两个方向都成立——新请求/新打开的访问类型必须被已有句柄的 `dwShareMode` 允许；已有句柄持有过的访问也必须被新请求的共享模式允许。任一侧不满足即 `ERROR_SHARING_VIOLATION`（32）。
- **ReplaceFileW 对两个角色的访问需求不同**：
  - 目标 `lpReplacedFileName`：要被改名/删除目录项，需要 `DELETE` 访问；所以若旧句柄的共享模式没有 `FILE_SHARE_DELETE`（0x4），即使它是只读的也冲突（`0x3` 只有读+写共享，案例第 2 组）。
  - 源 `lpReplacementFileName`：`ReplaceFileW` 对这个角色的打开「不提供共享」，因此若已有句柄持着读访问，已有访问得不到新请求共享 → 冲突（案例第 1 组，共享位即使为 0x7 仍返回 32）。
- **实测三组（旧文件已用 `GENERIC_READ` 打开、未建映射）**：

  | 调用（pywin32 b312 会反序，见关联卡） | 旧打开文件的实际角色 | 旧句柄共享 | 结果 |
  |---|---|---|---|
  | `w.ReplaceFile(旧, 新, bak, 0)` → 原生 `ReplaceFileW(新, 旧, bak)` | 源 | 0x7 | 32（新请求不共享读） |
  | `w.ReplaceFile(新, 旧, bak, 0)` → 原生 `ReplaceFileW(旧, 新, bak)` | 目标 | 0x3 | 32（缺 FILE_SHARE_DELETE） |
  | `w.ReplaceFile(新, 旧, bak, 0)` → 原生 `ReplaceFileW(旧, 新, bak)` | 目标 | 0x7 | 成功；旧句柄 `GetFinalPathNameByHandle` → `old.bak` |

- **失败时不生成备份**；两次 32 的目录结果完全相同，仅凭错误码无法判断冲突发生在哪一侧，必须结合文件角色与访问/共享模式。
- **「关句柄后成功」的误读**：第一次实验关闭句柄后调用成功，只能说明冲突被消除，不能据此断言 ReplaceFile 一定要求关闭读句柄；把共享模式改成 0x7 即可在句柄打开时替换成功。
- **为什么 0x7 可行**：`0x7 = FILE_SHARE_READ(1) | FILE_SHARE_WRITE(2) | FILE_SHARE_DELETE(4)`，满足目标角色对 `DELETE` 的共享许可，同时已有只读访问也被新请求（其自身共享读）允许。

## 触发条件

- Windows；调用 `ReplaceFile`/`ReplaceFileW` 时另一句柄仍打开在同一文件。
- 已有句柄的共享模式缺少替换所需的许可：目标角色缺 `FILE_SHARE_DELETE`；或源角色上已有句柄持有新请求不共享的访问。
- 复现/排查需确认实际传入原生接口的参数方向（走 pywin32 封装时尤其要注意参数可能被反转）。

## 利用步骤

1. **确认 API 与参数方向**：原生 `ReplaceFileW(lpReplacedFileName=目标, lpReplacementFileName=源, lpBackupFileName=备份, ...)`；若经 pywin32 `win32file.ReplaceFile`，先核对封装是否把前两参反转（b312 会）。
2. **确定打开中的文件扮演谁**：本次调用里会被改名/消失的是目标，内容会被留下的是源。
3. **对号入座判冲突侧**：
   - 打开文件是目标 → 查其共享模式是否含 `FILE_SHARE_DELETE`；缺就 32。
   - 打开文件是源 → 新请求不共享读，已有句柄的读访问会冲突；加大共享位无效，需改方向或关闭句柄。
4. **修正**：要「句柄仍打开也能替换」，把该句柄以 `GENERIC_READ` + 共享 `0x7` 打开，并确保它是目标角色；若必须让打开文件成为源，只能先关闭/调整既有句柄。
5. **验证**：成功后用 `GetFinalPathNameByHandle` 查旧句柄的最终路径名（应为 `old.bak`），并用内容可区分的两版文件确认备份内容归属。

## PoC

无独立武器化 PoC；原文的最小复现（Python + pywin32）：

```python
import shutil, tempfile, win32file as w, pywintypes
for reverse, share in [(True, 7), (False, 3), (False, 7)]:
    with tempfile.TemporaryDirectory() as d:
        a, b, bak = [str(Path(d) / n) for n in ('Probe.dll', 'next.dll', 'old.bak')]
        shutil.copyfile('v1/Probe.dll', a); shutil.copyfile('v2/Probe.dll', b)   # v1: 17, v2: 23
        h = w.CreateFile(a, w.GENERIC_READ, share, None, w.OPEN_EXISTING, 0, None)
        try:
            x, y = (a, b) if reverse else (b, a)     # b312 会反序 -> 原生 (y, x)
            try:
                w.ReplaceFile(x, y, bak, 0)          # 组1/组2 抛 32；组3 成功
                print(w.GetFinalPathNameByHandle(h, 0))   # 组3: ...\old.bak（关闭前查询）
            except pywintypes.error as e:
                assert e.winerror == 32
        finally:
            h.Close()
```

## 变体与关联

- 关联 [[code-analysis-reverse-windows-pywin32-replacefile-arg-order-reversed]]：pywin32 312 反序会让「打开中的文件」从目标变成源，错误码同为 32 但冲突机制相反。
- 关联 [[defense-forensics-replacefile-handle-path-mmap-fileid-diverge]]：成功替换后旧句柄与映射仍读旧内容，按路径读新内容。
- 关联 [[defense-forensics-replacefile-zoneidentifier-creation-time-attribution]]：替换成功后的创建时间/命名流归属。
- 变体：`MoveFileEx(MOVEFILE_REPLACE_EXISTING)`、`DeleteFile`、改名等同样对目标要求 `DELETE`，共享模式缺 `FILE_SHARE_DELETE` 的句柄同样会阻断；只读但共享模式 `0` 的句柄会阻塞删除/改名。
- 边界：共享位只解决「来源共享」的一半；新请求自身共享模式（源角色不共享读）无法由旧句柄单方面改变。

## 检测与防御

- **排查/检测**：`ERROR_SHARING_VIOLATION (32)` 在文件更新场景常被误当成「必须关句柄」，应结合进程句柄信息与共享模式判断是哪一侧冲突；更新器失败后应确认目录中是否真的产生了备份（失败时不生成备份）。
- **防御/健壮性**：更新程序在替换前应与持有者协调共享模式（`FILE_SHARE_DELETE`），并在调用后核对备份内容与目标内容的版本方向，而不是只看返回值。
- **审计**：对敏感路径的文件替换监控调用方；对仍打开句柄的文件做替换与备份生成时记录 FileId 与最终路径名。
