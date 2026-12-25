---
id: defense-forensics-readdirectorychangesex-fileid-rename-correlation
title: ReadDirectoryChangesExW 扩展目录通知解析与 FileId 关联：按文件名过滤会得到「同一文件改去又改回」的假象，实际是两个文件对象
type: scenario
domain: defense
path: defense/forensics
technique: readdirectorychangesex-fileid-rename-correlation
tags:
- forensics
- windows
- ntfs
- usn
- directory-watch
- readdirectorychanges
- fileid
- parsing
- event-correlation
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:10:34+08:00'
  notes: 已对照原文核对；扩展通知字段偏移、FileId 分组、202/302 字节记录边界与原文一致。
url: /docs/defense/forensics/defense-forensics-readdirectorychangesex-fileid-rename-correlation/
draft: false
kb_aliases:
- ReadDirectoryChangesExW 解析
- FILE_NOTIFY_EXTENDED_INFORMATION
- 目录变更通知 FileId
- 改名记录 按 FileId 关联
- ReadDirectoryNotifyExtendedInformation
- 只按文件名过滤 改名记录
- 目录通知记录边界 解析
---

## 一句话结论

订阅目录改名通知时用 `ReadDirectoryChangesExW` 并选 `ReadDirectoryNotifyExtendedInformation`，每条记录除动作与名字外还带 `FileId`/`ParentFileId`；若只按「名字 == `Probe.dll`」过滤，会留下 `OLD_NAME Probe.dll` + `NEW_NAME Probe.dll` 两条，看似同一文件先改名再改回，但按 FileId 拆开是旧文件 `Probe.dll → old.bak` 与新文件 `next.dll → Probe.dll` 两个不同对象——记录不能靠名称配对，必须按 FileId 关联。解析时还要按 `NextEntryOffset` 切分、最后一条按 `0x54 + FileNameLength` 取实际长度，不能把未补齐的最后一条误判为截断。

## 原理

- **为什么用 Ex 版**：普通 `ReadDirectoryChangesW` 的通知只有动作与文件名，`ReadDirectoryChangesExW` 在 `FILE_NOTIFY_EXTENDED_INFORMATION` 里附带 `FileId`（NTFS 文件引用号），可在「收到通知时路径指向可能已变」的情况下仍按对象关联。
- **记录结构（偏移从每条记录起点算，十六进制）**：

  | 偏移 | 字段 |
  |---|---|
  | 0x00 | DWORD NextEntryOffset（到下一跳；0 表示本批最后一条） |
  | 0x04 | DWORD Action（1 ADDED / 2 REMOVED / 3 MODIFIED / 4 OLD_NAME / 5 NEW_NAME） |
  | 0x08 | 6 个 LARGE_INTEGER（四个时间、AllocationLength、FileLength，共 0x30 字节） |
  | 0x38 | DWORD FileAttributes |
  | 0x3c | DWORD ReparsePointTag / EaSize |
  | 0x40 | LARGE_INTEGER FileId |
  | 0x48 | LARGE_INTEGER ParentFileId |
  | 0x50 | DWORD FileNameLength（字节数，不含末尾空字符） |
  | 0x54 | WCHAR[] FileName（UTF-16LE） |

  结构体固定部分 0x54=84 字节；解析用 `<II6qIIQQI`（step, action, 6×8 字节, attrs, reparse, fileid, parentid, namelen）。
- **实测四条件**：一次 `ReplaceFile` 产生四条改名记录，按 FileId 分成两组：
  - `00250000000ed805  Probe.dll → old.bak`
  - `00180000000ed9a4  next.dll → Probe.dll`

  只保留名称 `Probe.dll` 的两条（`OLD_NAME ...ed805 Probe.dll`、`NEW_NAME ...d9a4 Probe.dll`）会被误读为同一文件改名又改回；被过滤掉的两条才分别标明旧版去向和新版来源。（文件索引每次运行会变，不要把示例值当常量。）
- **边界与长度**：记录间可能存在对齐填充（`FILE_NOTIFY_EXTENDED_INFORMATION` 的下一条从 `NextEntryOffset` 开始）；最后一条 `NextEntryOffset=0`，实际占用就是 `0x54+FileNameLength`，不补齐。示例首批总长 202：第一条 `0x54+18=102`，起点 0 到 104（中间隔 2 字节填充）；第二条 `0x54+14=98`，104+98=202 恰好用完。若把每条都按 4 字节向上对齐再查边界，会把最后一条完整记录误判为截断。第二批同理：`next.dll` 100 字节、`Probe.dll` 占 104、`end.tmp` 98，共 302。
- **解析纪律**：先按 `end = pos+step`（`step==0` 时取 `len(buf)`）限制本条上界，再检查 `start+size <= end`，再按 UTF-16LE 解码；否则会把下一条记录开头当成文件名读进来。`NextEntryOffset==0` 只结束本批；若 `GetOverlappedResult` 完成字节数为 0，应视为记录丢失，不能解释成「期间没有改名」。
- **通知的盲区**：目录通知不带发起者的 PID；域内/多人共用目录里，单凭记录无法确定哪个进程做的替换。`FILE_NOTIFY_CHANGE_FILE_NAME`（1）只订阅文件名变化，`bWatchSubtree=False` 只看本目录。

## 触发条件

- Windows，对目录打开句柄：`CreateFile(dir, FILE_LIST_DIRECTORY(1), share=0x7, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL)`。
- 调用 `ReadDirectoryChangesExW(h, buf, len, bWatchSubtree=False, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL, ReadDirectoryNotifyExtendedInformation=2)`。
- 需要从改名/替换事件中区分「同一对象的改名」与「不同对象在名字上的交接」（如替换式更新本身就是 two-rename 交接）。

## 利用步骤

1. 打开目录（`FILE_LIST_DIRECTORY`，共享 0x7；`FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED`），先挂出异步 `ReadDirectoryChangesExW`，再执行替换等动作。
2. 每批完成（`GetOverlappedResult` 的实际字节数）后按记录解析：`step`、`action`、`fileid`（0x40）、`parent`（0x48）、`size`（0x50）、文件名（0x54 起 UTF-16LE）。
3. 校验：`len(buf)-pos >= 84`；`end = pos+step if step else len(buf)`；`start+size <= end`；`size % 2 == 0`；`step` 为 0 或 4 的倍数。
4. **按 FileId 关联**：同 FileId 的 `OLD_NAME`(4) 与 `NEW_NAME`(5) 配成一次改名；先把完整四元组（FileId, 旧名, 新名, 父目录）还原，再决定停在哪个名字上。
5. 不要按名字过滤后下结论；若条件受限必须只留一个名字，至少保留 FileId 列区分对象。
6. 采集终止用哨兵文件（如另建 `end.tmp` 等其 ADDED 记录）而不是 `NextEntryOffset==0`；完成字节数为 0 时按记录丢失处理。

## PoC

```python
import struct
rec = struct.Struct('<II6qIIQQI')            # 84 字节固定头
labels = {1:'ADDED', 2:'REMOVED', 3:'MODIFIED', 4:'OLD_NAME', 5:'NEW_NAME'}
def records(buf):
    pos = 0
    while True:
        if len(buf)-pos < rec.size: raise ValueError('short header')
        step, action, *_ , fid, parent, size = rec.unpack_from(buf, pos)
        end = pos + step if step else len(buf)
        start = pos + rec.size
        if end > len(buf) or start+size > end or size % 2 or (step and step % 4):
            raise ValueError('invalid record')
        name = buf[start:start+size].decode('utf-16-le')
        print('%04x %4d %-10s %016x %s' % (pos, step, labels.get(action, action), fid, name))
        if not step: return
        pos = end

# 组装后四行（按 FileId 分组）：
# 00250000000ed805  OLD_NAME Probe.dll -> NEW_NAME old.bak
# 00180000000ed9a4  OLD_NAME next.dll  -> NEW_NAME Probe.dll
# 只按 name=='Probe.dll' 过滤只剩 OLD_NAME(...ed805) 与 NEW_NAME(...d9a4)
```

## 变体与关联

- 关联 [[defense-forensics-usn-single-file-zero-timestamp-v3-offset]]：单文件 USN 查询给的是当前状态（TimeStamp/Reason=0 无历史意义），历史要靠卷级 USN 日志；USN_RECORD_V3 的文件名偏移是 0x4c，与扩展目录通知 0x54 不同。
- 关联 [[defense-forensics-replacefile-handle-path-mmap-fileid-diverge]]：文件替换使「路径 → 对象」换人，正是两条改名记录（旧→bak、新→原名）的来源。
- 关联 [[defense-forensics-fileid-unchanged-content-modified-byte-compare]]：FileId 只区分对象，不保证内容未变。
- 变体：普通 `ReadDirectoryChangesW` 无 FileId，只能靠时间/路径近似关联，易被同名交接误导；卷级 USN journal 可持续（不依赖在线订阅）且覆盖时段更广。
- 边界：通知无 PID，不能单凭目录通知归因到进程；通知批次不是文件系统保证的事务边界（不要假设两批之间对象没变）。

## 检测与防御

- **检测/研判侧**：把改名类告警按 FileId（或文件引用号）+ 父目录关联，避免把「名字相同的旧/新对象交接」误判为同一文件改名；用完整记录回放对象谱系。
- **防御侧**：敏感目录审计同时采集 FileId 级事件（目录通知/USN/ETW），并记录进程创建/模块加载以补足 PID 关联；对只按文件名匹配的监控规则要意识到同名替换可绕过。
- **取证侧**：把订阅通知与事后解析分开保存；记录批次边界和字节数，零字节完成按丢失处理。
