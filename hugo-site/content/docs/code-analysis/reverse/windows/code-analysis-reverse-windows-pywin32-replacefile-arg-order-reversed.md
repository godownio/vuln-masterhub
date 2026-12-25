---
id: code-analysis-reverse-windows-pywin32-replacefile-arg-order-reversed
title: pywin32 312 的 win32file.ReplaceFile 前两参数与原生语义相反：封装交叉转换导致被替换/被备份角色对调，备份里是另一份文件
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: pywin32-replacefile-arg-order-reversed-wrapper
tags:
- windows
- pywin32
- replacefile
- api-wrapper
- reverse
- pitfall
- file-replace
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:10:30+08:00'
  notes: 已对照原文核对；b312 交叉转换与实测消失文件名/备份字节与原文一致；已修正 .NET File.Replace 参数顺序描述。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-pywin32-replacefile-arg-order-reversed/
draft: false
kb_aliases:
- win32file.ReplaceFile 参数顺序
- pywin32 ReplaceFile 反序
- ReplaceFileW 参数反转
- py_ReplaceFile 交叉转换
- pywin32 b312 ReplaceFile bug
- 备份内容归属相反
---

## 一句话结论

pywin32 312 的 `win32file.ReplaceFile(a, b, bak, 0)` 与原生 `ReplaceFileW(a, b, bak, ...)` 做的不是同一件事：封装 `py_ReplaceFile` 把解析出的前两个参数交叉转换（`PyWinObject_AsWCHAR(obsrc, &dst)`、`PyWinObject_AsWCHAR(obdst, &src)` 后调用 `ReplaceFile(dst, src, backup, ...)`），实际等价于 `ReplaceFileW(b, a, bak)`——被替换、被备份、被留下的角色全部对调。用同一组实参，原生调用与 pywin32 调用会留下不同的文件名和不同的备份内容。

## 原理

- **原生语义**：`ReplaceFileW(lpReplacedFileName, lpReplacementFileName, lpBackupFileName, ...)`：第 1 参是被替换的目标（会被删/改名到备份），第 2 参是替换源（其内容被改名到目标名）。
- **封装层实际代码**（pywin32 b312，`win32/src/win32file.i` 约 3917 行 `py_ReplaceFile`，省略与路径无关分支）：

  ```c
  // PyArg_ParseTuple 的前两个输出参数
  // &obdst,  // ReplacedFileName
  // &obsrc,  // ReplacementFileName
  // 转成宽字符串
  PyWinObject_AsWCHAR(obsrc, &dst, FALSE)
  PyWinObject_AsWCHAR(obdst, &src, FALSE)
  // 调用 Win32
  bsuccess = ReplaceFile(dst, src, backup, flags, Exclude, Reserved);
  ```

  代入可得：Python 参数 1（`Probe.dll`，obdst）→ `src` → 原生 **参数 2**（替换源）；Python 参数 2（`next.dll`，obsrc）→ `dst` → 原生 **参数 1**（被替换目标）。
- **实测对照**（两个新目录各放旧版 `Probe.dll`(v1, Revision()=17) 与新版 `next.dll`(v2, Revision()=23)，不保留句柄；查文件消失情况与备份在文件偏移 `0x252` 的操作数字节）：

  | 入口 | 原生实际收到 | 消失的文件 | `old.bak` 的 `0x250:0x254` |
  |---|---|---|---|
  | `kernel32.ReplaceFileW(a=旧, b=新, bak)` | `ReplaceFileW(旧, 新, bak)` | `next.dll` | `0e 1f 11 2a`（旧，17） |
  | `win32file.ReplaceFile(a=旧, b=新, bak, 0)` | `ReplaceFileW(新, 旧, bak)` | `Probe.dll` | `0e 1f 17 2a`（新，23） |

  同样三个参数，两次调用做的事正好相反；pywin32 组被备份的是「新」、留下的名字也是「新」那个名字（`next.dll`），其内容是旧版。
- **后果**：如果只检查调用成功，再把 `old.bak` 当成「旧版」做差异/逆向分析，后续节表、RVA、IL 都可以算得一字不差却方向相反——把「17→23」的更新写成「23→17」。
- **版本边界**：原文明确结论对应实测的 pywin32 b312；换其他版本/实现应在临时目录重新对照（用内容可区分的两份文件看消失文件名与备份内容）。

## 触发条件

- 在 Windows 上用 pywin32 的 `win32file.ReplaceFile` 做同名文件替换（更新器、分析复现脚本、迁移自原生 `ReplaceFileW` 的代码）。
- 用同一组实参分别经原生入口和 pywin32 入口调用，且两份文件内容可区分（不同构建/版本）。

## 利用步骤

1. 准备名字与内容都可区分的两份文件：`a`（旧版）、`b`（新版）、不存在的备份 `bak`；最好在独立临时目录。
2. 分别用 `kernel32.ReplaceFileW(a, b, bak)` 与 `win32file.ReplaceFile(a, b, bak, 0)` 各跑一次（各自新目录）。
3. 观察目录中消失的文件名；再比对 `old.bak` 的内容 / 关键偏移字节（示例 `0x252` 为 `0x11` vs `0x17`）。
4. 若确认是 b312 的反序行为：要得到原生语义，可改为 `win32file.ReplaceFile(b, a, bak, 0)`（把源放在前、目标放在后）；或更稳妥地用 `ctypes` 按原生 `argtypes` 调 `ReplaceFileW`；或改用 .NET `[IO.File]::Replace(source, target, backup)`——注意 .NET `File.Replace` 的参数顺序是「替换源、被替换目标、备份」，与原生 `ReplaceFileW(目标, 源, 备份)` 相反，不要照抄实参顺序。
5. 在脚本里加断言：调用后检查「目标路径内容 == 替换源内容、备份内容 == 原目标内容」，不要只看返回值。

## PoC

```python
import ctypes as C
from ctypes import wintypes as W
import shutil, tempfile
from pathlib import Path
import win32file as w

for api in ('ReplaceFileW', 'win32file.ReplaceFile'):
    with tempfile.TemporaryDirectory(dir='.') as d:
        a, b, bak = [str(Path(d) / n) for n in ('Probe.dll', 'next.dll', 'old.bak')]
        shutil.copyfile('v1/Probe.dll', a)      # 旧: Revision()=17
        shutil.copyfile('v2/Probe.dll', b)      # 新: Revision()=23
        if api == 'ReplaceFileW':
            k = C.WinDLL('kernel32', use_last_error=True).ReplaceFileW
            k.argtypes = [W.LPCWSTR] * 3 + [W.DWORD, W.LPVOID, W.LPVOID]; k.restype = W.BOOL
            assert k(a, b, bak, 0, None, None)
        else:
            w.ReplaceFile(a, b, bak, 0)          # b312 实际 -> ReplaceFileW(b, a, bak)
        for p in sorted(Path(d).iterdir()):
            print(p.name, p.read_bytes()[0x250:0x254].hex(' '))
# ReplaceFileW 组: Probe.dll 留下(新版) + old.bak=0e 1f 11 2a
# win32file 组: next.dll 留下(旧版) + old.bak=0e 1f 17 2a
```

## 变体与关联

- 关联 [[code-analysis-reverse-windows-replacefile-sharing-violation-share-mode-7]]：参数方向错了还会改变「已打开文件在本次调用中的角色」，于是同一个 `WinError 32` 可能来自相反方向的共享冲突。
- 关联 [[defense-forensics-replacefile-handle-path-mmap-fileid-diverge]]、[[defense-forensics-replacefile-zoneidentifier-creation-time-attribution]]：替换语义（谁成为目标、谁的内容留下、备份归属）对取证结论的影响。
- 变体：不同版本 pywin32 可能已修；脚本里优先用原生声明参数表（`argtypes`）调用，或使用 .NET `File.Replace`；跨实现排查都以「消失文件名 + 备份内容」为准。
- 边界：本文结论只覆盖实测 b312 的这一入口；不要把此行为推广到其他封装（如 .NET / PowerShell）或未实测版本。

## 检测与防御

- **开发/分析侧**：把「调用成功」与「调用方向正确」分开验证；文件替换后用内容/哈希/关键偏移断言备份与目标的版本归属。
- **复现审查**：对依赖 `win32file.ReplaceFile` 的脚本，按封装源码核对参数映射；发现方向可疑时在临时目录对比原生调用。
- **防御侧**：文件更新失败或「备份内容不对」的告警可由此类封装差异触发；更新器应优先使用签名明确的原生绑定并做替换后校验。
