---
id: code-analysis-reverse-windows-win32-dos-nt-path-normalization-root-local-device
title: Win32 DOS 路径到 NT 路径的规范化与根本地设备豁免：尾点/尾空格被移除、COM1 等映射为设备，\\?\ 与 \??\ 前缀跳过规范化
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: win32-dos-nt-path-normalization-root-local-device
tags:
- windows
- win32
- nt
- path-normalization
- dos-path
- nt-path
- root-local-device
- magicdot
- reverse
- mechanism
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:16:43+08:00'
  notes: 已对照原文与规则表/对照表截图核对；六条规范化规则、MagicDot 示例表、保留设备名表与 Root Local Device 豁免例外表均与原文一致。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-win32-dos-nt-path-normalization-root-local-device/
draft: false
kb_aliases:
- Win32 路径规范化
- DOS 路径转 NT 路径
- RtlpDosPathNameToRelativeNtPathName
- 根本地设备 Root Local Device
- \\?\ 前缀 不规范化
- \??\ 前缀 跳过规范化
- MagicDot 路径
- 尾点 尾空格 移除
- COM1 设备名 映射
- Win32 到 NT 路径转换
---

## 一句话结论

Win32 API 在 Windows NT 上接收 DOS 路径，交给 `NtCreateFile` 等前要经 `RtlpDosPathNameToRelativeNtPathName` 转成 NT 路径：它把 `/` 变 `\`、合并重复分隔符、处理 `.`/`..`、去掉**任意路径元素的尾部点**和**最后一个路径元素的尾部空格**，并把 `COM1`、`NUL` 等保留名映射成设备。任何以 `\\?\` 开头（第二字符同为 `?` 的 `\??\` 也认）的路径是「根本地设备」（Root Local Device）转义入口，改走 `RtlpWin32NtNameToNtPathName`，**不做任何规范化**——正斜杠、`..`、尾点、尾空格原样保留。

## 原理

- **为什么有转换**：Win32 API 的 DOS 路径（如 `C:\example\example`）与 NT 路径（`\??\C:\example\example`）不同；`NtCreateFile` 要求 NT 路径，转换发生在用户态（大多数转换函数经过 `RtlpDosPathNameToRelativeNtPathName`）。
- **规范化规则**（原文引述并对译的经典规则）：
  1. 正斜杠 `/`（U+002F）转反斜杠 `\`（U+005C）；
  2. 合并连续重复的路径分隔符；
  3. 拆分路径元素：单个点 `.`（当前目录）的元素删除；
  4. 两个点 `..` 时，若不在根目录则删除前一个路径元素；
  5. 最后一个字符是路径分隔符时保持原样；
  6. 对最后一个路径元素移除尾部空格或点（前提不是单个/两个点）。
  另有 MagicDot 归纳：**任意路径元素的尾部点**会被移除，**最后一个路径元素的尾部空格**会被移除（中间元素的尾空格保留）。示例表：`C:\example\example.`、`C:\example\example...`、`C:\example\example<space>`、`C:\example\example<space><space>`、`C:\example.\example` 都变为 `\??\C:\example\example`；而 `C:\example<space>\example` → `\??\C:\example<space>\example`（保留中间空格）。
- **保留设备名映射**（旧版 DOS 兼容）：`COM1` / `X:\COM1` / `X:COM1` / `valid\COM1` / `X:\COM1.blah` / `X:\COM1:blah` / `X:\COM1<SP><SP>.blah` 都归一到 `\??\COM1`；`\\.\X:\COM1` → `\??\X:\COM1`；`\\abc\xyz\COM1` → `\??\UNC\abc\xyz\COM1`；`X:\notvalid\COM1` 在转换阶段报错。设备名清单：CON、PRN、AUX、NUL、COM1~COM9、COM¹~COM³、LPT1~LPT9、LPT¹~LPT³；`NUL.txt`、`NUL.tar.gz` 等带扩展名也等效 `NUL`。
- **根本地设备（Root Local Device）**：以 `\\?\` 开头的路径充当进入对象管理器的转义入口，与本地设备路径几乎完全相同，但**不做规范化**：正斜杠不转反斜杠、相对路径不折叠、尾随空格和点不移除、不做 CON 等设备名转换、不替换盘符。这就是它被用来创建 `\??\X:\...\NUL` 之类常规路径建不出来名字的原因。这个检查不只认 `\\?\`，还允许第二个字符是另一个 `?`，于是 `\??\ABC` 这种形式也被当作 Root Local Device。对照表：`\??\X:\ABC\DEF` → 原样；`\??\X:\ABC\DEF<space>.` → 原样（而普通写法 `<space>.` 会被去掉）；`\??\X:/ABC/DEF` → 正斜杠原样；`\??\X:\ABC\..\XYZ`、`\??\X:\ABC\..\..\..` → 原样。
- **与 `Local Device` 的区别**：`\\.\` / `\\?\` 系列也用于 `\\.\COM1` 等本地设备访问；Root Local Device 行（`\\?\`、`\??\`）绕过对象管理器名称的规范化路径，本地设备路径（`\\.\`）仍按设备处理。`\\?\` 还被用于长路径；注意别把两者效果混为一谈。
- **版本与边界**：原文实验在 Win10 / Win11；带扩展名的保留名 `COM1.exe` 在 Win11 可创建、Win10 不行，`COM1`/`NUL` 无扩展名两边都不能用普通路径创建。具体 API 行为以实测为准。

## 触发条件

- 需要判断一条 Windows 路径会被规范化成什么、是否被映射为设备或被拒绝（排查路径穿越、上传、文件隐藏、进程启动等）。
- 有用户可控路径进入 Win32 API（创建、打开、重命名、启动进程）。
- 需要利用或防御 `\\?\`/`\??\` 前缀绕过规范化（创建保留名/尾点文件、监控此类路径）。

## 利用步骤

1. 看前缀：`\\?\` 或 `\??\` → 按 Root Local Device 处理，跳过规范化、原样作为 NT 路径（后续权限/访问检查仍照常）；`\\.\` → 本地设备；其余按 DOS 路径规范化。
2. 否则按规则手工模拟转换（`/`→`\`、合并分隔符、`.`/`..`、去任意元素尾点、去最后元素尾空格、保留名映射），预测最终 NT 路径。
3. 用实测核对：进程监控（如 Procmon 的 Path/Result）、`NtQueryInformationFile(FileNameInformation)` 或对象管理器看到的最终路径与设备。
4. 攻击侧：要创建规范化后会被改写的名字（尾点/尾空格/保留设备名），用 `\??\` 前缀交给 Win32 API（见关联卡）。
5. 防御侧：把输入按同一规则规范化后再做白名单/黑名单，并拒绝来自不可信输入的 `\\?\`/`\??\` 前缀；对进程/文件事件中的此类前缀做告警。

## PoC

```text
DOS → NT（MagicDot）
C:\example\example.        → \??\C:\example\example
C:\example\example...      → \??\C:\example\example
C:\example\example<space>  → \??\C:\example\example
C:\example\example<space><space> → \??\C:\example\example
C:\example.\example        → \??\C:\example\example
C:\example<space>\example  → \??\C:\example<space>\example   # 中间元素尾空格保留

保留设备名映射
COM1 / X:\COM1 / X:COM1 / valid\COM1 / X:\COM1.blah / X:\COM1:blah / X:\COM1<SP><SP>.blah → \??\COM1
\\.\X:\COM1 → \??\X:\COM1
\\abc\xyz\COM1 → \??\UNC\abc\xyz\COM1
X:\notvalid\COM1 → Error in Conversion

Root Local Device（不规范化）
\??\X:\ABC\DEF<space>. → \??\X:\ABC\DEF<space>.
\??\X:/ABC/DEF         → \??\X:/ABC/DEF
\??\X:\ABC\..\XYZ      → \??\X:\ABC\..\XYZ
```

## 变体与关联

- 关联 [[pentest-persistence-windows-root-local-device-nul-reserved-name-file]]：用 `\??\` 前缀创建/启动 NUL、COM1 保留设备名文件与目录，并绕开常规删除/扫描/沙箱上传。
- 关联 [[pentest-persistence-windows-reserved-device-name-webshell]]、[[pentest-persistence-windows-malformed-dir-hidden-webshell]]、[[pentest-persistence-windows-hidden-ads-reserved-name-drive-stream-trailing-dot-space]]、[[pentest-initial-access-windows-hidden-process-binary-trailing-dot-space-ntcreateuserprocess]]：同一类「尾点/尾空格/保留名」实战卡。
- 变体：`\\?\` 与 `\??\` 两种 Root Local Device 前缀；`\\?\UNC\server\share` 用于 UNC；`\\.\` 本地设备；POSIX 子系统/WSL 路径不在原文范围。
- 边界：原文只提供 Win10/Win11 观察与规则表；其他 Windows 版本/文件系统需实测。`\\?\` 同时还是长路径前缀，不同用途容易混淆。

## 检测与防御

- **检测**：在文件/进程/模块事件（Sysmon 1/11/15、ETW、EDR）中匹配以 `\\?\`、`\??\`、`\\.\` 开头的路径，或含保留设备名（NUL/CON/COM1…）、尾部点/空格的路径；进程名或模块路径显示为 `\\.\NUL` 属强异常。
- **防御**：任何来自外部的路径先按 WIN32 规则规范化再校验（拒绝残余保留名、尾点/尾空格），并显式拒绝 `\\?\`/`\??\`/`\\.\` 前缀（除非业务确需）；对可创建文件/启动进程的接口做路径白名单；工具侧用 NT 原生 API 复核真实名字。
- **排查**：用原生对象管理器或 `\??\` 前缀访问可疑文件；对比规范化前后路径可解释“摸不到、删不掉”的现象。
