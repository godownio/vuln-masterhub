---
id: code-analysis-reverse-obfuscation-powershell-decimal-ascii-ofs-getvariable-name-index-iex
title: PowerShell 十进制 ASCII 编码脚本：Set-Item Variable:OfS 置空 + [string] 强转字符数组无分隔拼源码，Get-Variable "*MDR*" 命中 MaximumDriveCount 后用 Name[3,11,2] 下标拼出 iex
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: powershell-decimal-ascii-ofs-string-cast-getvariable-name-index-iex
tags:
- powershell
- obfuscation
- deobfuscation
- iex
- ofs
- get-variable
- charcode
- ascii
- windows
- malware-analysis
- defense-evasion
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1416
  verified_at: '2026-12-20T09:13:38+08:00'
  notes: 已对照原文及图7/图12核对：Set-Item 'Variable:OfS' 置空 + [string] 强转 + ForEach{[int]$_ -as [Char]}、. ((variable '*Mdr*').Name[3,11,2]-jOin'') 结构与原文一致；本机 Windows PowerShell 5.1.26100 复测 (Get-Variable '*MDR*').Name 唯一为 MaximumDriveCount、Name[3,11,2] -join '' = iex、OFS 置空后 [string] 强转得 AB，与卡内实测表述一致。原文无版本区间，未设 affected_versions。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-powershell-decimal-ascii-ofs-getvariable-name-index-iex/
draft: false
kb_aliases:
- Get-Variable 通配拼 iex
- MaximumDriveCount 下标 iex
- Variable:OfS 置空
- $OFS 字符串拼接
- PowerShell 十进制 ASCII 编码
- Invoke-Obfuscation 编码脚本
- Get-Variable *MDR* 通配
- '[char[]] -join 十进制解码'
---

## 一句话结论

Invoke-Obfuscation 输出风格的一类 PowerShell 编码脚本把整段源码写成十进制 ASCII 数字序列（`36,112,97,99,...`）：执行时先 `Set-Item 'Variable:OfS' ''` 清空 `$OFS`（输出字段分隔符），再用 `[string]((数字序列)|ForEach-Object{ [int]$_ -as [Char] })` 把字符数组转成无分隔拼接的明文字符串；命令名也不写 `iex` 字面量，而是用 `. ((Get-Variable '*MDR*').Name[3,11,2] -join '')`——通配 `*MDR*` 唯一命中自动变量 `$MaximumDriveCount`，取变量名 0 基下标 3、11、2 的字符 `i`、`e`、`x` 拼出 `iex`——执行还原出的脚本；变体为 `.((Get-Variable '*MDR*').Name[3,11,2]-join'')([char[]](36,112,...)-join'')`，直接 `[char[]]` 数组 `-join ''` 后作为 iex 的字符串参数。

## 原理

- **十进制 ASCII 编码**：`A`=65、`$`=36、`'`=39、空格=32……整段脚本变成逗号分隔的数字序列，明文关键字（`iex`、cmdlet 名、URL）全部消失；`ForEach-Object{ [int]$_ -as [Char] }` 把每个整数转回字符，得到字符数组。十六进制编码是同一思路（两位一组）。
- **`$OFS` 置空让 `[string]` 无分隔拼接**：PowerShell 把数组强转 `[string]` 时用 `$OFS`（Output Field Separator，默认空格）连接各元素。脚本先 `Set-Item 'Variable:OfS' ''`（或 `$( sEt-itEM 'VaRiABle:OfS' '' )`、`$OFS=''`）把 `$OFS` 置空，`[string](...)` 就把字符数组拼成一整条源码而不插空格。Windows PowerShell 5.1 实测：`Set-Item 'Variable:OfS' ''` 后 `[string]([int[]](65,66)|%{[int]$_ -as [Char]})` → `AB`。
- **`Get-Variable '*MDR*'` + `Name[3,11,2] -join ''` 拼出 `iex`**：`Get-Variable` 可按名字通配查找变量。Windows PowerShell 5.1 实测名字含 MDR 的自动变量只有 `$MaximumDriveCount`（M-a-x-i-m-u-m-D-r-i-v-e-C-o-u-n-t），`(Get-Variable '*MDR*').Name` 返回字符串 `MaximumDriveCount`；取 0 基下标 3='i'、11='e'、2='x' 再 `-join ''` 即得 `iex`。脚本里不出现 `iex`/`Invoke-Expression` 字面量，静态关键字规则落空。
- **调用方式**：`.` 是点源/调用运算符。`... | . ((...)-join '')` 先算出命令名 `iex` 再点源调用，把管道传来的明文字符串交给 Invoke-Expression（实测 `'Write-Output hello' | . iex` 输出 `hello`）；前缀形式 `.((...)-join'')([char[]](...)-join'')` 等价于 `.iex("<解码后的字符串>")`。
- **为什么有效**：`Get-Variable '*MDR*'` 的结果与下标组合都合法、看起来像无害的变量读取；把 `$OFS` 当普通变量改写也不显眼；整条链没有一个敏感字面量，而且解码发生在内存中不落盘。
- **边界/依赖**：`Get-Variable '*MDR*'` 依赖自动变量 `$MaximumDriveCount` 存在且唯一命中（Windows PowerShell 5.1 实测通过）；若环境（较新/精简的 PowerShell）没有该变量，或用户自定义了其他含 “MDR” 的变量，`.Name[...]` 会取到多个值/空值而失败。`$OFS` 是会话级变量，置空后同会话后续的 `[string]` 数组转换都会被影响。

## 触发条件

- 目标为 Windows PowerShell（5.1 已验证）环境且可执行 PowerShell 脚本；样本经下载器、命令行或 `-EncodedCommand` 等方式进入执行。
- 脚本中出现：十进制（或十六进制）ASCII 数字长串、`[int]$_ -as [Char]`/`[char[]](...)`、`-join''`、`Variable:OfS`/`$OFS` 置空、`Get-Variable '*MDR*'` 与 `.Name[3,11,2] -join ''`。
- 目标未开启完整 Script Block Logging/AMSI 监控，或检测规则只匹配明文关键字。

## 利用步骤

1. 准备要执行的 PowerShell 源码（下载器/后渗透脚本等）。
2. 把每个字符转为十进制 ASCII 码，生成逗号分隔的 `36,112,97,99,...`，或写成 `[char[]](36,112,...)`。
3. 用 `Set-Item 'Variable:OfS' ''` 清空 `$OFS`，通过 `ForEach-Object { [int]$_ -as [Char] }` 转字符、`[string](...)` 拼回源码字符串。
4. 用 `(Get-Variable '*MDR*').Name[3,11,2] -join ''` 得到 `iex`，以 `... | . ((...)-join '')`（管道点源）或 `.((...)-join'')([char[]](...)-join'')`（参数调用）执行还原出的脚本。
5. 分析侧逆向：看到 `Get-Variable '*...*'` 通配 + `.Name[i,j,k] -join ''` 先还原自动变量名（`MaximumDriveCount`）并取下标得到 `iex`；再把数字序列逐项 `chr()` 还原源码。

## PoC

```powershell
# 关键字偏移验证（Windows PowerShell 5.1 实测）
(Get-Variable '*MDR*').Name                    # -> MaximumDriveCount
(Get-Variable '*MDR*').Name[3,11,2] -join ''   # -> iex

# $OFS 置空后 [string] 强转不带分隔符
Set-Item 'Variable:OfS' ''
[string]([int[]](65,66) | ForEach-Object { [int]$_ -as [Char] })   # -> AB

# 点源 iex 执行管道字符串
'Write-Output hello' | . iex                   # -> hello

# 解码十进制 ASCII 数字序列（前缀示例）
$nums = 36,112,97,99,107,97,103,101,78,97,109,101,32,61,32,39,107,118,114,116,39
-join ($nums | ForEach-Object { [int]$_ -as [Char] })   # -> $packageName = 'kvrt'
```

```python
# Python 静态解码
nums = [36,112,97,99,107,97,103,101,78,97,109,101,32,61,32,39,107,118,114,116,39]
print(''.join(map(chr, nums)))   # $packageName = 'kvrt'
```

编码样本样式（还原效果）：`"$( set-itEM 'VaRiABle:OfS' '' )"+[STriNg]((13,10,36,69,...)|foREACh{ ([int]$_ -as [Char]) })+" $( sEt 'ofS' '')"| . ((variable '*Mdr*').Name[3,11,2]-jOin'')`——数字串解码后首行为 `\r\n$ErrorActionPreference = 'Stop'`，末尾由 `. iex` 执行。

## 变体与关联

- 关联：[[code-analysis-reverse-obfuscation-cmd-powershell-charcode-array-join-pshome-iex-replace]]（cmd 里 `[char[]](...) -join` 写环境变量 + `$PSHOME[21]+$PSHOME[30]+'x'` 下标拼 iex）、[[code-analysis-reverse-obfuscation-powershell-envsubstr-index-reorder-deflate-reverse]]（`$Env:COMSpEc[4,15,25]` 拼 iex + `-f` 重排 + Deflate）、[[code-analysis-reverse-obfuscation-powershell-integer-array-scriptblock]]（整数数组+偏移+ScriptBlock）、[[code-analysis-reverse-obfuscation-powershell-string-format-concat-backtick-regex-deobfuscation]] 与 [[code-analysis-reverse-obfuscation-powershell-braced-variable-format-reorder]]（同对象的反引号/`-f`/`${...}` 混淆家族）。
- 关联：[[code-analysis-reverse-obfuscation-powershell-ml-lstm-deobfuscation-pipeline]]（该类样本对应流水线的 Decimal Encoded 状态，可用 `([0-9]{1,3})[, \)]+` 正则解码）。
- 变体：不用 `$OFS` 而直接 `[char[]](...)-join''`；用 `[string]::Join('', ...)`；`Set-Item 'Variable:OfS' ''` 换 `$OFS=''` / `Set-Variable`；取 `iex` 换 `$PSHOME[21]+$PSHOME[30]+'x'`、`$env:ComSpec[4,15,25]`；`-join` 换 `[string]` 强转或 `-replace`；十六进制 `[char]` 码同理。
- 边界：自动变量名依赖环境（`$MaximumDriveCount` 在 Windows PowerShell 5.1 存在，缺失或多命中时失败）；`$OFS` 被改后影响会话内其他 `[string]` 转换；该手法只是编码与隐藏调用，本身不提供无文件执行能力。

## 检测与防御

- 检测：命令行/4104 日志中出现 `Get-Variable` + 通配（`'*...*'`）+ `.Name[` + `-join`、`Variable:OfS`/`$OFS` 置空、`[int]$_ -as [Char]`、`[char[]](<数字...>)` + `-join`、`| . (` 或 `. (` 点源后接动态表达式、长串逗号分隔 1~3 位数字。
- 检测：Script Block Logging 4104/AMSI 会在 iex 收到还原字符串时暴露明文脚本，集中采集告警可绕过该隐藏层。
- 防御：启用 Script Block Logging、Module Logging、Transcription、AMSI；Constrained Language Mode + AppLocker/WDAC 限制 PowerShell 执行与动态调用；对可疑编码脚本先离线解码分析，不要直接执行。
