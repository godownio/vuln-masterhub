---
id: code-analysis-reverse-obfuscation-powershell-replace-deflate-ascii-array-deobfuscation
title: PowerShell 载荷反混淆三法：-replace 替换链（正则循环 + 拼接预处理 + [char] 映射）、DeflateStream 原始 deflate（zlib wbits=-15）、ASCII 数组（split+chr），并识别 $VerbosePreference 下标拼出的 iex
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: powershell-replace-deflate-ascii-array-deobfuscation
tags:
- powershell
- obfuscation
- deobfuscation
- malware-analysis
- emotet
- deflate
- ascii
- regex
- iex
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:50:45+08:00'
  notes: 已对照原文全文与关键图（03 -replace 样本、05 DeflateStream 样本、07 ASCII 数组样本、09 VerbosePreference 验证输出 SilentlyContinue/i/e/iex）核对：-replace 替换链三坑（+ 拼接、[char] 数值映射、循环替换）、DeflateStream 原始 deflate 与负 MAX_WBITS、ASCII 数组 split+chr、$VerbosePreference 下标 [1,3]+'X'-JoIn'' 拼 iex、还原后 WebClient 释放器均与原文一致；卡内无译作者/来源站名/原始 URL/IOC 明文。dedup 的 likely_duplicate（envsubstr-index-reorder-deflate-reverse）原语组合不同（-f 重排+全文反转+COMSPEC 下标 vs -replace/ASCII 数组/VerbosePreference），非同一条链，保留。未本地复跑。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-powershell-replace-deflate-ascii-array-deobfuscation/
draft: false
kb_aliases:
- Emotet PowerShell 反混淆
- Replace String 混淆 正则循环 反解
- DeflateStream 原始 deflate zlib -15
- ASCII 码数组 split chr 反混淆
- VerbosePreference 拼 iex
- SilentlyContinue 下标 构造 iex
---

## 一句话结论

Emotet 一类 PowerShell 载荷在 2017-12 后主要用三类混淆：多重 `-replace` 字符串替换、`DeflateStream` 压缩（Base64 → 原始 deflate）、ASCII 码数组（数字串按分隔符切开再转字符）；对应反解分别是 Python 正则循环替换（先处理 `+` 拼接与 `[char]` 数值映射，替换要循环到不再变化）、`zlib.decompress(data, -15)`（负 `MAX_WBITS` 跳过 zlib 头）或 PowerShell 原样解压（先手动去掉外层的混淆 Invoke-Expression 调用）、`split` 后 `chr()` 逐段映射；同时要能认出用 `$VerbosePreference` 字符串下标拼出的 `iex`（`$vERBOsepreFErEncE.tOStRIng()[1,3]+'X'-JoIn''` → `iex`）。

## 原理

- **混淆的两点作用**：欺骗反病毒签名，并拖慢/阻碍分析；在虚拟机里直接跑往往拿不到网络 IOC，解混淆后才看得懂真实逻辑。
- **方法一：字符串替换（Replace String）**：脚本用多重 `-replace` 把无意义字符串与关键字互换，拼接后仍是合法 PowerShell。样本把命令写成大量单引号片段用 `+` 串起来，再 `.RePlACe('...','...')` 链式替换（大小写随机）。Python 正则反解三个坑：
  1. 字符串连接：代码里的 `+` 会使正则出错，必须提前合并处理；
  2. 字符类型映射：有时不用 PowerShell 原生写法替换，而是 `int` 转 `char`（`[char]`/数值），需识别并提取处理；
  3. 替换会生成新替换：无用字符串可能位于替换器中间，因此正则要放进循环，能继续替换就一直替换到稳定。
- **方法二：DeflateStream 压缩**：`New-Object IO.Compression.DeflateStream(New-Object IO.MemoryStream(,[Convert]::FromBase64String('<b64>')), [IO.Compression.CompressionMode]::Decompress) | ForEach-Object { New-Object IO.StreamReader($_, [Text.Encoding]::ASCII) } | ForEach-Object { $_.ReadToEnd() }`。最简单是用 PowerShell 直接解压；注意它外层包着 `.( $verbosepreference.tostring()[1,3]+'X'-join'')( ... )`，要手动移除前两个括号中的命令（混淆的 Invoke-Expression），只留解压表达式，且要在安全虚拟环境里跑。
- **Python 侧对应**：`DeflateStream` 按 RFC 1951 是原始 deflate 流（无 zlib 文件头），而 `zlib` 默认要求准确 zlib 头；给解压函数传负的 `zlib.MAX_WBITS`（即 `wbits=-15`）表示跳过 header，或手工加一个 header。
- **方法三：ASCII 码数组**：把脚本写成带数字的长字符串，用给定分隔符 `Split` 后按 `int`→`char` 还原；Python 里就是 `split` + `chr()` 逐段映射（例中用 `-split` 等表达式给出分隔符）。
- **伪装 Invoke-Expression 的识别**：混淆脚本必须靠 Invoke-Expression 才能把字符串当代码跑，所以找出伪装的 iex 很关键。PowerShell 允许命令缩写（`iex` 是 `Invoke-Expression` 的内置缩写），也允许把字符串连接后当 cmdlet 用、把字符串存变量。典型写法：`$vERBOsepreFErEncE.tOStRIng()[1,3]+'X'-JoIn''` —— `$VerbosePreference` 默认值是 `SilentlyContinue`，第 2、4 个字符（下标 1、3）是 `i`、`e`，拼上 `X` 得到 `iex`；同类还有 `$env:PUBLIC[13]+$env:PUBLIC[5]+'X'`（`C:\Users\Public` 的 i、e）等。
- **还原后的真实代码**：一个简单释放器——`New-Object Net.WebClient` 连接硬编码域名列表，下载二进制到 `%TEMP%` 并 `Start-Process`；用 `try/catch` 和 `break` 保证下载完成前能连上域名（失败会打印异常并重试）。

## 触发条件

- 分析者已拿到混淆的 PowerShell 文本（例如用沙箱或 PowerShell 审计技术在不解混淆的情况下先捕获 VBA 宏加载的命令）。
- 离线 Python 3 或 PowerShell 环境；解压/执行还原步骤应在安全的虚拟环境中进行，不要直接在宿主机执行恶意代码。

## 利用步骤

1. 从武器化 Word 文档的宏/沙箱记录中捕获其加载的 PowerShell 命令（原文：文档诱导 Enable Editing / Enable Content，宏代码混淆，最后加载一条 PowerShell 命令）。
2. 判定混淆类型：大量 `-replace` 与 `'...'+'...'` 拼接 → Replace；`FromBase64String` + `IO.Compression.DeflateStream` → 压缩；长数字串 + `Split` + `[char]` → ASCII 数组。
3. **Replace**：先用 Python 正则合并 `+` 拼接、处理 `[char]` 数值映射，再把替换规则放进循环反复替换直到结果稳定；解出明文后提取 IOC（如 URL 列表）。
4. **DeflateStream**：去掉 `.( ... )` 这层混淆的 Invoke-Expression 调用，只保留 `DeflateStream → StreamReader → ReadToEnd()` 在 PowerShell 中解压；或取 Base64 串用 Python `base64.b64decode` + `zlib.decompress(data, -15)`。
5. **ASCII 数组**：`split` 分隔符后用 `chr(int(x))` 拼回文本。
6. 阅读还原结果：定位 `Invoke-Expression` 的真实调用处（含 `$VerbosePreference`、`$env:PUBLIC` 等下标拼 iex 的写法），记录释放器的下载 URL、落地路径（`%TEMP%\<随机>.exe`）等 IOC。

## PoC

```powershell
# DeflateStream 解压（原文写法，需先去掉外层混淆的 Invoke-Expression 调用）
(New-Object System.IO.Compression.DeflateStream(
    (New-Object System.IO.MemoryStream(,[Convert]::FromBase64String('<base64>'))),
    [IO.Compression.CompressionMode]::Decompress
)) | ForEach-Object { New-Object System.IO.StreamReader($_, [Text.Encoding]::ASCII) } |
    ForEach-Object { $_.ReadToEnd() }
```

```python
import base64, zlib
# DeflateStream 产出的是 raw deflate：负 MAX_WBITS / wbits=-15 跳过 zlib 头
plain = zlib.decompress(base64.b64decode(b64), -15)
```

```python
# ASCII 码数组：按分隔符切开后 chr
"".join(chr(int(x)) for x in nums.split(sep))
```

```powershell
# 伪装 iex（原文验算）
$vERBOsepreFErEncE                              # -> SilentlyContinue
$vERBOsepreFErEncE.tOStRIng()[1,3]              # -> i / e
$vERBOsepreFErEncE.tOStRIng()[1,3]+'X'-JoIn''   # -> iex
```

## 变体与关联

- **关联**：同类 PowerShell 去混淆卡：[[code-analysis-reverse-obfuscation-powershell-string-format-concat-backtick-regex-deobfuscation]]（反引号/-f/拼接的 Python 正则化）、[[code-analysis-reverse-obfuscation-powershell-envsubstr-index-reorder-deflate-reverse]]（环境变量子串拼 iex + DeflateStream raw deflate + 反转）、[[code-analysis-reverse-obfuscation-powershell-string-insert-replace-webclient-assembly-load]]（字符串插入 + Replace 还原 URL）、[[code-analysis-reverse-obfuscation-powershell-integer-array-scriptblock]] 与 [[code-analysis-reverse-obfuscation-powershell-decimal-ascii-ofs-getvariable-name-index-iex]]（整数/十进制 ASCII 数组）。
- **变体**：`-replace` 可换成 `.Replace()`/`-creplace`；DeflateStream 可换 `GZipStream`/`DeflateStream+Gzip`；ASCII 数组可换成 `[char[]](...)` 或 char 相加；iex 构造可换 `$PSHOME[i]+$PSHOME[j]+'x'`、`$env:COMSPEC[...]`、`$env:PUBLIC[...]` 等任意内置字符串下标。
- **边界**：若字符串由运行时函数调用、加密或随机数生成，静态正则/解码无法覆盖，需动态调试。

## 检测与防御

- **日志**：开启 PowerShell Script Block Logging（4104）与模块日志，不解混淆也能拿到完整脚本块（原文也提到用沙箱与 PowerShell 审计技术在不解混淆的情况下获取 VBA 加载的 PowerShell 命令）。
- **检测规则**：脚本块中同时出现 `FromBase64String`、`IO.Compression.DeflateStream`、`ForEach-Object` + `StreamReader`；大量 `.RePlACe(` 链；`$VerbosePreference`/`$env:PUBLIC`/`$env:COMSPEC` 后跟 `[...]` 下标取字符再 `-join`；`WebClient` + `DownloadFile` + `Start-Process` 组合。
- **防御**：Office 禁用宏与外部内容（原文：恶意文档诱导用户 Enable Editing/Enable Content）；AMSI 与 EDR 拦截从 Office 派生的 `powershell.exe`；对还原出的域名 IOC 做封禁。
