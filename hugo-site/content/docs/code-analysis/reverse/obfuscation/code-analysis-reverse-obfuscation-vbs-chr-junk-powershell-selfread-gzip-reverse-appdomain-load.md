---
id: code-analysis-reverse-obfuscation-vbs-chr-junk-powershell-selfread-gzip-reverse-appdomain-load
title: VBS chr() 算术混淆 + 复制 PowerShell 设隐藏系统属性执行 + 自读宿主末行 gzip/反转 AppDomain.Load：四层脚本加载器还原
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: vbs-chr-arith-junk-powershell-selfread-gzip-reverse-appdomain-loader
tags:
- code-analysis
- reverse
- obfuscation
- vbs
- vbscript
- powershell
- gzip
- appdomain
- dotnet
- fileless
- nanocore
- loader
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:41:27+08:00'
  notes: 已对照原文与17张图片核对：第一层chr算术混淆与正则还原、第二层SysWOW64 powershell分片拼接+WMI copy+Attributes=4+2+-enc、第三层自读末行REM/@+base64+gzip+Reverse+AppDomain.Load+CreateDelegate、第四层NanoCore/XWorm检出均与原文及截图一致；卡内未写C2域名与样本hash，原文无版本信息未填affected_versions
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-vbs-chr-junk-powershell-selfread-gzip-reverse-appdomain-load/
draft: false
kb_aliases:
- NanoCore 加载器
- VBS chr 混淆
- CLng 算术混淆还原
- 自读脚本末行
- REM @ base64 掩码
- AppDomain.Load CreateDelegate
- 复制 powershell 隐藏属性
- 脚本四层加载器
- 无文件 .NET 加载
---

## 一句话结论

样本是四层加载链：第一层 VBS 用大量 REM/注释垃圾行淹没，核心只有一条 `Execute chr(479808/CLng(&H1B90))&...` 式算术混淆（chr 参数为十进制数与 `&H` 十六进制数的除法/加法），可正则提取后批量求值还原出第二层 VBS；第二层把 `%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe` 分片拼接、展开环境变量后经 WMI `Win32_Process.Create` 用 `cmd /c copy` 复制为"脚本名.exe"，设属性 4+2（隐藏+系统），再以 `-enc <base64>` 启动；第三层 PowerShell 用自身进程路径去掉 `.exe` 反推出原 VBS 路径，读其最后一行，去 `REM `、把 `@` 还原为 `A`，Base64 解码得到 gzip，解压后字节反转，`AppDomain.CurrentDomain.Load` 加载 .NET 程序集并用 `CreateDelegate(...).DynamicInvoke()` 调入口；第四层在内存中执行 NanoCore RAT（1.2.2.0，样本还检出 XWorm 配置）。

## 原理

- **第一层：chr() 算术混淆 + 垃圾行**：源文件大部分是 `REM ...`/`' ...` 随机字符串（可用正则 `^(REM|').*` 直接剥离），真正的逻辑只有一行 `Execute chr(...)&chr(...)...`。两项式形如 `chr(479808/CLng(&H1B90))`（十进制 ÷ 十六进制）或 `chr(-8603+CLng(&H220B))`（加法），`CLng` 把 `&H` 十六进制串转长整型，结果即字符码；按顺序求值并拼回即可得到第二层 VBS 源码。
- **第二层：SysWOW64 PowerShell 复制改名 + 属性隐藏**：`fullPath` 由 `%S`+"ystem"+"Root%"+"\Sys"+"WOW"+"64"+... 等 13 段拼接（绕过字符串特征），`ExpandEnvironmentStrings` 展开为 `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`；`GetObject("winmgmts:\\.\root\cimv2")` 取 `Win32_Process` 执行 `cmd /c copy "<powershell>" "<脚本目录>\<脚本名>.exe" /Y`，`WScript.Sleep(1500)` 等待完成后用 `FileSystemObject` 把副本属性设为 `4 + 2`（Hidden + System）；最后 `shell.Run <副本> -enc <base64>, 0, False` 隐藏执行。复制成"脚本名.exe"既伪装进程名，又让下一层能由自身进程路径反推出原 VBS 的位置。
- **第三层：自读宿主脚本末行 + 多重解码 + 内存加载 .NET**：`[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName.Replace('.exe','')` 得到 `.vbs` 路径（复制的 powershell 名 = 脚本名 + `.exe`）；`Get-Content $path | Select-Object -Last 1` 取脚本最后一行——该行以 `REM ` 开头，在 VBS 里是注释、不影响执行，同时携带整段载荷；`Replace('REM ','')`、`Replace('@','A')` 还原被替换的 base64 字符（编码时把 `A` 写成 `@`），`FromBase64String` → `MemoryStream` → `GzipStream(Decompress)` → `CopyTo` → `ToArray` → `[Array]::Reverse`（字节顺序反转，PE 头实际在末尾）→ `[System.AppDomain]::CurrentDomain.Load(bytes)` 加载程序集 → 取 `EntryPoint` → `[System.Delegate]::CreateDelegate([Action], $ep.DeclaringType, $ep.Name).DynamicInvoke()` 调用入口。
- **为什么这样分层**：第一层用字符码表达式+垃圾行躲静态特征；第二层避免出现完整 powershell 路径与直接调用、把 powershell 复制到用户目录并设为隐藏系统文件，进程名伪装且便于自定位；第三层把载荷藏在脚本自身的注释末行里（不是独立文件），多层编码（REM/@ 掩码 + base64 + gzip + 字节反转）避开字符串扫描；第四层完全在内存中加载 .NET 程序集，磁盘上只有 VBS 与 powershell 副本。
- **第四层与 C2**：内存中的 .NET 程序集为 NanoCore RAT 1.2.2.0，配置含 mutex、PrimaryConnectionHost/BackupConnectionHost、ConnectionPort 7077、RunOnStartup 等；VT 同时命中了 XWorm V5.6 配置（另一 payload），说明样本可能承载双 RAT。
- **分析要点**：先正则剥离垃圾行并还原第一层；对第二层按分片拼接与环境变量展开定位复制逻辑；`-enc` 解码后注意 `REM `/`@` 掩码；gzip 解压后要字节反转才是 PE；`AppDomain.Load`/`CreateDelegate` 是 .NET 无文件加载的常见落点，可用 dnSpy 分析被加载程序集。

## 触发条件

- 目标为 Windows，用户以 wscript/cscript 打开 VBS（脚本宿主未被禁用）。
- WMI（`winmgmts:\\.\root\cimv2`）可用，能创建进程；SysWOW64 PowerShell 存在。
- 脚本所在目录可写（用于复制 powershell 副本）；副本可执行。
- 网络可达 C2（或样本自带配置），内存加载的 .NET 程序集可运行。

## 利用步骤

1. 用正则 `^(REM|').*` 判断垃圾行，定位单行 `Execute chr(...)`。
2. 正则 `chr\([^)]+\)\)` 提取所有表达式，做 `&H`→`0x`、去 `chr(`/`CLng(`/右括号，按 `/` 或 `+` 求值后 `chr()` 拼回，得到第二层 VBS 源码。
3. 阅读第二层：确认分片拼接的 powershell 路径、`cmd /c copy` 到 `<脚本名>.exe`、`Attributes = 4 + 2`、`-enc` 参数。
4. 对 `-enc` 的 base64 解码得到第三层 PowerShell；重点看 `GetCurrentProcess().MainModule`、`Select-Object -Last 1`、`Replace('REM ','')`、`Replace('@','A')`、`GzipStream`、`[Array]::Reverse`、`AppDomain...Load`。
5. 按同逻辑离线还原载荷：取宿主脚本最后一行 → 去 REM → `@`→`A` → Base64 解码 → Gunzip → 字节反转 → 得到 .NET PE。
6. 用 dnSpy/ILSpy 分析 .NET 程序集（可见混淆的 switch 控制流），或从内存/strings 提取 NanoCore/XWorm C2 配置用于检测。

## PoC

```python
import re

text = open('sample.txt', encoding='utf-8', errors='ignore').read()
exprs = re.findall(r'chr\([^)]+\)\)', text)      # 提取 chr(...) 表达式
out = ''
for e in exprs:
    e = e.replace('&H', '0x').replace('chr(', '').replace('CLng(', '').replace(')', '')
    if '/' in e:
        a, b = e.split('/'); v = int(a) / int(b, 16)
    else:
        a, b = e.split('+'); v = int(a) + int(b, 16)
    out += chr(int(v))
open('layer2.vbs', 'w', encoding='utf-8').write(out)
# layer2.vbs 内含：分片拼接 powershell 路径 -> cmd /c copy 为 <脚本名>.exe -> Attributes=4+2 -> -enc 执行
```

```powershell
# 第三层等价还原（宿主脚本最后一行是 REM + base64，@ 代表 A）
$line = (Get-Content '.\sample.vbs' | Select-Object -Last 1).Replace('REM ','').Replace('@','A')
$gz   = [Convert]::FromBase64String($line)
$ms   = New-Object IO.MemoryStream(,$gz)
$out  = New-Object IO.MemoryStream
$g    = New-Object IO.Compression.GzipStream $ms,([IO.Compression.CompressionMode]::Decompress)
$g.CopyTo($out); $g.Close(); $ms.Close()
$bytes = $out.ToArray(); [Array]::Reverse($bytes)
[IO.File]::WriteAllBytes('payload.bin', $bytes)   # 文件头为 PE（在反转后才成立）
```

## 变体与关联

- 同类多层脚本加载与无文件 .NET 加载：[[code-analysis-reverse-obfuscation-vbe-powershell-dotnet-layered-sample]]、[[code-analysis-reverse-obfuscation-powershell-aes-ecb-zeros-gzip-loader]]、[[code-analysis-reverse-obfuscation-powershell-string-insert-replace-webclient-assembly-load]]、[[code-analysis-reverse-obfuscation-txt-fragment-keyword-reflection-assembly]]。
- 第一层 Chr 算术混淆的通用还原（把 Execute 换成 Echo/MsgBox/写文件动态 dump，比正文的静态求值更省力）：[[code-analysis-reverse-obfuscation-vbs-execute-chr-arith-sink-replacement-dump]]；本卡的价值在其后的复制 powershell 隐藏执行与"自读宿主末行 + gzip + 反转 + AppDomain.Load"链。
- 同类"垃圾变量/注释淹没"混淆：[[code-analysis-reverse-obfuscation-bat-undefined-var-junk]]（批处理未定义变量）、[[code-analysis-reverse-obfuscation-fake-captcha-hta-js-charcode-powershell]]。
- RAT 配置提取：[[code-analysis-reverse-windows-xworm-v5-aes-config-plugin-rat-capabilities]]、[[code-analysis-reverse-windows-dotnet-assemblydescription-base64-rot13-config]]。
- 变体：`-enc` 可换成 `-Command`/IEX 下载；字节反转可换成 XOR/RC4 等简单变换；自读末行可换成读取同目录任意文件或 ADS；复制 powershell 可换成复制 cmd/mshta。
- 边界：脚本宿主被禁用、目录不可写、WMI 受限、AMSI/EDR 拦截 AppDomain.Load 或 `-enc` 时，链路被削弱。

## 检测与防御

- 静态特征：VBS 中出现 `Execute chr(` 与 `CLng(&H` 组合、大段 REM 垃圾；`cmd /c copy` 指向 `SysWOW64\...\powershell.exe`；文件属性为 Hidden+System 的可疑 exe。
- 进程链：`wscript.exe → cmd.exe /c copy powershell.exe`、`wscript.exe → <脚本名>.exe -enc ...`、PowerShell 子进程读取 `.vbs` 文件、`AppDomain.Load`/`CreateDelegate` 出现在非开发进程。
- 防御：禁用/限制 Windows Script Host（ASR 规则、WDAC），禁止 wscript 派生 cmd/powershell；对用户目录下复制的 powershell.exe 副本告警；拦截带 `-enc` 且父进程为脚本宿主的命令行；监控 WMI 进程创建与隐藏系统属性文件；邮件网关拦截 VBS。
