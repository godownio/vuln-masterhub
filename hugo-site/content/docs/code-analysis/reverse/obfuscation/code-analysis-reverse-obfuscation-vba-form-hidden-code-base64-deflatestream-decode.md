---
id: code-analysis-reverse-obfuscation-vba-form-hidden-code-base64-deflatestream-decode
title: 加密 VBA 宏静态提取与嵌套载荷解码：移除工程密码、从窗体控件属性取码，Base64+UTF-16 外层与 Base64+DeflateStream 内层逐层还原
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: vba-form-hidden-code-base64-deflatestream-decode
tags:
- windows
- office-macro
- vba
- powershell
- obfuscation
- base64
- deflate
- malware-analysis
- static-analysis
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1206
  verified_at: '2026-12-14T02:33:15+08:00'
  notes: 已对照原文与31张截图核对：AOPR 移除 VBA 工程密码、窗体 TextBox 取码、外层 base64+UTF-16 与内层 base64+裸 deflate（zlib -15）逐层解码流程一致。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-vba-form-hidden-code-base64-deflatestream-decode/
draft: false
kb_aliases:
- 加密 VBA 宏静态分析
- 窗体 TextBox 藏码
- VBA 工程密码移除
- DeflateStream 载荷解码
- zlib -15 原始 deflate
- PowerShell 嵌套载荷还原
---

## 一句话结论

分析带密码保护、代码分散在 UserForm 控件属性里的宏文档时，可先用 Office 密码恢复工具移除 VBA 工程密码，再从窗体 TextBox 的 Text 属性取出被拆散的命令；其分离载荷是两层编码：外层 bat 里 `FromBase64String` 后按 UTF-16（`Encoding.Unicode`）还原出 PowerShell，内层 PowerShell 再把 `FromBase64String` 结果交给 `IO.Compression.DeflateStream` 解压并 IEX 执行——内层是原始 deflate，分析侧用 `zlib.decompress(base64.b64decode(s), -15)` 即可还原，最后用 PowerShellProfiler 加手工整理去掉字符串拼接混淆。

## 原理

- **VBA 密码只是编辑器门槛**：工程密码保护的是 VBA IDE 的查看/编辑，不改变文档内已压缩存储的 VBA 代码本身；用 Office 密码恢复类工具（Advanced Office Password Recovery 的"删除 VBA 密码"）移除后即可在 VBA 编辑器查看全部模块与窗体。
- **代码拆散藏匿**：样本把关键命令放在 UserForm 控件属性里而非模块代码中——Form1.TextBox1.Text 是 PowerShell 解码单行、Form2.TextBox1.Text 是 `schtasks` 命令、Form3.TextBox2 是 `StartUp`、Form4 的 TextBox 是文件名/路径；只翻模块代码会漏掉主要逻辑，需要遍历窗体控件属性。
- **外层编码（base64 + UTF-16）**：解码 bat 里 `$dc=[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String($ec))`——`FromBase64String` 得到字节流，`Encoding.Unicode` 按 UTF-16LE 解码成文本，再 `Invoke-Expression` 执行；因此文本载荷是"UTF-16 文本的 base64"。
- **内层编码（base64 + 原始 deflate）**：外层 PowerShell 中再出现 `New-Object IO.MemoryStream(,[Convert]::FromBase64String('...'))` + `IO.Compression.DeflateStream(..., Decompress)` + IEX。DeflateStream 是无 zlib/gzip 头的原始 deflate，Python 侧必须用 `zlib.decompress(data, -15)`（负 wbits 表示裸 deflate，跳过头部校验），用默认 wbits 会报错。
- **解码后的混淆**：内层还原出的 PowerShell 用字符串拼接（`'v'+'1'+'0'`、`[type]` 名称拆写）、全局变量间接引用等方式隐藏 API/WMI 类名与 C2 地址，需先用 PowerShellProfiler 做 AST 级反混淆，再手工整理。
- 该链的分析本质：每层编码都只是"传输/存储格式"，`IEX` 在运行时才还原语义；静态分析按"谁解码谁"逆序逐层还原即可，不需要执行样本。

## 触发条件

- 拿到带宏的 Office 文档样本，宏工程设了查看密码，关键代码不在模块中；
- 样本把载荷与文档分离（落盘 txt/bat 等），需要同时收集宏代码与落地文件；
- 分析环境具备 Office 密码恢复工具、Python、PowerShellProfiler（或可手工反混淆）。

## 利用步骤

1. 用 Office 密码恢复工具移除 VBA 工程密码（AOPR："删除 VBA 密码"）；也可按 `ctf-forensics-docm-vba-project-password-dpb-bypass` 卡的方法篡改 vbaProject.bin 的 DPB 标记或用 olevba 直接提取源码——工程密码只是 IDE 保护，不是加密边界。
2. 在 VBA 编辑器遍历 ThisDocument、模块与所有 UserForm；除模块代码外，逐个查看窗体控件（尤其 TextBox）的 Text/Value 属性，收集被拆散的命令与路径。
3. 拼出解码 bat 单行：`Get-Content txt` → `FromBase64String` → `Encoding.Unicode.GetString` → `IEX`。
4. 对 txt 载荷按外层解码：base64 解码后按 UTF-16LE 解读，得到嵌套 PowerShell 文本。
5. 在嵌套 PowerShell 中找到 `FromBase64String` + `DeflateStream(Decompress)` 段，取其中的 base64 串，用 Python `zlib.decompress(b64, -15)` 解出下一层脚本。
6. 用 PowerShellProfiler 处理字符串拼接混淆，再手工整理变量名与 `[type]` 别名，得到可读后门逻辑（本例为 C2 轮询：helloserver/getcommand/setcommandresult 三个循环，WMI 收集主机信息，base64 回传命令结果；C2 示例 `http://94.23.148.194/serverscript/clientfrontline/helloserver.php`）。

## PoC

内层 deflate 解码（文章给出的脚本）：

```python
import base64
import zlib

decoded = base64.b64decode(encoded)          # [Convert]::FromBase64String
decompressed = zlib.decompress(decoded, -15) # IO.Compression.DeflateStream，裸 deflate
print(str(decompressed, encoding="utf-8").lower())
```

外层的等价关系：`[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String($ec))` = `base64.b64decode($ec).decode('utf-16-le')`。

## 变体与关联

- 变体一：外层 UTF-16 可换成 UTF-8/ASCII 或 GBK，按解码器里 `Encoding.*` 的取值判断；
- 变体二：DeflateStream 可换成 GzipStream（此时 Python 用正 wbits / gzip.decompress，base64 常以 `H4sI` 开头）；也可换成 XOR、字符表替换等；
- 关联：与 `code-analysis-reverse-obfuscation-powershell-encodedcommand-gzip-xor35-shellcode`（-EncodedCommand → Base64+Gzip → 反射加载器）同属 PowerShell 分层解码家族，本卡特征是 VBA 窗体藏码 + base64/UTF-16 外层 + base64/裸 deflate 内层；与动态分析卡（VBA 断点 + 进程命令行捕获）互补，本卡为纯静态还原。

## 检测与防御

- 邮件/终端侧：默认禁用宏、受保护视图打开网络来源文档，宏文档一律隔离分析；
- 检测 `FromBase64String` 与 `DeflateStream`/`GzipStream` + `Invoke-Expression` 同现的 PowerShell 命令行，以及 Office 进程派生的 PowerShell；
- 分析侧规范：先备份样本，移除密码与解码均在隔离环境进行，不执行还原出的脚本；提取的 IOC（C2、文件路径、任务名）用于终端排查。
