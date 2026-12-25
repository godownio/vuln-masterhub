---
id: code-analysis-reverse-obfuscation-powershell-encodedcommand-gzip-xor35-shellcode
title: Cobalt Strike PowerShell stager 分层解码：-EncodedCommand → Base64+Gzip → 反射加载器 → XOR 35 shellcode 落盘
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: powershell-encodedcommand-gzip-xor35-stager-decode
tags:
- powershell
- obfuscation
- gzip
- base64
- xor
- shellcode
- cobaltstrike
- stager
- malware-analysis
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V890
  verified_at: '2026-11-17T05:10:34+08:00'
  notes: 已对照原文与 8 张图核对：图01 CS Payload Generator（listener httpwork_shell、输出 PowerShell Command）；图02 base64 -D 第一层得到 $s=New-Object IO.MemoryStream(,[Convert]::FromBase64String("H4sI..."))+GzipStream Decompress+IEX；图03 base64 -D|gunzip 第二层为 Set-StrictMode 反射加载器（func_get_proc_address 取 Microsoft.Win32.UnsafeNativeMethods 的 GetProcAddress/GetModuleHandle、DefineDynamicAssembly 委托、$var_code Base64、-bxor 35、VirtualAlloc 0x3000/0x40、start-job -RunAs32）；图04/08 中间解码态；图05-06 ISE/记事本改写为 WriteAllBytes("C:\test\old.txt")；图07 old.txt 乱码 shellcode 中可见 149.x.x.19 形式 IP（红框）。卡中「UTF-16LE EncodedCommand→Base64+Gzip→反射加载器→XOR35 shellcode」三层结构、PoC（b64decode→utf-16-le→gzip.decompress→bytes(b^35)）与原文完全一致；H4sI=gzip Base64 头、-nop/-w hidden 语义均正确。未验证点：未执行原始样本（仅静态解码描述，符合规范）；原文未实际解析出 C2 端口/TLV，卡内仅称可从 dump 提取且注明『具体字节以样本为准』；149 段 IP 在截图中部分打码。affected_versions 不适用。dedup：与 code-analysis-reverse-obfuscation-powershell-bytearray-xor-iex-multistage（十进制 byte[]+重复密钥 XOR 解出下一层脚本，无 EncodedCommand/gzip/shellcode 层）、rolling-XOR CS
    PE、CS4.7 Artifact stager、DOCM Deflate 等均非同链，判重成立。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-powershell-encodedcommand-gzip-xor35-shellcode/
draft: false
kb_aliases:
- CS PowerShell stager 解码
- EncodedCommand gzip IEX 分析
- GzipStream IEX 解压
- PowerShell 反射加载器 dump shellcode
- -bxor 35 shellcode
- 蓝队 PowerShell 载荷分析
---

## 一句话结论

Cobalt Strike 的 PowerShell Command 上线载荷是典型三层结构：`powershell -nop -w hidden -encodedcommand <Base64>`（UTF-16LE）第一层解出内嵌 `H4sI...` 的 GzipStream+`IEX` 解压脚本；第二层 gunzip 后是使用 `Microsoft.Win32.UnsafeNativeMethods` 动态取地址、`VirtualAlloc`+委托执行的反射加载器，其中的 `$var_code` 为 Base64 shellcode 并逐字节 `-bxor 35`；把解密后的字节 `WriteAllBytes` 落盘或静态复现 XOR 即可 dump shellcode，并从中提取 C2 IP/端口。

## 原理

- **第一层 `-EncodedCommand`**：PowerShell 的 `-e/-EncodedCommand` 接收 UTF-16LE 编码的 Base64 脚本；`-nop`（不加载 profile）与 `-w hidden`（隐藏窗口）是常见隐蔽参数。解码后得到 `$s = New-Object IO.MemoryStream(,[Convert]::FromBase64String("H4sI..."))` 与 `IEX (New-Object IO.StreamReader(New-Object IO.Compression.GzipStream($s,[IO.Compression.CompressionMode]::Decompress))).ReadToEnd()`。`H4sI` 是 gzip 数据的 Base64 头，可据此快速识别。
- **第二层 Gzip 解压**：gunzip 后是 `$DoIt = @' ... '@` 的 PowerShell 加载器：`func_get_proc_address` 通过 `[AppDomain]::CurrentDomain.GetAssemblies()` 取 `System.dll` 的 `Microsoft.Win32.UnsafeNativeMethods`，反射调用 `GetProcAddress`/`GetModuleHandle`；`func_get_delegate_type` 用 `DefineDynamicAssembly` 动态生成委托类型。
- **第三层 shellcode**：`[Byte[]]$var_code = [Convert]::FromBase64String('...')`，循环 `$var_code[$x] = $var_code[$x] -bxor 35` 解密；再 `VirtualAlloc(0, len, 0x3000, 0x40)`（PAGE_EXECUTE_READWRITE）、`Marshal.Copy` 写入、`GetDelegateForFunctionPointer` 调用执行。若宿主是 64 位，`start-job -RunAs32` 拉起 32 位作业执行 32 位 shellcode。
- **为什么可静态还原**：XOR 35 是单字节对称运算，密钥硬编码；Base64 与 gzip 都是标准可逆编码，无需运行样本即可逐层还原。
- **落盘技巧**：把 `IEX`/`Invoke` 改为 `[System.IO.File]::WriteAllBytes("C:\test\old.txt", $var_code)` 或在 PowerShell ISE 中执行到解密循环后导出变量，即可得到明文 shellcode；用 `strings`/十六进制查看尾部配置区提取 C2 地址（原文 dump 中可见 `149.x.x.19` 形式 IP，具体字节以样本为准）。
- **为什么攻击者这样用**：`-EncodedCommand` 规避命令行关键字检测，gzip 压缩降低体积并打乱特征，XOR 让 shellcode 特征码不落地；但所有解码器都在脚本内，本质只是增加分析成本。

## 触发条件

- 捕获到可疑 PowerShell 命令行（`-enc/-encodedcommand`、`-nop -w hidden`）或脚本文件。
- 第一层可解码出 `FromBase64String` + `GzipStream/DeflateStream` + `IEX` 结构。
- 内层出现 `[Byte[]]` Base64、`-bxor` 常量、`VirtualAlloc`/`Marshal.GetDelegateForFunctionPointer`/`DefineDynamicAssembly` 等反射加载特征。
- 分析环境隔离；静态还原不需要也不应执行原始载荷。

## 利用步骤

1. 提取 `-encodedcommand` 后的 Base64，按 UTF-16LE 解码：`base64.b64decode(s).decode('utf-16-le')`。
2. 在结果中定位 `FromBase64String("H4sI...")` 的字符串，Base64 解码后 `gzip.decompress` 得到第二层 PowerShell 加载器。
3. 阅读加载器：确认 `VirtualAlloc` 参数（0x3000/0x40）、异或常量（本例 35）、`$var_code` 的 Base64 字符串。
4. 静态还原 shellcode：`bytes(b ^ 35 for b in base64.b64decode(var_code))`，写出 `old.bin`；或在隔离环境把 `IEX` 改为 `WriteAllBytes` 执行导出。
5. 对 `old.bin` 做 `strings`/十六进制/CS 配置解析，提取 C2 IP、端口、URI、Beacon 配置与家族指纹。
6. 记录哈希与 IOC；不执行 shellcode。

## PoC

```python
import base64, gzip, re

enc = "<-encodedcommand 后的 Base64>"
ps1 = base64.b64decode(enc).decode("utf-16-le")           # 第一层
print(ps1)

inner = re.search(r'FromBase64String\("(H4sI[^"]+)"\)', ps1).group(1)
loader = gzip.decompress(base64.b64decode(inner)).decode("utf-8", "replace")  # 第二层
print(loader)

var_code = re.search(r"\[Convert\]::FromBase64String\('([^']+)'\)", loader).group(1)
shellcode = bytes(b ^ 35 for b in base64.b64decode(var_code))  # XOR 35
open("old.bin", "wb").write(shellcode)
```

PowerShell 导出变体（隔离环境，仅替换执行点）：

```powershell
[System.IO.File]::WriteAllBytes("C:\test\old.txt", $var_code)
```

## 变体与关联

- 压缩层可为 Gzip 或 Deflate（`H4sI` 对应 gzip，Deflate 原始流需负 wbits）；异或常量可变化，需从脚本读取。
- 执行方式可换成 CreateThread/APC/回调；64 位宿主常用 `start-job -RunAs32` 执行 32 位 shellcode。
- 关联：[[code-analysis-reverse-obfuscation-powershell-bytearray-xor-iex-multistage]]（PowerShell 字节数组+XOR+IEX 还原）、[[ctf-forensics-docm-vba-xor-powershell-encodedcommand-deflate]]（EncodedCommand+Deflate 多层载荷）、[[code-analysis-dynamic-debugging-multi-layer-shellcode-decrypt-dump]]（VirtualAlloc 断点 dump shellcode）、[[code-analysis-reverse-windows-cobaltstrike-beacon-c2profile-settings-tlv-parse]]（dump 后解析 Beacon 配置）。
- 边界：若密钥/解码逻辑由服务端下发或运行时生成、或样本有反调试/内存自修改，静态还原会受阻，需沙箱/内存取证。

## 检测与防御

- 检测：命令行出现 `-enc/-encodedcommand` 与 `-nop -w hidden`；PowerShell 4104 脚本块日志中出现 `GzipStream`/`DeflateStream` + `IEX`、`VirtualAlloc` + `GetDelegateForFunctionPointer`、`-bxor` 常量循环、大段 Base64；进程出现 `start-job -RunAs32` 与可执行内存。
- 防御：启用 Script Block Logging、Module Logging、AMSI、约束语言模式；限制 PowerShell 由 Office/浏览器/下载器拉起；EDR 监控 `VirtualAlloc(PAGE_EXECUTE_READWRITE)` + `Marshal.Copy` 执行链与异常外联。
- 响应：隔离主机、保存原始命令行与哈希、离线解码提取 C2 并封锁、排查持久化。
