---
id: code-analysis-reverse-obfuscation-powershell-aes-ecb-zeros-gzip-loader
title: LummaStealer PowerShell 加载器解密：Base64 双层密钥 + AES-256-ECB/Zeros + 跳过前 16 字节 + 尾部零裁剪后 Gzip
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: powershell-aes-ecb-zeros-gzip-loader-decrypt
tags:
- malware-analysis
- powershell
- loader
- aes
- ecb
- zero-padding
- gzip
- obfuscation
- lumma-stealer
- hta
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1028
  verified_at: '2026-12-10T06:25:24+08:00'
  notes: 已对照原文与全部 8 图核对：HTA VBScript Chr 减 595/5024 还原 Wscript.Shell 与 Net.WebClient、Base64 密钥 ZHN1ZlVJU2ROWGhGaFlOWFdqRGxDbU5ubk9wT0NTb3Y= 解出 32 字节密钥、AES-256-ECB + PaddingMode.Zeros、从偏移 16 解密（ECB 忽略 IV）、尾部裁 00 后 Gzip 成功还原含 CMSTP/Defender 排除的下一阶段脚本，均与原文及图片一致；与既有 AES-CBC+Gzip（ScrubCrypt/注册表）及 CS EncodedCommand 卡解密配方不同，独立成立。下载 URL 已失效未取到最终 payload，卡内已注明。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-powershell-aes-ecb-zeros-gzip-loader/
draft: false
kb_aliases:
- AES-256-ECB Zeros 填充解密
- PowerShell 加载器 Gzip 解压报错
- E8 跳 16 字节解密
- LummaStealer 反混淆
- 尾部 00 裁剪解压
- AesManaged ECB Padding Zeros
---

## 一句话结论

LummaStealer 的 HTA 外层用 VBScript 字符数组还原出 `Wscript.Shell` 后拉起隐藏的 PowerShell，内层用"Base64 密文 + Base64 的 AES-256 密钥"封装下一阶段脚本：`AesManaged` 设为 `ECB` + `PaddingMode.Zeros`、把密文前 16 字节当 IV 跳过，解密结果尾部带一串 `00` 零填充；直接 Gzip 解压会报格式错误，必须先裁掉尾部零字节再解压，才能还原真正的 PowerShell 代码。

## 原理

- **外层 HTA/VBScript**：`Atq()` 把整数数组逐个减去 595 再 `Chr()` 拼成字符串（数组解出 `Wscript.Shell`），`NvV()` 用 `CreateObject` 创建该 COM 对象，`xLy.Run(vUw)` 以隐藏窗口执行内嵌的 PowerShell 命令；另一组减 5024 的数组（`NUL` 函数）还原 `Net.WebClient` 与下载 URL。分析时可直接改写/运行 VBS 打印解码结果，无需动态执行样本。
- **内层 PowerShell 解密**：
  - `$osJBgA` 是 Base64 密文；`$HwzgNInv` 是 Base64 编码的"密钥字符串"，`[Convert]::FromBase64String($HwzgNInv)` 得到 32 字节 ASCII（本案 `dsufUISdNXhFhYNXWjDlCmNnnOpOCSov`），正好作 AES-256 密钥。
  - 加密参数：`Mode=ECB`、`Padding=Zeros`、`BlockSize=128`、`KeySize=256`。代码虽设置了 `IV = 密文[0..15]`，但 **ECB 模式忽略 IV**——这 16 字节实际是被跳过的前缀，`TransformFinalBlock($OSffI, 16, len-16)` 只解密第 16 字节之后的内容。
  - Zeros 填充用 `00` 把明文补齐到 16 字节倍数；GzipStream 解压时遇到尾部零字节会报格式错误（像"不是有效的 gzip"），需要把解密结果按十六进制查看、删除结尾多组 `00` 再解压。
  - 解压成功后 UTF8 得到下一阶段 PowerShell（本案为 CMSTP INF UAC 绕过 + Defender 排除 + 下载执行后续载荷的脚本）。
- **为什么容易踩坑**：直觉上人们会按"IV 在前 16 字节、AES-CBC"处理，但这里模式是 ECB，IV 是障眼法；且 `PaddingMode.Zeros` 不像 PKCS7 有自己的长度标记，解密端只能靠"裁掉尾部 0x00"恢复原始明文。两个细节任一处理错都会得到"解密成功但解压失败"。
- **为什么成立**：AES-ECB 是确定性分组加密，密钥与密文都在脚本里，离线可完全复现；零填充的歧义只是数据尾部的整形问题，裁剪零字节对 gzip 流不影响（gzip 自身有结束标记）。

## 触发条件

- 拿到 HTA/VBS/JS 外层加载器样本，且能从字符数组/拼接逻辑还原出 PowerShell 命令（或直接字符串搜索 `AesManaged`/`FromBase64String`/`GzipStream`）。
- PowerShell 脚本内含 Base64 密文与 Base64 密钥，使用 `AesManaged` 且 `Mode=ECB`、`Padding=Zeros`。
- 解密逻辑跳过密文前 16 字节（把"IV"当固定偏移）。

## 利用步骤

1. 静态还原外层：把 VBScript 的数组减常数逻辑改写成打印脚本运行，或手工计算，得到隐藏 PowerShell 命令与内嵌字符串（`$osJBgA`、`$HwzgNInv`）。
2. 提取两个 Base64 串：密文与密钥；`base64.b64decode` 密钥得到 32 字节 ASCII 密钥。
3. 计算密文 = `b64decode($osJBgA)`，取 `密文[16:]`；用 AES-256-ECB 解密（无 IV，或其值为前 16 字节但被忽略）。
4. 把解密结果转十六进制，删除末尾连续 `00`（可能多组），保存为 `.gz`。
5. `gzip` 解压，UTF8 解码得到下一阶段 PowerShell 脚本；继续分析其行为（本案为 CMSTP `RunPreSetupCommandsSection`、`Add-MpPreference -ExclusionPath`、`ConsentPromptBehaviorAdmin=0`、下载执行 `%AppData%\file.exe`）。
6. 记录 IOC（本案 SHA-256 `f0d9ef8b...b1387`、URL `http://24.144.70.95/file.exe`）。

## PoC

```python
import base64, gzip
from Crypto.Cipher import AES

osJBgA   = "<Base64 密文>"                       # 脚本中的 $osJBgA
HwzgNInv = "ZHN1ZlVJU2ROWGhGaFlOWFdqRGxDbU5ubk9wT0NTb3Y="  # Base64 密钥
key = base64.b64decode(HwzgNInv)                 # b'dsufUISdNXhFhYNXWjDlCmNnnOpOCSov' (32B)
ct  = base64.b64decode(osJBgA)

plain = AES.new(key, AES.MODE_ECB).decrypt(ct[16:])   # 跳过前 16 字节，ECB 无 IV
plain = plain.rstrip(b"\x00")                          # 删除 Zeros 填充的尾部 00
print(gzip.decompress(plain).decode("utf-8", "ignore")) # 下一阶段 PowerShell
```

```powershell
# 原始解密逻辑（摘自脚本，供对照）：
# $MqUCGZc.Mode = [System.Security.Cryptography.CipherMode]::ECB
# $MqUCGZc.Padding = [System.Security.Cryptography.PaddingMode]::Zeros
# $MqUCGZc.Key = [Convert]::FromBase64String($HwzgNInv)
# $eAhuXfFsB = $smgfVzvzt.TransformFinalBlock($OSffI, 16, $OSffI.Length - 16)
# GzipStream 解压 $eAhuXfFsB
```

## 变体与关联

- 参数变体：同一模板常见 AES-CBC + PKCS7（无尾部裁剪问题）或 AES-CBC + Zeros（同样需要裁零）；密钥可能是明文字符串直接作 Key、也可能 Base64/十六进制编码后再解码，需按 `Key =` 赋值还原。
- 载荷变体：解密结果可能是 gzip、也可能是 PE/反射加载器（`Assembly.Load`）；先看魔数（`1F 8B` gzip、`4D 5A` PE）。
- 关联：AES-CBC + GZIP 的批处理/PowerShell 加载器见 [[pentest-c2-scrubcrypt-batch-aes-gzip-assembly-load]] 与 [[pentest-c2-registry-aes-gzip-scheduled-task-reflective-load]]；EncodedCommand→Base64+Gzip 分层的分析见 [[code-analysis-reverse-obfuscation-powershell-encodedcommand-gzip-xor35-shellcode]]；CMS 样本字符串多层解码见 [[code-analysis-reverse-obfuscation-grandoreiro-string-decryption-triple-base64-diff-xor-aes]]。
- 关联行为：解密出的脚本用 `cmstp.exe /au` + INF `RunPreSetupCommandsSection` 提权（机制见 [[pentest-privilege-escalation-cmstp-inf-auto-elevate-uac-bypass]]），并 `Add-MpPreference -ExclusionPath $env:AppData`、`ConsentPromptBehaviorAdmin=0` 削弱 Defender/UAC，再下载执行 `file.exe`。
- 局限：本案下载 URL 已失效，未取到最终 payload；ECB 密钥与密文取自脚本，若样本被二次变异需重新提取。

## 检测与防御

- 检测（分析侧）：脚本出现 `AesManaged`、`CipherMode]::ECB`、`PaddingMode]::Zeros`、`FromBase64String`、`GzipStream`、`Out-File` 组合即高度可疑；HTA 内 `Wscript.Shell` + 隐藏窗口 PowerShell 也应告警。
- 防御（防守侧）：启用 AMSI/脚本块日志/PowerShell 受限语言模式，拦截 mshta/HTA 与隐藏窗口 PowerShell；监控 `cmstp.exe /au`、临时 INF、`Add-MpPreference` 排除路径与 `ConsentPromptBehaviorAdmin` 修改；对下载的可执行文件做落地扫描与威胁情报比对。
