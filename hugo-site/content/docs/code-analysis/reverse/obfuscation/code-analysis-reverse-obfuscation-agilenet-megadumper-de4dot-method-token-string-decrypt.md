---
id: code-analysis-reverse-obfuscation-agilenet-megadumper-de4dot-method-token-string-decrypt
title: Agile.Net 混淆 .NET 样本（Agent Tesla）字符串解密：运行后 MegaDumper 内存转储去壳，de4dot -p <解密方法 token>（0x06000001）还原 H.G() 加密字符串
type: scenario
domain: code-analysis
path: code-analysis/reverse/obfuscation
technique: agilenet-megadumper-memory-dump-de4dot-p-method-token-string-decrypt
tags:
- reverse
- dotnet
- obfuscation
- agilenet
- de4dot
- megadumper
- dnspy
- string-decrypt
- agenttesla
- memory-dump
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1415
  verified_at: '2026-12-20T09:06:29+08:00'
  notes: 按原文正文核对（原文图片为外链未落地）：dnSpy 见 <Module> cctor 大数组解码重构 xs.dll、P.M() 跳转；运行后 MegaDumper 内存转储；H.G() 加密字符串；de4dot -p 0x06000001 指定解密方法 token（自动识别 Agile.Net 失败）、输出看似失败但字符串已还原；Agent Tesla 25+ 应用凭据、_P.Exfil webpanel/smtp/ftp、HTTP POST、3DES+MD5 密钥均与原文一致。原文未给完整命令行，卡内已注明。
url: /docs/code-analysis/reverse/obfuscation/code-analysis-reverse-obfuscation-agilenet-megadumper-de4dot-method-token-string-decrypt/
draft: false
kb_aliases:
- Agile.Net 混淆
- Agile .NET deobfuscation
- de4dot -p
- de4dot 方法 token
- 100663297
- MegaDumper dump .NET
- H.G() 字符串加密
- Agent Tesla 去混淆
- .NET 内存转储去壳
---

## 一句话结论

对 Agile.Net 混淆的 .NET 窃密样本（Agent Tesla 的 scvhost.exe/xyz.123）：dnSpy 可见 `<Module>` 的 cctor 把大数组解码重构出 xs.dll 等代码并从入口跳到 `P.M()`、所有字符串由 `H.G()` 加密；由于没有自定义混淆，直接在隔离环境运行样本后用 MegaDumper 对进程做 .NET 内存转储得到可读程序集，再用 `de4dot -p 0x06000001`（`-p` 显式给出运行时字符串解密方法的 MethodDef token；de4dot 自动识别 Agile.Net 失败时需这样传）一次性替换全部加密字符串，恢复 Agent Tesla 的窃密与 HTTP POST（3DES/MD5 密钥）外带逻辑。

## 原理

- **样本与混淆识别**：xyz.123（落地名 scvhost.exe）是 PE32 .NET 程序集；dnSpy 打开见入口逻辑来自 `<Module>` 的类构造函数 cctor：把一个大数组加载到内存并解码，cctor 其余部分从数组重构 `xs.dll` 等代码，在入口点继续其它例程，最后通过调用 `P.M()` 方法跳转进 xs.dll。dnSpy 中出现 Agile.Net 混淆器的知名特征（混淆后的类型/方法名），可据此判定是 Agile.Net。
- **字符串加密**：该版本用 `H.G()` 方法在运行时解密字符串；即使绕过入口拿到/转储了程序集，dnSpy 里看到的仍是密文字符串，需要找解密方法还原。
- **为什么先 dump**：样本入口 cctor 把数组解码成 xs.dll 等再动态装入，直接静态看入口壳较费劲；文章做法是（因无自定义混淆）直接运行样本、等待一段时间，再用 MegaDumper（直接从内存转储 .NET 可执行文件的工具）把进程内已解包的 .NET 程序集 dump 出来；dump 后的代码结构清晰得多，但字符串仍被 H.G() 加密。
- **de4dot 的 token 指定**：de4dot 进行字符串解密时需知道“用于在运行时解密字符串的方法”。把该方法的 MethodDef token（本例 `0x06000001`）通过 `-p` 选项交给 de4dot；due to Auto-detection: de4dot 自动检测 Agile .NET 混淆器会失败，所以必须用 `-p` 手工指定。执行后尽管输出看似失败，实际上所有混淆字符串都被替换/恢复。
- **恢复后看到的 Agent Tesla 行为**：带 25+ 应用密码窃取（Chrome、Firefox、IE、Opera、Outlook、Thunderbird、FileZilla、WinSCP 等）、键盘记录、剪贴板窃取、截屏、摄像头；外带例程有 SMTP/FTP/HTTP 三种，按配置 `_P.Exfil` 变量硬编码选择（`"webpanel"`/`"smtp"`/`"ftp"`），本版本只用 HTTP POST 把数据拼接成字符串发送，发送前用 3DES 加密，密钥由 `_P.Y("0295A...1618C")` 生成字符串的 MD5 哈希。

## 触发条件

- 样本是 Agile.Net 混淆的 .NET PE（如 Agent Tesla 变体），可在隔离 Windows 虚拟机（有 .NET 运行时）中运行。
- 分析环境有 dnSpy（反编译）、MegaDumper（.NET 内存 dump）、de4dot（去混淆）；能定位字符串解密方法及其 MethodDef token。
- 混淆器未做额外自定义保护（原文明确“由于没有自定义混淆”），运行后内存中已是可读程序集形态。

## 利用步骤

1. `file xyz123.exe` 确认 PE32 .NET 程序集；dnSpy 打开，看到入口由 `<Module>` cctor 执行：载入大数组→解码→重构 xs.dll 等→入口继续→`P.M()` 跳进 xs.dll；类型/方法名呈 Agile.Net 混淆特征。
2. 在隔离环境运行样本，等待其解包/加载完成。
3. 用 MegaDumper 对其进程做 .NET dump（进程列表选中 → .NET dump），得到转储程序集。
4. dnSpy 打开转储文件：代码结构可读，但字符串仍被 `H.G()` 加密。
5. 定位字符串解密方法的 MethodDef token（本例 `0x06000001`；可在 dnSpy 的方法属性/元数据中查看）。
6. 执行 `de4dot <dump文件> -p 0x06000001`；即使终端看似报错/失败，也检查输出文件——所有混淆字符串应已还原（`-cleaned` 文件）。
7. 用 dnSpy 打开清理后的程序集：可读到 Agent Tesla 的窃密/外带逻辑（应用列表、`_P.Exfil` 分支、HTTP POST 拼接、3DES+MD5 密钥、SMTP/FTP 例程等）。

## PoC

```text
xyz123.exe: PE32 executable (GUI) Intel 80386 Mono/.Net assembly
$ file xyz123.exe xyz123.exe

dnSpy:
  入口 -> <Module>..cctor
    载入大数组到内存并解码
    从数组重构 xs.dll 和其他代码
    入口点在其它例程处继续执行
    最后调用 P.M() 方法跳转进 xs.dll
  类型/方法名（如 <Module>.ҭъЩӂӬҀУ...()、P.M()、H.G()）显示 Agile.Net 混淆特征

运行样本（隔离环境，等一段时间）-> MegaDumper .NET dump -> 转储程序集
dnSpy 打开转储：字符串仍被 H.G() 加密

de4dot <dump文件> -p 0x06000001        # -p = 传给运行时字符串解密方法的 MethodDef token
# de4dot 自动检测 Agile .NET 混淆器失败；-p 指定后尽管输出看似失败，字符串已全部替换

dnSpy 重新打开 -> Agent Tesla 源码可见
```

外带选择逻辑（去混淆后原文摘录）：

```csharp
if (Operators.CompareString(_P.Exfil, "webpanel", false) == 0)
    ...
else if (Operators.CompareString(_P.Exfil, "smtp", false) == 0)
    ...
else if (Operators.CompareString(_P.Exfil, "ftp", false) == 0)
    ...
```

说明：原文只以截图给出 dnSpy/de4dot 输出与字符串，未给出完整命令行全文；`-p 0x06000001` 依据原文“通过 `-p` 选项移交令牌（本例 0x06000001）”复述。

## 变体与关联

- [[code-analysis-reverse-obfuscation-xorstringsnet-automated-decrypt]]：同为 de4dot token 驱动字符串解密，但对象是 XorStringsNET 自定义记录式 XOR 字符串（`--strtyp delegate --strtok`），算法与样本不同。
- [[code-analysis-reverse-obfuscation-obfuscar-dnlib-string-auto-decrypt]]：Obfuscar + dnlib 自动解密，另一混淆器；本卡是 Agile.Net + de4dot `-p` 方法 token。
- [[code-analysis-reverse-windows-dotnet-multistage-resource-assembly-load-dump]]：多阶段 .NET 资源加载/Assembly.Load 的模块 dump；本卡是 cctor 大数组解码 + xs.dll 加载 + MegaDumper 转储 + 字符串解密。
- [[defense-forensics-asyncrat-memory-config-extract]]：同样用 MegaDumper dump .NET 进程（AsyncRAT 配置提取）；用途不同（配置定位 vs 字符串去混淆）。
- [[defense-detection-agenttesla-web-panel-stealer-behavior-ioc]]、[[defense-forensics-agenttesla-dotnet-smtp-credential-resource-decrypt]]、[[code-analysis-reverse-unpacking-agenttesla-stage-dll-xor-subtract-archive]]：Agent Tesla 的检测/IOC、凭据资源解密与阶段 DLL 还原。
- 变体：若 de4dot 自动识别/默认解密失败，可尝试不同 `-p`/`--strtok` 写法或手动调用解密方法；若存在反调试/运行检测，则不一定能靠直接运行 dump，需先绕过。

## 检测与防御

- 分析侧：.NET 样本先看 cctor/模块初始化器是否载入大数组解码、是否反射加载资源程序集；出现 Agile.Net 混淆特征时按本卡运行 + MegaDumper 转储 + de4dot `-p` 还原，避免只靠静态入口壳耗时。
- 检测侧（防守）：.NET 窃密木马样本常带字符串加密（Agile.Net/.NET Reactor 等）；监控可疑进程的内存 dump 痕迹或 MegaDumper/Process Hacker 使用；通过进程行为（浏览器凭据文件读取、截屏、剪贴板、键盘钩子、HTTP POST）与网络侧外连识别 Agent Tesla 类载荷。
- 防御：不在非隔离环境运行未知样本；补丁与 EDR 行为监控；对邮件/下载文件的 .NET 样本做沙箱分析。
