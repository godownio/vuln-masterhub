---
id: code-analysis-reverse-windows-chainshot-staged-dropper-firststage-secondstage-kernel-shellcode
title: CHAINSHOT 多阶段投递链：Flash shellcode 在内存加载内嵌 FirstStageDropper.dll 并调导出 __xjwz97 → 线程注入 x64 资源 SecondStageDropper.dll → 内核 shellcode 含 Blackbone/TitanHide 代码 → HTTPS 按项目名 MD5 目录取 final payload
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: chainshot-firststage-secondstage-kernel-shellcode-staged-dropper-chain
tags:
- malware-analysis
- chainshot
- cve-2018-5002
- dropper
- staged-payload
- firststage
- secondstage
- kernel-shellcode
- blackbone
- titanhide
- ssdt
- thread-injection
- https
- windows
cve:
- CVE-2018-5002
affected_versions: Adobe Flash Player <= 29.0.0.171（原文：影响 Adobe Flash Player 29.0.0.171 及所有之前的版本）
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:04:22+08:00'
  notes: 已对照原文与图8/图9/图10/图11核对：FirstStage/SecondStage 结构、AV 进程名单、3 个 C2 域名（已去活 [.] 标注）与 sample 差异表一致；攻击者服务器回连行为原文为猜测，未验证
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-chainshot-staged-dropper-firststage-secondstage-kernel-shellcode/
draft: false
kb_aliases:
- FirstStageDropper.dll
- SecondStageDropper.dll
- __xjwz97
- CHAINSHOT 多阶段
- 内核模式 shellcode 资源
- Blackbone FindOrMapModule BBQueueUserApc
- TitanHide SSDT 查询
- 项目名 MD5 final payload 目录
- 线程注入 SecondStageDropper
---

## 一句话结论

解密后的 shellcode payload 在内存中加载内嵌的 `FirstStageDropper.dll` 并调用其导出函数 `__xjwz97`；该 DLL 的两个资源分别是 x64 的 `SecondStageDropper.dll` 与内核模式 shellcode——`FirstStageDropper.dll` 用线程注入把 SecondStageDropper 注入另一进程执行（x64 shellcode 似有内核模式注入选项），内核 shellcode 复用 Blackbone 的内存操作函数与 TitanHide 的 SSDT 查询代码，最终的 `SecondStageDropper.dll` 是 final payload 下载器，经 HTTPS 到固定域名、按“项目名 MD5”的目录取 final payload。

## 原理

- **第一段**：漏洞利用取得 RWE 后执行 shellcode payload；shellcode 把内部嵌入的 `FirstStageDropper.dll` 加载到内存，调用输出函数 `__xjwz97` 运行。
- **资源**：`FirstStageDropper.dll` 含 2 个资源——x64 DLL `SecondStageDropper.dll` 和 kernel 模式 shellcode。
- **注入**：`FirstStageDropper.dll` 负责把 `SecondStageDropper.dll` 注入到另一个进程中并执行；原文样本为**用户模式线程注入**，并称 x64 shellcode 好像有内核模式注入的选项。
- **内核 shellcode 的代码来源**：含开源库 Blackbone 的一部分（原文列出的函数：`FindOrMapModule`、`BBQueueUserApc`、`BBCallRoutine`、`BBExecuteInNewThread`），还有 TitanHide 中的代码（用于查询 Windows 7 和 10 的 SSDT）。
- **回传与命令**：`FirstStageDropper.dll` 收集并发送加密的用户系统与进程信息数据及唯一的硬编码 ID 到攻击者服务器；URL 含 `/home/` 与 `/log/` 目录；加密算法为 Rijndael。分析时攻击者服务器未响应，猜测会回发命令来执行 `SecondStageDropper.dll`；VM 重放中成功收到命令并执行 SecondStageDropper（同一抓包中可见 `9-0-0`/`9-0-1` 的 `/stab/` 信标）。
- **SecondStageDropper**：final payload 的下载器，收集受害者系统信息回传；若发现 AV 进程就跳过执行（AV 名单见关联卡）；通过 HTTPS 与下列域名通信并获取 final payload：

  ```text
  contact.planturidea[.]net
  dl.nmcyclingexperience[.]com
  tools.conductorstech[.]com
  ```

- **样本差异**：所有样本 final payload 域名相同；shellcode payload、`FirstStageDropper.dll` 和 kernel shellcode 都相同，但 `SecondStageDropper.dll` 含因受害者而异的字符串；final payload 目录是项目名（project name）的 MD5。原文表 3 的两样本差异：User-agent（一个为 `Windows NT 6.4; WOW64 ... Chrome/36.0.1985.143 ... Edge/12.0`，另一个 `Windows NT 6.3; Win64; x64; rv:10.0 ... Firefox/10.0`）；查询的 final payload 目录（`/0<token>`、`/1<token>`，两样本 token 不同）；网络通信中使用的唯一字符串（两样本各为一个 GUID 形态的值）。
- **服务端重放要点**（原文动态分析做法）：用 XAMPP 本地 Apache、把攻击使用域名解析为 localhost、目录结构镜像攻击者服务器、HTTP header 设为 PCAP 的响应；**所有请求文件都是 gzip 编码的，否则攻击链无效**。

## 触发条件

- Flash 漏洞利用成功并把 shellcode payload 置为可执行（RWE）后进入本链。
- 主机能访问攻击者服务器（HTTP 用于首段 `/home/`、`/log/`、`/stab/`；后续 HTTPS 取 final payload）；首段服务端需要按 gzip 响应才能走完链。
- `SecondStageDropper.dll` 执行前会检查 AV 进程（命中即跳过）。

## 利用步骤

1. 从解密后的 shellcode payload 入手（zlib 解压），确认其内存加载内嵌 PE 并调 `__xjwz97`。
2. 从 `FirstStageDropper.dll` 抽资源：x64 `SecondStageDropper.dll` 与内核 shellcode。
3. 观察 FirstStageDropper 回传：Rijndael 加密的系统/进程信息 + 硬编码 ID → `/home/`、`/log/`；服务端会回命令以执行 `SecondStageDropper.dll`。
4. 线程注入 SecondStageDropper 到另一进程（x64 内核 shellcode 另有内核注入选项）。
5. SecondStageDropper 回传系统信息并按 final payload 目录（项目名 MD5）经 HTTPS 从 3 个域名下载 final payload；命中 AV 进程则跳过。
6. 内核 shellcode：用 Blackbone 的 `FindOrMapModule`/`BBQueueUserApc`/`BBCallRoutine`/`BBExecuteInNewThread` 做内存模块/APC 操作，用 TitanHide 代码查 Win7/Win10 SSDT。

## PoC

无 PoC（原文未给出可直接执行的 PoC 代码；其动态分析用重建的 PHP 服务端进行）。

## 变体与关联

- [[code-analysis-reverse-windows-chainshot-flash-downloader-rsa512-aes-cbc-iv-zlib-decrypt]]：该 shellcode payload 的 RSA/AES/zlib 解密路线。
- [[binary-pwn-browser-flash-exploit-shellcode-template-ntdll-midcall-ntprotectvirtualmemory]]：shellcode 执行前的模板与 NtProtectVirtualMemory 置 RWE。
- [[code-analysis-reverse-anti-debug-chainshot-emet-av-module-process-skip]]：FirstStageDropper/SecondStageDropper 的 EMET/Kaspersky/Bitdefender 模块探测与 AV 进程名单跳过。
- [[pentest-c2-chainshot-fake-png-stab-status-beacon-digit-code]]：`/stab/` 假 PNG 状态信标与 `9-` 开头的 FirstStageDropper 消息。
- [[pentest-c2-classic-remote-thread-dll-injection]]：经典远程线程 DLL 注入的通用手法。
- 变体：final payload 目录 = 项目名 MD5（原文样本为 `/0<token>`、`/1<token>`）；SecondStageDropper 的 UA/唯一字符串随样本变化。

## 检测与防御

- 文件/内存特征：`FirstStageDropper.dll` 资源中的 x64 `SecondStageDropper.dll` 与内核 shellcode；Blackbone 函数名（`FindOrMapModule`、`BBQueueUserApc`、`BBCallRoutine`、`BBExecuteInNewThread`）与 TitanHide SSDT 代码字符串；`__xjwz97` 导出名。
- 网络：HTTPS 到 `contact.planturidea[.]net`、`dl.nmcyclingexperience[.]com`、`tools.conductorstech[.]com`；HTTP 的 `/home/`、`/log/`、`/stab/` 路径与 Rijndael 密文 POST；按 MD5 形态目录（`/0<hex>`、`/1<hex>`）的 GET。
- 主机：可疑进程的远程线程创建后加载 `SecondStageDropper.dll`；内核 shellcode/驱动查询 SSDT；Flash 进程的 RWE 内存与 NOP sled。
- 防御：封禁 IOC 域名并阻断 HTTP/HTTPS 外联；修补或禁用 Flash（CVE-2018-5002 影响 29.0.0.171 及更早版本）；邮件/文档网关拦截带 Shockwave Flash ActiveX 的 Office 附件；启用 EDR 对跨进程线程注入与内核回调的监控。
