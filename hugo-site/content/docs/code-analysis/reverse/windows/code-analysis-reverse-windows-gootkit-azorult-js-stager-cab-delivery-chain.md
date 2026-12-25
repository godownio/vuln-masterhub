---
id: code-analysis-reverse-windows-gootkit-azorult-js-stager-cab-delivery-chain
title: Gootkit 与 AZORult 关联投递链：伪造 Express Courier 邮件 ZIP 内混淆 JS stager → 下载 base64 CAB（TVNDRg/MSCF）→ RuntimeBroker5.exe → hairpd.com 下发 AZORult 与 Gootkit 植入
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: gootkit-azorult-js-stager-cab-runtimebroker-delivery-chain
tags:
- windows
- malware-analysis
- gootkit
- azorult
- javascript
- dropper
- cab
- stager
- reverse
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1356
  verified_at: '2026-12-17T10:56:41+08:00'
  notes: 已对照原文与 16 张图核对：Express Courier 钓鱼 ZIP 内混淆 JS、googodsgld.com/driverconnectsearch.info（图4 DNS→192.3.179.203+TLS）、MSXML2.DOMDocument bin.base64 + ADODB.Stream 落盘 %APPDATA%\Local\Temp\（图5）、TVNDRg→MSCF、CAB 内 PE32、hairpd.com GET /stat/sputik.exe（图10 MZ…）、POST /azs/index.php 与 Unit42 对照（图9）、Temp 子目录写入 nss3.dll/mozglue.dll（图8）、UuidCreateSequential 反虚拟机（图12）、Gootkit NodeJS 模块与泄露源码比对（图15/16 证书私钥更换）及 IoC/Yara 均与原文一致；本次核对已修正 sputik/AZORult 归属表述；无 CVE/版本。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-gootkit-azorult-js-stager-cab-delivery-chain/
draft: false
kb_aliases:
- Gootkit 投递链
- AZORult 与 Gootkit 关联
- TVNDRg MSCF CAB
- RuntimeBroker5.exe
- 混淆 JS stager dropper
- Brushaloader 类似 JS dropper
- hairpd.com sputik.exe stella.exe
---

## 一句话结论

针对意大利组织的钓鱼攻击以伪造 Express Courier 通知的邮件附件开始：ZIP 内是混淆过的 JavaScript stager，先联系 `googodsgld[.]com`、`driverconnectsearch[.]info`，取回 executable JavaScript 代码块中编码的 Cabinet 压缩包（base64 字符串以 `TVNDRg` 开头，解码即 `MSCF` 头），用 `MSXML2.DOMDocument` 的 `bin.base64` 解码、`ADODB.Stream` 写入 `%APPDATA%\Local\Temp\`，释放 PE32 `RuntimeBroker5.exe`；该 dropper 与 AZORult C2 `ssl.admin.itybuy.it` 通信并取回窃密配置，同时从 `hairpd[.]com` 下载 `stella.exe`/`sputik.exe`——原文称 hairpd 下发的 PE32（`sputik.exe`）为 AZORult 样本，而绕过其反虚拟机检测后暴露出 Gootkit 植入（PE 内嵌 NodeJS 模块），由此揭示 AZORult 实例与 Gootkit 木马的隐藏关联。

## 原理

- **初始投递**：邮件附件为包含隐秘 JavaScript 代码的压缩存档，在攻击初始阶段用于绕过防病毒检测。
- **JS stager / dropper**：模糊化的 JavaScript，代码中可见 `MSXML2.XMLHTTP` 与两个地址 `https://googodsgld[.]com/`、`https://driverconnectsearch[.]info/`；它与这两个服务器通信，能下载并执行攻击者想要的各种可执行代码。原文指出这种模式和代码简单性类似 Brushaloader（VBScript 编写的 dropper/stager，以类似方式与远程基础设施联系），推测恶意软件作者模仿了 Brushaloader 的机制。
- **CAB 载荷的获取与落盘**：与 `googodsgld.com` 首次联系后，脚本与另一个目标通信，从 `driverconnectsearch.info` 返回的可执行 JavaScript 代码块中取回编码的 Cabinet 压缩包信息（图4 抓包：DNS 解析 driverconnectsearch.info → 192.3.179.203，随后 TLS 连接）。解码后用 `MSXML2.DOMDocument`（`dataType="bin.base64"`，读 `nodeTypedValue`）还原二进制，`ADODB.Stream`（adTypeBinary）`SaveToFile` 写入 `%APPDATA%\Local\Temp\`。
- **载荷识别**：编码字符串首字符 `TVNDRg` base64 解码后即 `MSCF`——Microsoft Cabinet 压缩文件格式标准头。
- **CAB 内的 PE**：`.CAB` 存档只是 PE32 可执行文件的“外壳”；执行 `RuntimeBroker5.exe` 后其行为像另一个 dropper：从远程服务器 `hairpd[.]com` 下载另外两个组件（`stella.exe`、`sputik.exe`，图10 为 `GET /stat/sputik.exe`，响应 `MZ...This program cannot be run in DOS mode.`）。
- **与 AZORult 的联系**：`RuntimeBroker5.exe` 同时与 AZORult C2 `ssl.admin.itybuy.it` 建立通信（图9：`POST /azs/index.php` HTTP/1.1，UA 为 `Mozilla/4.0 (compatible; MSIE 6.0b; Windows NT 5.1)`，与 PaloAlto Unit42 的 AZORult 样本对照）；`%APPDATA%\Local\Temp\` 下写入的文件（`nss3.dll`、`mozglue.dll` 等 Firefox NSS 库到 Temp 子目录，图8）与 Unit42 描述的 AZORult 行为匹配。C2 返回的配置大量引用浏览器 Cookie 与 CryptoWallets，确认 `RuntimeBroker5.exe` 是 AZORult 的变化版本。
- **Gootkit**：AZORult 样本从 `hairpd[.]com` 下载的 PE32（`sputik.exe`）用 `UuidCreateSequential` 检测虚拟机 MAC 地址等规避技术（可被网卡欺骗绕过）；绕过逃逸后可见 Gootkit 的植入操作——PE 内嵌基于 NodeJS 编写的多个模块（详见关联卡）。

## 触发条件

- 受害者收到伪造快递/Express Courier 通知的钓鱼邮件，打开 ZIP 附件。
- Windows 主机可执行 WScript/ActiveX（`MSXML2.XMLHTTP`、`MSXML2.DOMDocument`、`ADODB.Stream`）并能访问外网。
- 攻击者基础设施域名/服务器可用。

## 利用步骤

样本执行链（分析视角）：

1. 钓鱼邮件 ZIP 附件 → 混淆 JS stager（`MSXML2.XMLHTTP`）→ 访问 `googodsgld[.]com`、`driverconnectsearch[.]info`。
2. 取回 base64 编码的 CAB（`TVNDRg...` → `MSCF`）→ `MSXML2.DOMDocument` bin.base64 解码 → `ADODB.Stream` 写 `%APPDATA%\Local\Temp\`。
3. 解出并执行 PE32 `RuntimeBroker5.exe`（AZORult 变种 dropper）→ 访问 AZORult C2 `ssl.admin.itybuy.it`（`POST /azs/index.php`）取回配置，并向 `hairpd[.]com` 下载 `stella.exe`、`sputik.exe`。
4. `sputik.exe`（PE32）做 `UuidCreateSequential` 反虚拟机检测；绕过其逃逸技术后可见 Gootkit 植入——其内嵌 NodeJS 模块对应 Gootkit 植入（与 GitHub 上泄露的 Gootkit 源码高度相似，私钥与证书已被替换）。
5. 按 IoC 与 Yara 规则做检测与清除。

## PoC

无独立 PoC（样本分析报告）。原文 IoC 与 Yara 摘要：

```text
DropURL: hairpd[.]com/stat/stella.exe, hairpd[.]com/stat/sputik.exe
         googodsgld[.]com, driverconnectsearch.info, host.colocrossing.com, ivanzakharov91[.]example[.]com
IP: 185.154.21[.]208, 192.3.179[.]203
组件: RuntimeBroker5.exe 2274174ed24425f41362aa207168b491e6fb55cab208116070f91c049946097a
      stella.exe 6f51bf05c9fa30f3c7b6b581d4bbf0194d1725120b242972ca95c6ecc7eb79bc
      sputik.exe a75b318eb2ae6678fd15f252d6b33919203262eb59e08ac32928f8bad54ca612
C2 (AZORult): ssl[.]admin[.]itybuy[.]it
C2 (Gootkit): avant-garde[.]host, kinzhal[.]online
JS hash: 12791e14ba82d36d434e7c7c0b81c7975ce802a430724f134b7e0cce5a7bb185
```

```yara
rule Gootkit_11_02_2019{ meta: description="Yara Rule for Gootkit" ... strings: $a={4D 5A} $b1={2D EE 9D 00 04 29 76 EC 00 00 F9} $c1={E6 C5 1F 2A 04 5A C8} $d1="LoadCursorW" $b2={75 0E E8 84 8D FF FF 83 CF FF C7} $c2={B9 C7 25 E7 00 5A 00 00 BA} $d2="GetCurrentPosition" condition: $a and (($b1 and $c1 and $d1) or ($b2 and $c2 and $d2)) }
rule Azorult_11_02_2019{ meta: description="Yara Rule for Azorult" ... strings: $a="MZ" $b={44 00 02 00 00 00 6A 04 58 6B C0 00 8B 0D} $c={00 00 8B 45 0C 8B 55 F8 39 50 0C 74 10 68} $d={41 00 FF D6 8B D8 89 5D D4 85 DB 74 74 FF 35} condition: all of them }
```

## 变体与关联

- 变体：JS stager 同源手法见 Brushaloader（VBScript）；解码落盘使用 `MSXML2.DOMDocument` + `ADODB.Stream` 是经典 WScript dropper 组合。
- 关联：[[code-analysis-reverse-windows-azorult-stealer-config-target-list]]（C2 下发的 AZORult 窃密配置清单）、[[code-analysis-reverse-windows-gootkit-nodejs-implant-modules-leaked-source]]（Gootkit 的 NodeJS 植入模块与泄露源码比对）。
- 边界：无外网/域名被封、邮件网关拦截附件、WScript/ActiveX 被禁时该链不成立。

## 检测与防御

- 检测：DNS/HTTP 命中上述域名与 IP；WScript 进程调用 `MSXML2.XMLHTTP`/`MSXML2.DOMDocument`/`ADODB.Stream` 写可执行文件到 Temp；`%APPDATA%\Local\Temp\` 出现随机名子目录写入 `nss3.dll`/`mozglue.dll` 等 NSS 库；`RuntimeBroker5.exe`、`sputik.exe`、`stella.exe` 等文件名（可改，需结合 hash）；Yara 规则（见 PoC）。
- 防御：邮件网关拦截压缩包内 JS 附件；禁用 WScript/ActiveX；终端 AV/EDR 与 Yara 扫描；封锁 IoC 域名/IP 与 C2。
