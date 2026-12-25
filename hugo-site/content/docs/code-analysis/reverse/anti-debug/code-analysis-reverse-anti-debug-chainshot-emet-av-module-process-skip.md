---
id: code-analysis-reverse-anti-debug-chainshot-emet-av-module-process-skip
title: CHAINSHOT 各阶段的安全产品探测：按加载模块名找 emet.dll/emet64.dll、klsihk.dll、avcuf32.dll/avcuf64.dll，SecondStageDropper 命中 AV 进程名单即跳过执行
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: emet-av-module-name-scan-av-process-lookup-skip-execution
tags:
- anti-analysis
- emet
- av-detection
- module-enumeration
- process-enumeration
- malware-analysis
- cve-2018-5002
- chainshot
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1433
  verified_at: '2026-12-20T17:04:28+08:00'
  notes: 已对照原文与图8/图9/图10（AV 进程名单表）核对：emet.dll/emet64.dll、klsihk.dll、avcuf32/64.dll 模块探测与进程名名单（含 secccenter.exe 拼写错误注记）均一致；原文未展开绕过代码细节
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-chainshot-emet-av-module-process-skip/
draft: false
kb_aliases:
- EMET 模块探测
- emet.dll emet64.dll 检测
- klsihk.dll avcuf32.dll 检测
- AV 进程名单跳过
- SecondStageDropper AV 进程检查
- CHAINSHOT 反分析
- 安全产品进程黑名单
---

## 一句话结论

CHAINSHOT 的多个阶段用“环境有安全产品就不干活”的门控：shellcode payload（与 PE 阶段共用同一套框架代码）扫描已加载模块是否含 `emet.dll`/`emet64.dll` 以识别并绕过 EMET，`FirstStageDropper.dll` 另搜 `klsihk.dll`（Kaspersky）与 `avcuf32.dll`/`avcuf64.dll`（Bitdefender），而 `SecondStageDropper.dll` 在枚举进程时若命中一张 AV 进程名单（Adaware、Malwarebytes、Bitdefender、Symantec/Norton、Kaspersky、Sophos/HitmanPro 及 `abcde.exe`）就直接跳过执行。

## 原理

- **按模块名探测**（原文）：
  - EMET 绕过：搜索加载模块里的 `emet.dll` 和 `emet64.dll`（shellcode payload 只含搜索和绕过 EMET 的代码）。
  - Kaspersky 绕过：搜索 `klsihk.dll`。
  - Bitdefender 绕过：搜索 `avcuf32.dll` 和 `avcuf64.dll`。
- **按进程名跳过**：`SecondStageDropper.dll` 是 final payload 下载器，会收集受害者系统信息回传；原文称“如果发现下面的进程，就跳过执行”。进程名与对应的安全产品（原文表 2）：
  - Adaware：`adawareservice.exe`、`adawareservicetray.exe`
  - Malwarebytes：`mbam.exe`
  - Bitdefender：`bdagent.exe`、`bdwtxag.exe`、`secccenter.exe`（原文注：拼写错误，应为 `seccenter.exe`）、`vsserv.exe`、`updatesrv.exe`、`odscanui.exe`、`odsw.exe`
  - Symantec / Norton：`efainst.exe`、`elaminst.exe`、`instca.exe`、`mcui32.exe`、`navw32.exe`、`ncolow.exe`、`nsbu.exe`、`srtsp_ca.exe`、`symdgnhc.exe`、`symerr.exe`、`tuih.exe`、`wfpunins.exe`、`wscstub.exe`
  - Kaspersky：`avp.exe`
  - Sophos / HitmanPro：`HitmanPro.exe`
  - 原文列为 `?`（未知归属）：`abcde.exe`
- **共用框架**：shellcode payload 与 PE 文件里部分代码相同（同一框架），例如相同的异常处理代码和相同的扫描/绕过 EMET 的代码——所以模块探测逻辑在多阶段复用。
- **为什么这么做**：EMET 会在进程内加载 `emet.dll` 并加固/拦截利用行为，先探测再绕过可提高利用成功率；检测到 AV 进程就跳过可避免在分析机/安全人员机器上暴露 final payload。

## 触发条件

- 受害主机在 Flash 漏洞利用/各阶段执行时，进程内加载了对应安全产品模块（EMET 的 `emet.dll`/`emet64.dll`；Kaspersky 的 `klsihk.dll`；Bitdefender 的 `avcuf32.dll`/`avcuf64.dll`），或系统中存在名单内的 AV 进程。
- `SecondStageDropper.dll` 在下载 final payload 前会先做进程检查；命中名单 → 跳过执行；未命中 → 继续收集系统信息并回连。

## 利用步骤

1. 枚举当前进程已加载模块名（或遍历 PEB 模块链表），与 `emet.dll`/`emet64.dll`、`klsihk.dll`、`avcuf32.dll`/`avcuf64.dll` 比较，决定是否走绕过分支（原文未展开绕过代码细节）。
2. `SecondStageDropper.dll` 枚举系统进程名，与上列 lookup 名单逐一比对。
3. 命中名单任何一项即放弃执行（不下载/不运行 final payload）；否则收集系统/进程信息回传并继续。

## PoC

```text
# 按原文描述还原的判定逻辑伪代码（非原文代码）
modules = 枚举已加载模块名()
if 存在 "emet.dll" 或 "emet64.dll"        -> 走 EMET 绕过分支
if 存在 "klsihk.dll"                      -> Kaspersky 绕过分支
if 存在 "avcuf32.dll" 或 "avcuf64.dll"    -> Bitdefender 绕过分支

# SecondStageDropper.dll: 进程名命中即跳过执行
lookup = ["adawareservice.exe", "adawareservicetray.exe", "mbam.exe",
          "bdagent.exe", "bdwtxag.exe", "secccenter.exe", "vsserv.exe", "updatesrv.exe",
          "odscanui.exe", "odsw.exe", "efainst.exe", "elaminst.exe", "instca.exe",
          "mcui32.exe", "navw32.exe", "ncolow.exe", "nsbu.exe", "srtsp_ca.exe",
          "symdgnhc.exe", "symerr.exe", "tuih.exe", "wfpunins.exe", "wscstub.exe",
          "avp.exe", "HitmanPro.exe", "abcde.exe"]
if 任一 lookup 出现在进程列表 -> 跳过执行
```

## 变体与关联

- [[code-analysis-reverse-windows-chainshot-staged-dropper-firststage-secondstage-kernel-shellcode]]：同一攻击链的 FirstStageDropper/SecondStageDropper 多阶段结构。
- [[pentest-c2-vbs-av-process-fingerprint-per-av-payload]]：按 AV 进程名分组指纹并选择不同载荷的另一案例（命中仅打标签/按组选密文，不涉及模块名探测）。
- [[code-analysis-reverse-anti-debug-file-marker-remotedebugger-av-process-enum]]、[[code-analysis-reverse-anti-debug-critical-process-window-title-av-detection]]：AV 进程枚举/窗口标题探测类反分析门控。
- [[pentest-c2-bitdefender-atcuf-inline-hook-hardcode-restore]]：与 Bitdefender 的 `atcuf`/`avcuf` 模块相关的对抗案例。
- 变体：名单里 `secccenter.exe` 是原文指出的拼写错误（应为 `seccenter.exe`），说明该名单按字符串精确匹配，真实环境若为 `seccenter.exe` 反而不会命中；`abcde.exe` 归属未知。

## 检测与防御

- 内存/静态特征：`SecondStageDropper.dll` 中的 AV 进程名列表字符串、`emet.dll`/`klsihk.dll`/`avcuf32.dll` 等模块名字符串可作为 YARA 特征。
- 行为检测：非安全软件进程枚举模块/进程并对 `emet.dll`、`avcuf*.dll`、`klsihk.dll` 或 AV 进程名做字符串比较；Flash/浏览器进程内的可疑模块枚举（EMET 只在受保护进程中出现，正常浏览器代码不会查它）。
- 防御：保留并进行 EDR 侧监控而非只依赖 EMET；邮件/文档网关拦截带 Shockwave Flash ActiveX 的 Office 附件；及时修补/禁用 Flash（CVE-2018-5002 影响 29.0.0.171 及更早版本）；对攻击者基础设施域名做网络封禁。
