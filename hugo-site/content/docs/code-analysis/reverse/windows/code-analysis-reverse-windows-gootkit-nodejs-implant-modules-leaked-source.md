---
id: code-analysis-reverse-windows-gootkit-nodejs-implant-modules-leaked-source
title: Gootkit 的 NodeJS 植入模块：PE 内嵌 JS 经 process.binding("spyware") 暴露 Sp* 能力（HTTP hook/截图/进程/LSA/VNC/端口重定向），与 GitHub 泄露源码比对见私钥证书已更换
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: gootkit-nodejs-embedded-implant-modules-leaked-source-compare
tags:
- windows
- malware-analysis
- gootkit
- nodejs
- spyware
- implant
- reverse
- javascript
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1356
  verified_at: '2026-12-17T10:56:52+08:00'
  notes: 已对照原文与图14/15/16 核对：process.binding("spyware")、exports.Sp* 列表（SpInitialize/SpHookRecv/SpHookSend/SpUnhookHttp/SpTakeScreenshot/SpGetProcessList/SpGetLocalNetworkNeighborhood/SpGetLocalUsersAndGroups/SpLsaGrabCredentials/SpHookKeyboard 等）、Dbg*/DnsCacheGetDomainByAddr/SpAddPortRedirection/SpGetFileWatermark/SpSetFileWatermark/ExLoadVncDllSpecifyBuffers/ExInjectVncDll、新旧版本差异（PORT_REDIRECTION_BASE 4000→0、kHttpProxyPort 18080/18443、KeepAliveAgent、biProxyInitialized）与证书私钥更换（图16）均与原文/截图一致；无 CVE/版本。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-gootkit-nodejs-implant-modules-leaked-source/
draft: false
kb_aliases:
- Gootkit NodeJS 植入
- process.binding("spyware")
- gootkit_spyware
- SpHookRecv SpHookSend
- Gootkit 源码泄露 比对
- SpLsaGrabCredentials
- Gootkit 证书 私钥
---

## 一句话结论

Gootkit 在 PE 内嵌基于 NodeJS 编写的多个 JS 模块：模块通过 `process.binding("spyware")` 取得原生模块，并以 `exports.Sp*` 暴露 HTTP 流量 hook（`SpHookRecv`/`SpHookSend`/`SpUnhookHttp`）、截图、进程列表、本地网络邻居、本地用户组、LSA 凭据抓取（`SpLsaGrabCredentials`）、键盘 hook、VNC DLL 注入（`ExInjectVncDll`）、端口重定向、文件水印等间谍能力；把这些提取出的代码与 GitHub 上泄露的旧版 Gootkit 源码比对，高度相似且完全兼容，可见作者已更换私钥和证书（选择更强的密钥）。

## 原理

- **PE 内嵌 NodeJS 模块**：通过检测植入代码的执行情况，可提取恶意软件的 JavaScript 代码；Gootkit 代码在 PE 内嵌入基于 NodeJS 编写的多个模块（模块加载方式为 `process.binding("spyware")` + `require(...)`）。
- **暴露的能力（旧版 exports 片段）**：
  - `SpInitialize`、`SpHookRecv`、`SpHookSend`、`SpUnhookHttp`——HTTP 收发的 hook 与解 hook；
  - `SpTakeScreenshot`、`SpGetProcessList`、`SpGetLocalNetworkNeighborhood`、`SpGetLocalUsersAndGroups`、`SpLsaGrabCredentials`、`SpHookKeyboard`；
  - `DbgGetModuleDebugInformation`、`DbgGetLoadedModulesList`、`DbgGetLoadedModuleInfo`；
  - `DnsCacheGetDomainByAddr`、`SpAddPortRedirection`、`SpGetVendor`、`SpGetFileWatermark`、`SpSetFileWatermark`；
  - `ExLoadVncDllSpecifyBuffers`、`ExInjectVncDll`（VNC DLL 注入）；
  - 以及 `var_cert` / `var_key`（`-----BEGIN CERTIFICATE-----`、`-----BEGIN RSA PRIVATE KEY-----`）。
- **配套模块**：`require` 引入 `zeusmask`、`http_injection_stream`、`certgen`、`sni_reader`、`suspend`、`video_recorder`、`secure_device`、`keep_alive_agent` 等（不同版本差异）。
- **配置差异（Current vs Previous Version）**：旧版有 `biProxyInitialized`、`PORT_REDIRECTION_BASE = 4000`、`kMaxIumfPcDataLength = (65 * 1024)`、`kHttpProxyPort = 18080`、`kHttpProxyPort = 18443`、`KeepAliveAgent` 等；当前版本 `PORT_REDIRECTION_BASE = 0;//(4000 + process.pid)`、`P_SPYWARE = 4`，并设置 `process.tls = { ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:...', method: 'TLSv1_method' }`。
- **与泄露源码比对**：Gootkit 源码几年前已在网上泄露、部分可在 GitHub 获得；把提取的代码段与泄露的旧版比对，大量相似且完全兼容；差异之一是私钥和证书被修改（图16 的 CERTIFICATE/RSA PRIVATE KEY 块对比），表明作者换用了更强的密钥。

## 触发条件

- 主机已运行 Gootkit 植入（如在 AZORult 变种样本联动之后）。
- 分析环境可提取/反编译 PE 中内嵌的 JS 代码。

## 利用步骤

分析步骤（样本分析视角）：

1. 在 PE 中定位内嵌的 NodeJS/JS 模块（Gootkit 计算/提取它们并执行）。
2. 提取 `process.binding("spyware")` 相关模块与 `exports.Sp*` 列表，梳理间谍能力（HTTP hook、截屏、进程/网络/用户枚举、LSA 凭据、键盘、VNC、端口重定向）。
3. 把提取的 JS 段与 GitHub 上泄露的旧版 Gootkit 源码逐段比对，确认版本差异（新版本删减部分 exports、`PORT_REDIRECTION_BASE` 改 0、TLS 配置等）。
4. 比较 `var_cert` / `var_key`：私钥与证书已更换（更强密钥）。
5. 依据导出的能力列表开展主机检测与失陷评估。

## PoC

无独立 PoC（原文样本分析）。关键代码片段（图14/15）：

```javascript
var gootkit_spyware = process.binding("spyware");
/*lazzy import*/
var video_recorder = require('video_recorder');
var secure_device = require('secure_device');
var PORT_REDIRECTION_BASE = 0;//(4000 + process.pid);
const P_SPYWARE = 4;
process.tls = { ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:...', method: 'TLSv1_method' };
exports.SpInitialize = gootkit_spyware.SpInitialize;
exports.SpHookRecv = gootkit_spyware.SpHookRecv;
exports.SpHookSend = gootkit_spyware.SpHookSend;
exports.SpUnhookHttp = gootkit_spyware.SpUnhookHttp;
exports.SpTakeScreenshot = gootkit_spyware.SpTakeScreenshot;
exports.SpGetProcessList = gootkit_spyware.SpGetProcessList;
exports.SpGetLocalNetworkNeighborhood = gootkit_spyware.SpGetLocalNetworkNeighborhood;
exports.SpGetLocalUsersAndGroups = gootkit_spyware.SpGetLocalUsersAndGroups;
exports.SpLsaGrabCredentials = gootkit_spyware.SpLsaGrabCredentials;
exports.DbgGetModuleDebugInformation = gootkit_spyware.DbgGetModuleDebugInformation;
```

## 变体与关联

- 变体：新旧版本（Previous/Current）的 exports 列表与配置不同；旧版带 `kHttpProxyPort=18080/18443` 与 `KeepAliveAgent`，新版精简。
- 关联：[[code-analysis-reverse-windows-azorult-stealer-config-target-list]]（同活动的 AZORult 窃密配置）、[[code-analysis-reverse-windows-gootkit-azorult-js-stager-cab-delivery-chain]]（投递链）。
- 边界：无样本/无法提取内嵌 JS 时；泄露源码只覆盖旧版。

## 检测与防御

- 检测：进程加载 NodeJS 运行时并执行内嵌 JS；`process.binding("spyware")` / `SpHookRecv` / `SpLsaGrabCredentials` / `ExInjectVncDll` 等字符串特征；异常的 HTTP 注入流、VNC DLL 注入、键盘 hook、LSA 凭据访问；证书/私钥引用与旧泄露版本的差异可作为家族版本指纹。
- 防御：终端 EDR/AV 查杀 Gootkit；监控 LSA 凭据访问与 VNC DLL 注入行为；封锁 Gootkit C2（`avant-garde[.]host`、`kinzhal[.]online`）；如发现感染，轮换可能被窃取的凭据。
