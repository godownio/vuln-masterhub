---
id: code-analysis-reverse-windows-rootkit-afd-fastiodevicecontrol-http-content-replace
title: Windows rootkit AFD 层 HTTP 响应劫持：打开 \Driver\AFD 用 AfdFastIoDeviceControl 检查 HTTP 消息，命中 www[.]hao123[.]com/www[.]sohu[.]com/i[.]maxthon[.]com/8fac8248872215bf 的进程进入重定向列表，recv 内容被替换为 111[.]l2345[.]cn 伪造主页（地址栏不变）
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: rootkit-afd-fastiodevicecontrol-http-response-hijack
tags:
- reverse
- windows
- kernel
- rootkit
- afd
- afd-fast-io
- http-hijack
- traffic-interception
- browser-hijack
- malware-analysis
- http
- process-list
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1436
  verified_at: '2026-12-20T18:58:43+08:00'
  notes: 已对照原文与图 05/06/07/08/09/10/11/12 核对：打开 \Driver\AFD + AfdFastIoDeviceControl 检查 HTTP 消息、命中字符串 www[.]hao123[.]com/www[.]sohu[.]com/i[.]maxthon[.]com/8fac8248872215bf 加入重定向进程列表、recv 内容替换为 111[.]l2345[.]cn 伪造主页（sohu 页面 view-source 为指向 111[.]12345[.]cn 的 iframe）、地址栏不变等均与原文一致；核查时已将卡内真实域名/IOC 去活（标题与正文）；原文未给驱动代码/IOCTL 细节（未实测）
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-rootkit-afd-fastiodevicecontrol-http-content-replace/
draft: false
kb_aliases:
- AFD 流量劫持
- \Driver\AFD
- AfdFastIoDeviceControl
- 内核 HTTP 响应替换
- HTTP 内容劫持
- 重定向进程列表
- 浏览器主页劫持 rootkit
- CeidPageLock 重定向
- 伪造主页替换
- 2345 主页劫持
---

## 一句话结论

CeidPageLock（浏览器劫持 rootkit）的新版本在内核驱动里做「HTTP 响应内容替换」：打开 `\Driver\AFD`，用 `AfdFastIoDeviceControl` 检查 HTTP 消息，消息里出现目标站点字符串（`www[.]hao123[.]com`、`www[.]sohu[.]com`、`i[.]maxthon[.]com`、`8fac8248872215bf`）就把对应进程记入「重定向进程列表」；之后每条收到的消息若调用 recv 的进程在该列表中，就把内容替换成伪造主页（`111[.]l2345[.]cn`，仿冒 `2345[.]com`，截图写作 `111[.]12345[.]cn`）的内容。浏览器地址栏的 URL 不变，比真正的 HTTP 重定向更隐蔽。

## 原理

- **AFD 是什么**：AFD.sys（Ancillary Function Driver for WinSock）是 Windows 的 Winsock 内核辅助驱动，基于 socket 的 send/recv 最终都经 AFD 设备（`\Device\Afd`，驱动对象 `\Driver\AFD`）进出；`AfdFastIoDeviceControl` 是 AFD 处理设备控制/收发请求的快速 I/O 入口。内核 rootkit 在 AFD 层检查消息，就能直接看到应用的 HTTP 收发数据（明文）。
- **识别**：HTTP 是明文协议，Host / URL 等字段以字符串出现，于是在 HTTP 消息缓冲里直接搜目标串：`www[.]hao123[.]com`、`www[.]sohu[.]com`、`i[.]maxthon[.]com`、`8fac8248872215bf`（图 08 反汇编里的字符串常量）。
- **按进程重定向**：在 HTTP 包里命中字符串后，rootkit 把对应进程加入「重定向进程列表」；之后对每条收到的消息，检查调用 recv 的进程是否在该列表中，在就把它替换为 `111[.]l2345[.]cn` 页面的内容。
- **为什么隐蔽**：被替换的只是 HTTP 响应体，浏览器渲染的是伪造页面，但地址栏/URL 仍是用户原本要访问的站点（图 09：地址栏 `www[.]sohu[.]com`，页面却是 2345 导航页）；基于 URL 的拦截/告警看不到异常。
- **原文观察到的效果**：访问 `www[.]sohu[.]com` 后 view-source 得到（图 10）：
  `<html><body><iframe name="content_frame" marginwidth=0 marginheight=0 width=100% height=100% src="http://111[.]12345[.]cn" frameborder=0></iframe></body></html>`
  —— 整个 sohu 页面被换成指向伪造主页的 iframe。
- **原文的局限**：原文只描述到 API 级（「打开 `\Driver\AFD`，然后使用 `AfdFastIoDeviceControl` 方法」检查 HTTP 消息），没给 IOCTL 编号、结构体和驱动代码，也没说明是直接调用、过滤还是钩子；描述的是 HTTP 消息（未提 HTTPS 处理），从字符串匹配方式看主要面向明文 HTTP。
- **版本差异**：重定向是新增功能（新版驱动经 VMProtect 加壳，并对 API 调用做混淆，图 07 是混淆后的 `KeGetCurrentIrql` 反编译）；旧版被公开分析的行为是会拦截浏览器访问反病毒文件（跟「access disabled files」名单有关，新版把更多反病毒文件名模式加进该名单，图 11/12）。

## 触发条件

- 内核驱动（rootkit）已在 Ring0 运行；系统存在 AFD 驱动（Windows 默认）。
- 用户用浏览器访问被匹配的站点之一（如 `www[.]sohu[.]com`、`www[.]hao123[.]com`、`i[.]maxthon[.]com` 等，命中 `8fac8248872215bf` 亦可）；流量以 socket 经 AFD 收发。
- rootkit 能打开 `\Driver\AFD` 并对 AFD 消息使用 `AfdFastIoDeviceControl`。
- 命中字符串后，调用 recv 的浏览器进程需能被识别并进入重定向进程列表。

## 利用步骤

1. rootkit 驱动启动时打开 `\Driver\AFD`。
2. 通过 `AfdFastIoDeviceControl` 检查 HTTP 消息内容，搜索 `www[.]hao123[.]com`、`www[.]sohu[.]com`、`i[.]maxthon[.]com`、`8fac8248872215bf`。
3. 命中后把该消息所属进程加入重定向进程列表。
4. 之后对每条收到的消息，若调用 recv 的进程在列表中，就把内容替换为 `111[.]l2345[.]cn` 的伪造主页内容。
5. 结果：浏览器地址栏不变，页面被换成 2345 导航页（view-source 可见指向 `http://111[.]12345[.]cn` 的 iframe）。

## PoC

无代码 PoC（原文只给行为描述、字符串与截图，未给驱动代码/IOCTL 细节）。关键字符串（图 08 反汇编）：

```
db 'www[.]hao123[.]com',0
db 'www[.]sohu[.]com',0
db 'i[.]maxthon[.]com',0
db '8fac8248872215bf',0
```

被替换后的页面源码（view-source:www[.]sohu[.]com，图 10）：

```html
<html><body><iframe name="content_frame" marginwidth=0 marginheight=0 width=100% height=100% src="http://111[.]12345[.]cn" frameborder=0></iframe></body></html>
```

说明：原文未公开 `\Driver\AFD` 打开方式、`AfdFastIoDeviceControl` 调用参数与内容替换实现；本卡只摘录原文可见内容，未复现。

## 变体与关联

- 同类 Windows 内核 rootkit 网络手法：[[code-analysis-reverse-windows-rootkit-direct-irp-tcp-udp-bypass-monitor]]（手工构造 FILE_OBJECT 直发 IRP 绕网络监控）、[[code-analysis-reverse-windows-rootkit-fs-filter-attach-hide-file]]（文件系统过滤驱动隐藏自身）、[[code-analysis-reverse-windows-rootkit-ssdt-zwenumeratekey-hide-service]]（SSDT Hook 隐藏服务注册表项）、[[code-analysis-reverse-windows-rootkit-fsd-dispatch-hook-ntfs-fastfat-filename-redirect]]（FSD 派遣函数 Hook 改写文件名）。
- 驱动通信/派发劫持对照：[[pentest-c2-windows-null-sys-fastio-dispatch-hijack-covert-channel]]（改写 Null.sys FastIoDispatch 隐藏通信）。
- 用户态/网络侧中间人对照：[[pentest-lateral-movement-arp-dns-hijack-mitmproxy-transparent-intercept]]（ARP 欺骗 + DNS 重写 + 透明代理）。
- 同文技术：[[code-analysis-reverse-windows-rootkit-safemon-registry-athpjump-zero]]（安装期改 360 safemon 注册表 ATHPJUMP=0）。
- 边界：只描述了 HTTP 消息检查（未提 HTTPS）；原文未给出实现代码，机制细节有限。

## 检测与防御

- 页面完整性：对比 view-source 与实际站点渲染；全站 HTTPS + HSTS 使明文 HTTP 篡改失效（原文未描述对 HTTPS 的绕过）。
- 内核/驱动监控：检测带已撤销证书签名的驱动加载（原文的驱动证书已被发布者吊销）；监控对 `\Driver\AFD` / `\Device\Afd` 的异常打开与 `AfdFastIoDeviceControl` 异常调用；用内核回调、WFP、ETW 观察对收发包的篡改。
- 网络侧：代理/网关/终端对响应体做哈希或内容比对；发现正常站点响应被替换成指向陌生域名（`111[.]l2345[.]cn`/`111[.]12345[.]cn`）的 iframe。
- 终端：检查浏览器主页是否被改为 2345 相关域名；关联 IOC（`www[.]tj999[.]top`、`42[.]51[.]223[.]86`、`118[.]193[.]211[.]11`、`588[.]gychina[.]org`、`www[.]58fei[.]xyz`）与同文 safemon 注册表 ATHPJUMP=0 的告警。
