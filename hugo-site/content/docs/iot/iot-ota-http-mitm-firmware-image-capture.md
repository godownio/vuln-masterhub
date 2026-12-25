---
id: iot-ota-http-mitm-firmware-image-capture
title: 联网设备 OTA 固件升级走明文 HTTP：对设备与升级服务器之间做 MITM 嗅探升级流量，定位镜像下载 URL 后直接重放请求取回完整固件包
type: scenario
domain: iot
path: iot
technique: ota-http-mitm-firmware-image-capture
tags:
- iot
- firmware
- ota
- mitm
- http
- firmware-acquisition
- reverse
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1506
  verified_at: '2026-12-22T05:07:13+08:00'
  notes: 已对照原文固件抓取段核对：设备升级时明文 HTTP GET /<product>/<product>_<version>.bin（Host 原文脱敏），MITM 嗅探后重放取镜像，与原文一致；产品代号用占位符，卡内无厂商/产品/型号/FCC ID/CPU 厂商/域名/作者名；原文 6 张外链图未落盘，卡未依赖图片独有细节；无 PoC（原文未给脚本）；dedup 仅 related/new；未本地复现。
url: /docs/iot/iot-ota-http-mitm-firmware-image-capture/
draft: false
kb_aliases:
- OTA 固件抓包
- 升级流量 MITM 取固件
- HTTP 固件镜像下载嗅探
- 重放升级 URL 下载固件
- 联网设备固件镜像获取
- firmware image HTTP capture
---

## 一句话结论

联网设备升级固件时用明文 HTTP 向升级服务器发起形如 `GET /<product>/<product>_<version>.bin` 的镜像下载；在设备出网路径上做 MITM（伪造 DNS/透明代理或 ARP 欺骗 + 抓包）即可在升级窗口内看到该请求，直接重放 URL 或导出响应体就拿到完整固件镜像，供离线解析与漏洞挖掘，不必拆机读 Flash。

## 原理

- 固件获取的常见路径有四类：拆机读 Flash（SPI/MMC）、调试口（UART/JTAG）、厂商下载页、设备升级（OTA）流量。原文设备拆解成本高、不值得，于是选择在设备升级时对设备与升级服务器之间的通信做 MITM 嗅探。
- OTA 更新一般由设备内的升级程序发起 HTTP(S) 下载请求。若是明文 HTTP，URL 路径与文件名直接暴露产品代号和版本（原文形如 `/<product>/<product>_<version>.bin`），且服务器对下载请求通常不做端侧认证——重放同一 GET 即可再次拉回同一镜像文件。
- 镜像带签名只解决“防篡改/防刷自造固件”，不解决“防读取”：签名验证在设备刷写时进行，攻击者拿到字节后仍可离线解包、读文件系统、反汇编找漏洞。原文正是如此：镜像已签名（无法刷自己的固件），但仍被解包出完整根文件系统并找到两个漏洞。

## 触发条件

- 设备升级走明文 HTTP（无 TLS），或走 HTTPS 但设备不校验证书/可被中间人降级。
- 攻击者能位于设备与升级服务器之间的网络路径上（同一 Wi‑Fi/热点、可控网关或 DNS），并覆盖到设备触发升级的时间窗口。
- 重放 URL 时升级服务器仍保留该镜像；或抓包时已完整记录响应体。
- 设备联网（原文设备需先连上 Wi‑Fi 热点）。

## 利用步骤

1. 让设备接入可控的 Wi‑Fi/热点，并把网关/DNS 指向攻击机；对设备出网流量做透明代理（Burp/mitmproxy）或直接 tcpdump/Wireshark 抓包。
2. 触发或等待设备固件升级（升级检查/定时任务/App 触发），在流量中筛选升级服务器的 HTTP 请求。
3. 记录镜像下载请求的完整 URL 与 Host（原文只展示路径，Host 被脱敏为 `XXXXXX`）。
4. 在攻击机上重放该 GET 请求（或从抓包导出 HTTP 响应体），保存为 `.bin`。
5. `file` / `hexdump -C | head` / `binwalk` 确认格式（原文为 FPKG 头 + UBIFS 文件系统），转入离线解包分析。

## PoC

无 PoC（原文为手工配置 MITM 并在升级时嗅探的经过，未给出脚本）；观察到的请求形态：

```http
GET /<product>/<product>_<version>.bin HTTP/1.1
Host: <update-server>
Accept: */*
```

## 变体与关联

- 关联 [[code-analysis-reverse-firmware-fpkg-signed-container-ubifs-extract]]：拿到镜像后的容器头解析与 UBIFS 提取。
- 变体：HTTPS 但客户端不校验证书时，用自签证书做 MITM 即可复现同等的明文可见性；若做了证书固定，则改为从设备侧 dump（见下）。
- 变体：升级用 TFTP/FTP/MQTT 拉包时，同样在明文通道抓 URL/文件名后重放。
- 变体：升级服务器无认证且 URL 可猜（产品名 + 版本号）时，可直接枚举下载其他型号/版本固件。
- 对比：拆机读 Flash、UART/JTAG 提权后 dd 固件分区（不依赖服务器在线，但需要物理接触）；厂商官网下载页（公开固件，可能被裁剪或延后）。

## 检测与防御

- 固件下载强制 HTTPS 并做证书校验/证书固定，必要时双向认证，同时防降级。
- 认识到升级包签名只保证完整性，不保证保密性：镜像内容敏感时应加密，且升级服务器不要长期保留历史版本。
- 服务器侧监测同一镜像的异常重复下载/非设备 UA；设备侧监测升级下载时的网络异常。
