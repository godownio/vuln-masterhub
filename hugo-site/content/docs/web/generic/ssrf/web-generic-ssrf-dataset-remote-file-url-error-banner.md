---
id: web-generic-ssrf-dataset-remote-file-url-error-banner
title: 数据集包远程数据源 URL SSRF：平台服务端按 XML 声明抓取 http/ftp 并把失败异常回显，泄漏内网服务 Banner
type: scenario
domain: web
path: web/generic/ssrf
technique: dataset-remote-data-source-url-ssrf
tags:
- ssrf
- dataset
- upload
- xml
- ftp
- http
- banner
- error-message
- localhost
- internal-network
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1473
  verified_at: '2026-12-21T13:58:43+08:00'
  notes: 已对照原文与截图核对：file URL ftp://0.0.0.0:22 触发服务端抓取并回显 SSH Banner 形成 SSRF；厂商/产品名已匿名化，主机标识略；原文无版本表述，affected_versions 留空
url: /docs/web/generic/ssrf/web-generic-ssrf-dataset-remote-file-url-error-banner/
draft: false
kb_aliases:
- 数据集远程数据源 SSRF
- dataset.xml 远程数据源 SSRF
- 数据集上传 SSRF
- 远程数据源 file URL SSRF
- FTP 数据源 SSRF banner 回显
- 数据集 XML 远程文件 URL 内网探测
---

## 一句话结论

某公共数据可视化平台的数据集包支持在 XML 元数据里声明「远程数据源」文件 URL（http/ftp）；上传数据集时服务端主动抓取该 URL，并把抓取失败的底层异常文本直接显示在上传结果页（如 `ftp://0.0.0.0:22` 的连接错误里带回 `SSH-2.0-OpenSSH` 欢迎 Banner），形成可回读响应的 SSRF，用于探测本机与内网服务，并可进一步访问内部 HTTP 资源。

## 原理

- **远程数据源功能**：数据集归档的 `dataset.xml` 用 `<table><data><file format="csv" encoding="utf-8">URL</file></data></table>` 声明表数据来源，URL 既可以是归档内文件，也可以是 http/ftp 远程地址（平台官方文档支持远程数据源）。
- **服务端抓取无任何校验**：上传/解析数据集时，服务端按 XML 中声明的 URL 直接发起连接，不限制协议（ftp/http 均可用）、主机、端口与 IP 段，因此可以指向 `0.0.0.0` / `127.0.0.1` / 内网地址。
- **错误信息即回显通道**：抓取失败时平台把异常原文展示给上传者。原文实测 `ftp://0.0.0.0:22` 的结果是 `sun.net.ftp.FtpProtocolException: Welcome message: SSH-2.0-OpenSSH_7.2 …`——Java FTP 客户端把对端第一条欢迎行放进了异常消息。SSH 这类非 FTP 服务也会先发 Banner，于是攻击者能读到被探测端口上的服务版本。
- **为什么成立**：连接由平台服务器发起（绕过外网边界），结果文本又回传到攻击者的浏览器，等于一个带响应回显的内网端口/服务探测原语；http 数据源则可用于访问内网 HTTP 接口。
- **原文中的时间线**：作者上报后平台确认并修复；存储型 XSS 与 SSRF 分别获得奖励。

## 触发条件

- 平台开放任意用户上传数据集归档（zip：`dataset.xml` + CSV）。
- 元数据支持远程数据源 `<file>` URL，且服务端按声明抓取，未做协议/主机/IP/端口的白名单或内网地址拦截。
- 上传处理结果（成功/失败与异常文本）对上传者可见。上传即可触发，无需公开分享。

## 利用步骤

1. 构造最小数据集：`dataset.xml` 中把某表的数据源 `<file>` 指向目标地址，如 `ftp://0.0.0.0:22`（Linux 上连 `0.0.0.0` 会落到本机回环，也可直接写 `127.0.0.1`）。
2. 与 CSV 一起打包 zip 并上传到平台。
3. 读取上传结果中的错误信息（如 `sun.net.ftp.FtpProtocolException: Welcome message: SSH-2.0-OpenSSH_7.2 …`），获得服务 Banner；据此判断端口开放与服务类型/版本。
4. 遍历内网 IP、端口与协议（ftp/http），用 Banner/错误差异绘制内网服务；对 http 数据源可直接请求内网 HTTP 接口并观察抓取结果。

## PoC

```xml
<table id="my_table">
  <column id="first" type="string"/>
  <column id="last" type="string"/>
  <data>
    <file format="csv" encoding="utf-8">ftp://0.0.0.0:22</file>
  </data>
</table>
```

上传后页面返回的失败信息（原文截图，主机标识略）：

```text
sun.net.ftp.FtpProtocolException: Welcome message: SSH-2.0-OpenSSH_7.2 ...
```

说明本机 22 端口存在 SSH 服务，且其欢迎 Banner 通过 SSRF 错误回显泄漏。

## 变体与关联

- 同一数据集包功能的另一条链：[[web-generic-xss-dataset-xml-metadata-name-cdata-main-domain]]（元数据未转义致主域存储型 XSS）。
- 同类原语：[[upload-api-fileurl-ssrf-file-read]]（file:// 读任意文件）、[[web-generic-ssrf-blind-scheme-probe-oob-nc-banner]]（协议探测取 Banner）、[[web-generic-ssrf-ftp-client-pasv-redirect-localhost-shell]]、[[web-generic-ssrf-redirect-chain-meta-refresh-error-body]]（错误体回显）、[[web-generic-ssrf-jspxcms-collect-fetch-url-response]]、[[web-generic-ssrf-otcms-announcontent-curl-response-reflect]]。
- 变体：http 数据源可用时，把 `<file>` 换成内网 HTTP 地址（如管理接口、云元数据地址 169.254.169.254 的路径）继续扩展；ftp 解码器对非 FTP 服务只读首行 Banner，适合端口存活/指纹识别。

## 检测与防御

- 禁止 ftp 等非必要协议，远程数据源只允许受信主机（白名单）或干脆只允许归档内文件。
- 抓取前解析并校验解析后的 IP：拒绝回环、私有、link-local、`0.0.0.0/8`、`::1` 与 `169.254.169.254` 等地址；跟随重定向时重新校验；用隔离出口（egress proxy）执行抓取。
- 不要向用户回显底层异常原始文本（统一泛化错误信息）；对上传数据集处理进程做最小网络权限。
- 检测：数据集 XML 的 `<file>` 出现回环/内网地址或 ftp 协议；上传错误日志中出现 `Welcome message:`、`SSH-2.0` 等外泄 Banner 特征。
