---
id: web-generic-ssrf-python-cms-audit-blackbox-test-checklist
title: Python CMS 服务端 URL 抓取 SSRF 审计与黑盒测试清单：协议/端口 fuzz、畸形 IP、循环重定向、DNS 解析到内网、重定向中 DNS 解析到内网
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-python-cms-audit-blackbox-test-checklist
tags:
- web
- ssrf
- audit
- blackbox
- redirect
- dns
- python
- methodology
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1540
  verified_at: '2026-12-22T16:43:01+08:00'
  notes: 已对照原文全文与唯一图（01：后台 Insert Media「从网站上」添加网址框填入内网地址 10.10.0.1 与 OGNL 载荷）核对：防御 5 条、pycurl/urllib/urllib2/requests 默认重定向行为与最大跳转次数（不跟随/未限制、10 次、30 次）、协议支持面、白盒与黑盒 5 步测试方案、ssrf_server.py 的 /loop /redirect /dns 端点及 pycurl MAXREDIRS 示例均与原文一致；属审计/测试清单卡而非工具介绍。原文未给具体 CMS 实测与受影响版本，affected_versions 留空正确；未实测复现。
url: /docs/web/generic/ssrf/web-generic-ssrf-python-cms-audit-blackbox-test-checklist/
draft: false
kb_aliases:
- SSRF 黑盒测试方案
- SSRF 审计测试清单
- SSRF 循环重定向 测试
- 域名解析到内网 测试
- 畸形 IP 绕过测试
- pycurl urllib requests 重定向 默认行为
- SSRF PoC 测试服务器
---

## 一句话结论

对 CMS「从外部 URL 添加资源」这类服务端抓取功能做 SSRF 审计时，可按「协议(端口) fuzz → 全内网段畸形 IP → 循环/多次重定向 → 域名解析到内网 → 在重定向中测域名解析到内网」五步黑盒测试防护是否可绕，白盒则定位过滤函数并重点审正则；Python 侧要特别注意 pycurl/urllib/requests 的默认重定向行为与协议面差异。

## 原理

- **风险面**：CMS 某些需求（如从外部 URL 添加媒体资源、采集、远程图片下载）导致服务器主动向外发起请求；原文称不少成熟 CMS 不能有效控制该接口风险。
- **防护与真实请求目标不一致**（测试清单的出发点）：
  - 畸形 IP（8/10/16 进制、省略格式）可绕过 IP 黑名单（原文引用某开源博客系统 <4.5 的 SSRF 分析为案例）；
  - 30x 重定向后若不再校验，可跳转到内网目标；
  - 域名解析到内网可绕过对 URL 字符串的检查；
  - 组合：在重定向链中让域名解析到内网。
- **Python 三种 HTTP 方法的默认行为（原文对比）**：
  - 是否默认跟随重定向：pycurl 不跟随（需 `FOLLOWLOCATION` 开启）；urllib/urllib2/requests 默认跟随。
  - 默认最大重定向次数：pycurl 未限制；urllib/urllib2 10 次；requests 30 次。→ pycurl 开启跟随后需手动设 `MAXREDIRS`，否则可循环重定向/无限跳转。
  - 协议支持：urllib/urllib2/requests 支持 http/https/ftp，urllib/urllib2 还支持 `file:///etc/passwd`；pycurl 支持更多协议（DICT、FILE、FTP、FTPS、Gopher、HTTP、HTTPS、IMAP、LDAP、POP3、RTMP、RTSP、SCP、SFTP、SMTP、Telnet、TFTP 等）。未手动限定协议时可导致安全风险（如 `file://`）。
- **运维风险点**：一些 CMS 用配置项控制是否允许「与内网地址通讯」，开启时存在风险。
- **防御要点（原文）**：① 计数器确保 30x 跳转不死循环；② 归一化 IP 防畸形 IP 绕过；③ 白名单验证协议（http/https）与端口（80/8080/443）；④ 黑名单验证 IP 是否属于内网；⑤ 跳转之后要继续做 ②③④ 的验证。

## 触发条件

- 目标存在服务端 URL 抓取功能（如 CMS 从外部 URL 添加媒体资源、采集、图片下载等）。
- 应用有 SSRF 防护（协议/端口/IP 黑名单或白名单、重定向限制）需要验证能否绕过。
- 能观察响应/时延/回连，或能在公网自建测试服务器。

## 利用步骤

1. 白盒：源码定位过滤函数，分析其逻辑，特别要注意正则表达式的使用。
2. 黑盒 ① fuzz 协议（端口）。
3. ② 测试全部内网 IP 地址段（畸形 IP）是否被过滤。
4. ③ 测试重定向支持（循环重定向）。
5. ④ 测试域名解析到内网时是否被过滤。
6. ⑤ 综合 ②③④：在重定向中测试域名解析到内网。
7. 辅助：公网服务器上搭 SSRF PoC 测试服务器，提供循环重定向、延时响应、解析到内网 IP、任意跳转四种能力。

## PoC

```text
# 辅助测试服务器（Flask，监听 666）端点与用法
http://yourhost:666/loop/xxx?sleep=10                        # 无限循环重定向，每次延时 10s
http://yourhost:666/redirect/3?url=https://www.google.com    # 跳转 3 次后到 url
http://yourhost:666/dns?ip=10.0.0.1                          # 302 到 http://www.10.0.0.1.xip.io（域名解析到内网）

# pycurl 开启跟随时必须限制最大跳转次数
c.setopt(pycurl.FOLLOWLOCATION, 1)
c.setopt(pycurl.MAXREDIRS, 5)
```

## 变体与关联

- 关联：[[web-generic-ssrf-private-ip-check-302-redirect-localhost-trust]]（只校验初始 host、302 跟到 127.0.0.1）、[[web-generic-ssrf-ip-notation-blacklist-bypass]]（等价 IP 表示绕黑名单）、[[web-generic-ssrf-dns-rebinding-double-resolution-bypass]]（DNS 重绑定）、[[web-generic-ssrf-allowlist-domain-open-redirect-bypass]]（白名单域开放重定向）、[[web-generic-ssrf-pycurl-url-download-file-proc-mounts-source-disclosure]]（pycurl file:// 读文件）、[[web-generic-ssrf-short-form-ip-302-post-to-get]]。
- 边界：原文为审计/测试方法论，未给出具体 CMS 的实测结果；能否绕过取决于目标实现；原文建议参考公开的 Python SSRF 防护方案。

## 检测与防御

- 按原文 5 条防御：计数器限制 30x 跳转、IP 归一化、协议与端口白名单、内网 IP 黑名单、跳转后复验；关闭「允许与内网地址通讯」的配置项。
- 服务端：抓取前解析并校验 IP，连接时使用已校验的 IP（防 DNS 重绑定）；禁止非 http/https 协议。
- 检测特征：URL 参数为内网 IP 的变形写法、指向外部主机的 302/Refresh 跳转链、域名解析到内网的抓取请求。
