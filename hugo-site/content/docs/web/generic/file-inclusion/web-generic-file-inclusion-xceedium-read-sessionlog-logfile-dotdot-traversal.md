---
id: web-generic-file-inclusion-xceedium-read-sessionlog-logfile-dotdot-traversal
title: Xceedium Xsuite read_sessionlog.php logFile 路径穿越：....// 双写绕过 ../ 过滤，未授权任意文件读取拿源码
type: scenario
domain: web
path: web/generic/file-inclusion
technique: xceedium-read-sessionlog-logfile-dotdot-doublewrite-traversal-read
tags:
- php
- path-traversal
- arbitrary-file-read
- source-disclosure
- logfile
- xceedium
- xsuite
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1349
  verified_at: '2026-12-17T07:47:14+08:00'
  notes: 已对照原文全文核对：/opm/read_sessionlog.php?logFile=....//....//....//etc/passwd 载荷与原文字节一致，document_root=/var/www/htdocs/uag/web/ 与源码下载流程一致；原文未贴过滤代码，卡内对 ....// 双写绕过过滤的还原解释已标注为按常见过滤推断；原文未给该文件读单独 CVE 编号；无 CVE，未设 affected_versions。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-xceedium-read-sessionlog-logfile-dotdot-traversal/
draft: false
kb_aliases:
- read_sessionlog.php 任意文件读取
- Xceedium Xsuite 文件读取
- logFile=....// 穿越
- '....// 双写绕过'
- Xsuite 源码泄露
---

## 一句话结论

Xceedium Xsuite 的 `/opm/read_sessionlog.php` 把 `logFile` 参数直接拼进文件路径，未授权即可用 `logFile=....//....//....//etc/passwd` 路径穿越读任意文件（`....//` 是给 `../` 过滤器的双写绕过：过滤掉一次 `../` 后正好还原成 `../`）；攻击者借此读 apache 配置定位 `document_root` 并下载全站 PHP 源码审计，进而发现配置注入 + eval 的 RCE 链。

## 原理

- **无需登录的日志读取接口**：`/opm/read_sessionlog.php?logFile=<path>` 读取并回显指定日志/文件，`logFile` 未经过白名单或目录归一化，直接拼入文件路径。
- **`....//` 绕过**：常见过滤如 `str_replace('../', '', $input)` 或去除 `../` 后校验；输入 `....//`（4 个点 + 2 个斜杠）在一次 `../` 被删掉后剩余 `../`，多段拼接即可得到 `../../../../etc/passwd`。原文的穿越载荷即 `logFile=....//....//....//etc/passwd`。
- **为什么值得读源码**：先读 `/etc/passwd` 拿到用户名/哈希（原文对爆破无帮助），再读 Apache 配置得到 `document_root=/var/www/htdocs/uag/web/`，随后逐个下载 `opm/read_sessionlog.php`、`login.php`、`functions/DB.php`、`functions/activeActiveCmd.php`、`functions/ajax_cmd.php` 等源码做代码审计，最终发现 `checkSharedKey` 的 `return flase` 拼写错误与 `failover.cfg` → `eval()` 的 RCE 链。
- **边界**：目录穿越只读，无写入；若 Web 中间件已归一化路径或接口加了认证/白名单则不成立。原文未给出该文件读取单独的 CVE 编号。

## 触发条件

- 目标为 Xceedium Xsuite 设备，`/opm/read_sessionlog.php` 可被未授权访问（外网 80/443）。
- `logFile` 参数可控且未做路径规范化/白名单，`../` 过滤可被双写等变形绕过。
- Web 进程对目标文件（如 `/etc/passwd`、apache 配置、站点源码）有读权限。

## 利用步骤

1. 访问 `/opm/read_sessionlog.php?logFile=....//....//....//etc/passwd` 验证任意文件读成立。
2. 读 Apache 配置（如 `....//` 穿越到 `/etc/httpd/...` 或 `/etc/apache2/...`）找 `DocumentRoot`，原文得 `/var/www/htdocs/uag/web/`。
3. 以 `....//` 穿越到 DocumentRoot，逐一下载 `opm/read_sessionlog.php`、`login.php` 等 PHP 源码；根据源码里的 include/引用继续下载 `functions/*.php` 与 `/var/uag/config/failover.cfg`。
4. 审计源码找后续漏洞（原文发现 `activeActiveCmd.php` 的 shared_key 认证绕过与 `failover.cfg` 的 eval）。

## PoC

```http
GET /opm/read_sessionlog.php?logFile=....//....//....//etc/passwd HTTP/1.1
Host: target
```

```text
# 读站点源码（document_root=/var/www/htdocs/uag/web/）
/opm/read_sessionlog.php?logFile=....//....//....//....//....//var/www/htdocs/uag/web/functions/activeActiveCmd.php
```

## 变体与关联

- 穿越过滤绕过变形：`....//`（删 `../` 后还原）、`..%2f`、`%2e%2e%2f`、`..\\`、`..;/` 等；本站 `/opm/read_sessionlog.php` 的具体过滤器原文未贴代码，`....//` 的还原解释为按常见过滤推断。
- 关联：该文件读取是 [[web-php-rce-xceedium-xsuite-cve-2018-9022-failover-cfg-eval]] 的前置 recon 步骤。
- 同目录下大量产品级路径穿越读卡可参考（如 Nexus CVE-2024-4956 等）。

## 检测与防御

- 检测：`read_sessionlog.php` 请求里 `logFile` 含 `....//`、`../`、`%2e%2e` 等；同一 IP 大量不同 `logFile` 值（批量下源码）。
- 防御：`logFile` 只允许 `basename()` 后的日志文件名，或白名单目录 + `realpath()` 前缀校验；接口加认证与权限校验；Web 服务器对敏感目录/源码文件限制访问；部署 WAF 拦截 `....//` 类 payload。
