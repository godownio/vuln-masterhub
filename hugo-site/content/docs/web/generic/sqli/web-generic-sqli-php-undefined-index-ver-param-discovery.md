---
id: web-generic-sqli-php-undefined-index-ver-param-discovery
title: PHP Undefined index 报错泄露隐藏参数名：补上 ver=1 触发页面差异，继续探测符号确认 SQL 注入并 sqlmap 拖库
type: scenario
domain: web
path: web/generic/sqli
technique: php-notice-hidden-param-discovery-sqli
tags:
- web
- sqli
- php
- parameter-discovery
- error-message
- sqlmap
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1264
  verified_at: '2026-12-14T18:29:01+08:00'
  notes: '已对照原文与截图核对：Undefined index: ver（含 /var/www/html 路径）、?ver=1 回显 1、加符号触发 MySQL 语法错误 near ''data'',NOW(),'''')''、sqlmap 数据库列表五项均与图 03-05 一致；原文未展示具体注入 payload，confidence medium 合理；未给版本，已 clear'
url: /docs/web/generic/sqli/web-generic-sqli-php-undefined-index-ver-param-discovery/
draft: false
kb_aliases:
- Undefined index 参数发现
- PHP 报错泄露参数名
- 隐藏参数 ver
- 报错驱动参数爆破
- notice 发现注入点
---

## 一句话结论

访问一个未公开的 PHP 页面时，页面直接报出 `Undefined index: ver`（PHP notice），等于告诉攻击者存在一个未提交的 `ver` 参数；补上 `?ver=1` 后页面内容发生变化并回显 `1`，继续在参数值上添加 SQL 符号触发 MySQL 语法错误，即可确认 SQL 注入并用 sqlmap 拖出数据库列表。

## 原理

- **报错泄露参数名**：PHP 在 `E_NOTICE` 级别会把未定义数组索引的键名打印出来（`/var/www/html/redacted.php line 3: Undefined index: ver`），同时泄露服务器绝对路径与行号。开发者以为“页面只有登录后才能访问”，但错误页把内部参数名直接暴露。
- **参数存在性验证**：补上 `ver=1` 后页面由错误页变为正常内容并回显数字 `1`，说明该参数参与业务逻辑（如版本选择、模板切换、查询条件）。
- **注入确认**：在 `ver` 值后追加单引号等 SQL 符号，页面返回 MySQL 语法错误（如 `You have an error in your SQL syntax ... near 'data',NOW(),'')'`），错误信息直接回显，确认字符串拼接进 SQL。
- **拖库**：用 sqlmap 对该参数跑注入，得到 `information_schema`、`mysql`、`performance_schema`、业务库 `redacted_db`、`tmp` 等数据库列表，后续进一步取表数据。
- **为什么成立**：错误回显把“隐藏参数”变成可枚举信息，参数又直接拼接进 SQL 且错误信息回显，两个信息泄露叠加降低了注入发现成本；即使参数名不可猜，报错也直接给出。

## 触发条件

- 目标为 PHP 应用且 `display_errors` 开启（或错误页回显 notice/warning 详情）。
- 存在未公开/未鉴权的 PHP 页面，读取未提交的 GET/POST 参数并产生 `Undefined index`。
- 该参数被拼接进 SQL 且错误信息回显，或可用时间/布尔盲注。
- 攻击者能访问页面并修改参数。

## 利用步骤

1. 通过目录爆破/文件清单找到隐藏 PHP 页面，直接访问；记录错误页中的 `Undefined index: <name>` 与路径/行号。
2. 按报错补上 `<name>=1`，观察页面是否恢复正常或内容变化，确认参数参与业务。
3. 在参数值后依次添加 `'`、`"`、`)`、`-- -` 等，观察 SQL 报错或页面差异。
4. 用 sqlmap 指定该参数跑注入（`-p <name>`），枚举数据库、表与数据。
5. 将拖出的数据用于后续登录绕过/上传/RCE。

## PoC

```http
GET /dir/redacted.php HTTP/1.1
Host: target

# 响应错误页（节选）：
# /var/www/html/redacted/redacted.php line 3: Undefined index: ver

GET /dir/redacted.php?ver=1 HTTP/1.1
Host: target

# 页面恢复正常并回显 1

GET /dir/redacted.php?ver=1%27 HTTP/1.1
Host: target

# 响应：You have an error in your SQL syntax ... near 'data',NOW(),'')' at line 1.
```

```bash
sqlmap -u 'https://target/dir/redacted.php?ver=1' -p ver --batch --dbs
# available databases [5]:
# [*] information_schema
# [*] mysql
# [*] performance_schema
# [*] redacted_db
# [*] tmp
```

说明：原文由 PHP notice 发现 `ver` 参数，补参后页面回显 `1`，加符号触发 MySQL 语法错误，sqlmap 跑出数据库列表；具体注入 payload 原文未展示，卡片 confidence 定 medium，未复跑。

## 变体与关联

- 变体：报错可能是 `Undefined array key`（PHP 8）、`Notice: Undefined variable`、`Warning: ... expects parameter`；也可能通过 debug 页面/堆栈泄露参数名。
- 变体：参数名可从 JS 源码、Swagger、错误页、目录清单（如 `_notes/dwsync.xml`）获得，再用差异对比确认。
- 关联：[[pentest-recon-dynamic-page-differential-fuzz]]（页面差异发现隐藏参数）；[[web-generic-sqli-http-header-injection]]（其他注入入口）；[[pentest-recon-dreamweaver-dwsync-xml-file-listing]]（本例先由开发残留清单找到该页面）；[[web-generic-auth-db-session-table-cookie-login]]（拖库后复用 session 表登录）。
- 边界：生产环境关闭 display_errors 且无报错回显、参数经过白名单/类型转换、SQL 使用参数化时失效；盲注场景需改用时间/布尔技术。

## 检测与防御

- 检测：请求参数名来自错误信息后紧跟 SQL 符号探测；同一 IP 对同一页面高频变换参数值；数据库错误日志中出现由 `ver` 等参数触发的语法错误。
- 防御：生产关闭 `display_errors`，统一错误页不泄露参数名/路径/行号；所有 SQL 参数化；对参数做类型与白名单校验；WAF 对错误回显与 SQL 关键字做监控。
- 加固：隐藏页面同样纳入认证与授权；错误日志只在服务端记录，不回显给客户端。
