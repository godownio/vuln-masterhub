---
id: web-generic-sqli-boolean-blind-valid-server-code-response-length-oracle
title: 黑名单 WAF 挡 information_schema 时的 MySQL 布尔盲注：if(条件, 合法 server code, 0) 响应长度 oracle + @@ 系统变量取数
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-boolean-blind-valid-id-response-length-oracle
tags:
- sqli
- mysql
- blind
- boolean
- waf-bypass
- system-variable
- response-length
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1372
  verified_at: '2026-12-18T17:44:47+08:00'
  notes: 已对照原文全文与全部 14 张图核对：serverstats.php?server= 注入点、黑名单 WAF 拦 information_schema、@@version 与 CHAR(52)/CHAR(53) 的 4014/12609 字节响应长度差、合法 server code 37514065 均与原文/截图一致；已将 Host 与域名泛化为 stats.aaa.com，'Google'改为'搜索引擎'（卡片不含真实公司名与作者名）。原文无版本号与 CVE，未设 affected_versions。未验证点：未复现，未验证 @@datadir/@@hostname 等其他系统变量在该 WAF 下可用性。
url: /docs/web/generic/sqli/web-generic-sqli-boolean-blind-valid-server-code-response-length-oracle/
draft: false
kb_aliases:
- '@@version 盲注'
- 响应长度布尔盲注
- 合法 server code oracle
- information_schema 被黑名单盲注
- SUBSTR CHAR 逐字符盲注
---

## 一句话结论

GET 参数拼进 SQL 且黑名单 WAF 挡掉 `information_schema` 等系统表查询时，改用 `@@` 系统变量（`@@version` 等）取数；把条件包成 `if((SUBSTR(<expr>,from,len)=CHAR(n)),<合法 server code>,0)`，条件真返回合法值对应的正常大页面、假返回数据库错误小页面，用响应包长度差（约 12609 字节 vs 4014 字节）做布尔盲注逐字符还原数据。

## 原理

- **响应长度即 oracle**：`serverstats.php?server=<server code>` 只对存在的 server code 返回完整统计页；`if(cond, 37514065, 0)` 在 cond 真时把合法 code `37514065`（可在网上搜到的公开值）当 server 参数用、返回大页面（约 12609 字节），为假时返回 0 → 数据库错误页（约 4014 字节）。两种长度稳定可区分。
- **为什么能绕 WAF**：WAF 用黑名单过滤，拦了 `information_schema` 等系统表关键字，却漏了 `@@` 系统变量（`@@version`、`@@datadir`、`@@hostname`…）——它们是变量读取而非 FROM 查表，直接可用。
- **逐字符判断**：`SUBSTR(@@version, 1, 1) = CHAR(53)` 比较字符 ASCII，`if(..., true, false)` 包装成布尔。两次请求分别用 CHAR(52)/CHAR(53)：返回 4014 字节说明不是 '4'，返回 12609 字节说明是 '5'，即 MySQL 版本首字符为 `5`。
- **合法值从哪来**：原文用搜索引擎搜到有效的 server code `37514065`，作为 `if` 的真分支返回值；任何“真时返回正常内容/记录”的合法 ID 都能起到同样作用。

## 触发条件

- 存在可拼进 SQL 的 GET 参数（本例 `server=`），写入非法值返回可观察的“服务器数据库错误”页；
- WAF 为黑名单（拦 information_schema 等系统表）而非白名单，未拦 `if()`、`SUBSTR()`、`CHAR()`、`@@` 系统变量；
- 能找到一个真值对应的合法输入（合法 server code）让条件真时返回大响应，且真假响应长度/内容稳定可区分。

## 利用步骤

1. `server=` 传入非法值触发“服务器数据库错误”，确认 SQL 注入点。
2. 建立真假基线：合法 server code 的正常页 vs 错误页，记录响应长度（约 12609 vs 4014 字节）。
3. 构造 `if((SUBSTR(<expr>,pos,len)=CHAR(n)),<合法code>,0)`，逐位枚举 n（CHAR 码值），按响应长度判真假。
4. `<expr>` 用 `@@` 系统变量取数：`@@version`、`@@datadir`、`@@hostname` 等（WAF 未拦）；需要 `information_schema` 的信息时，见下方关联卡的其他替代取数方式。
5. 调 SUBSTR 的 length/位置逐位还原完整字符串。

## PoC

```http
GET /serverstats.php?server=if((SUBSTR(@@version,1,1)=CHAR(52)),37514065,0) HTTP/1.1
Host: stats.aaa.com
→ 200 OK，页面总长 4014 字节 = 假（首字符不是 '4'）

GET /serverstats.php?server=if((SUBSTR(@@version,1,1)=CHAR(53)),37514065,0) HTTP/1.1
→ 200 OK，页面总长 12609 字节 = 真 → 版本首字符为 '5'（MySQL）
```

## 变体与关联

- 函数/表被禁的 @@ 系统变量盲注：[[web-generic-sqli-function-blocked-datadir-division-boolean-blind]]（@@datadir + 1/(expr-N) 除零 oracle）。
- 标准 length/substr 布尔盲注流程：[[web-generic-sqli-boolean-blind-length-substr-intruder]]。
- 从日志/pcap 用响应长度还原盲注：[[web-generic-sqli-blind-log-pcap-response-length-recovery]]。
- information_schema 被过滤时的其他取数：[[web-generic-sqli-mysql-polygon-error-1367-database-table-column-leak]]。
- 边界：参数化查询/预编译、错误页不回显、WAF 白名单覆盖 `@@`/`if()`/`CHAR()`/`SUBSTR()` 时本手法不成立。

## 检测与防御

- 防御：参数化查询；WAF 改白名单，覆盖 `@@` 系统变量与 `if()`/`CHAR()`/`SUBSTR()` 组合；关闭数据库错误回显；数据库账号最小权限。
- 检测：同一参数出现 `if(`、`SUBSTR(`、`@@`、`CHAR(` 组合并呈两类稳定响应长度分布；短时间对同一 URL 的重复枚举请求。
