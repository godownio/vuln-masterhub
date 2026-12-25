---
id: web-generic-sqli-mysql-handler-open-read-select-blacklist-bypass
title: MySQL HANDLER 语句绕过 select/where 关键词黑名单：handler open + read first 直接取表行
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-handler-open-read-keyword-blacklist-bypass
tags:
- php
- sqli
- mysql
- blacklist-bypass
- stacked-queries
- handler
- waf-bypass
- data-exfiltration
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1214
  verified_at: '2026-12-14T04:55:54+08:00'
  notes: 已对照原文全文核对（原文无图片）：过滤正则 /set|prepare|alter|rename|select|update|delete|drop|insert|where|\./i 与 payload 1';handler FlagHere open;handler FlagHere read first;# 一致；已修正 PoC 参数位置为 URL query（原文用 requests params 提交）并去掉题面来源推断；dedup 与 stacked prepare/execute 卡为 related 非同链。
url: /docs/web/generic/sqli/web-generic-sqli-mysql-handler-open-read-select-blacklist-bypass/
draft: false
kb_aliases:
- HANDLER 绕过
- handler read first
- 无 select 读表
- MySQL handler 注入
- 关键词黑名单绕过
---

## 一句话结论

当注入点过滤了 `select`、`where`、`update` 等关键词但允许堆叠查询时，可用 MySQL 的 `HANDLER` 语句 `handler \`表名\` open; handler \`表名\` read first;` 在完全不出现 `select` 的情况下按表读取行，直接取出表内数据。

## 原理

- **HANDLER 是独立于 SELECT 的行读取语句**：`HANDLER 表 OPEN` 打开一个表句柄，`HANDLER 表 READ FIRST` 读取第一行，`READ NEXT` 继续逐行读取，`CLOSE` 关闭。它走存储引擎接口，语法上不需要 `SELECT`、`WHERE`、`FROM` 这些被黑名单覆盖的关键字。
- **黑名单没覆盖全语句家族**：原文过滤正则为 `/set|prepare|alter|rename|select|update|delete|drop|insert|where|\./i`，覆盖了常见注入关键词和点号（防 `information_schema.tables`），但没有 `handler`/`open`/`read`/`first`。过滤是"关键词替换"式的，任何未列出的等价语句都能穿过。
- **堆叠查询提供执行多语句的能力**：`1';` 先闭合原查询，`;` 连接多条语句，最后 `#` 注释掉剩余部分。mysqli 的 `multi_query`、PDO 模拟预处理等支持多语句的执行方式下成立。
- **表名可用反引号包裹**：目标表名（原文为 `FlagHere`）由原文 payload 直接给出；反引号不是被过滤字符，可直接写入。
- **为什么能读到数据**：`HANDLER ... READ FIRST` 返回表的第一行，应用把数据库结果回显或错误信息带到响应里，攻击者即可看到行内容。即使不回显，也可配合时间/布尔侧信道改造。
- **局限**：HANDLER 不支持 `WHERE` 条件；需要按索引读时用 `HANDLER 表 READ 索引 FIRST/NEXT`，或改用 `READ NEXT` 遍历。

## 触发条件

- 注入点位于 MySQL 数据库，且执行方式允许堆叠查询（`;` 分隔多语句）。
- 过滤为关键词黑名单，且未包含 `handler`/`open`/`read`/`first` 等词。
- 已知目标表名（题面、报错、同库其他注入点枚举）。
- 查询结果可通过回显、报错或侧信道观察。

## 利用步骤

1. 确认堆叠查询可用（如 `1';select 1;-- -` 是否正常）。
2. 确认目标表名（原文直接使用 `FlagHere`）。
3. 构造 `1';handler \`FlagHere\` open;handler \`FlagHere\` read first;#`，作为注入参数提交。
4. 从响应中读取第一行；需要后续行时把 `read first` 改为 `read next`（同一连接/请求内多条语句），或按索引 `read <索引名> first`。
5. 若 handler 关键字也被加入黑名单，可退化为 `set @a=0x<hex>;prepare s from @a;execute s;` 的预处理十六进制方案（见关联卡）。

## PoC

```http
POST /?inject=1%27%3Bhandler%20%60FlagHere%60%20open%3Bhandler%20%60FlagHere%60%20read%20first%3B%23 HTTP/1.1
Host: target
```

payload 位于 URL 查询参数 `inject`（原文用 requests 的 `params` 提交，自动 URL 编码）；解码后为 `1';handler \`FlagHere\` open;handler \`FlagHere\` read first;#`。

原过滤规则与 payload 对应关系：

```text
过滤：/set|prepare|alter|rename|select|update|delete|drop|insert|where|\./i
payload 中出现的词：handler、open、read、first、反引号、分号、# —— 均不在黑名单
```

原文脚本直接把该 payload 作为 `inject` 参数 POST，打印响应得到表内数据；无 PoC 之外的时间盲注改造。

## 变体与关联

- **变体**：`READ NEXT` 逐行遍历；`HANDLER 表 READ 索引 FIRST/NEXT` 走索引读取；把 handler 结果拼进子查询或用 `INTO OUTFILE` 变体（若未禁用）。
- **关联卡**：[[web-generic-sqli-mysql-stacked-prepare-execute-hex-char-keyword-bypass]]（select/handler 均被过滤时用 `SET @a=0x...; PREPARE; EXECUTE` 的十六进制方案）；[[web-generic-sqli-mysql8-table-row-constructor-lexicographic-blind]]（同为"不用 select 读数据"的另一路线）。
- **边界**：原文只验证了 `read first` 单行读取；表名已知是前提，未演示如何枚举表名（点号被过滤，information_schema 路线需另找绕过）。

## 检测与防御

- **根本修复**：参数化查询/预编译，禁止拼接；应用层禁用多语句执行（mysqli 关闭 `multi_query` 使用、PDO 关闭模拟预处理并限制单语句）。
- **黑名单不是修复**：HANDLER、预处理、`TABLE`、`INTO OUTFILE` 等语句家族远超关键词列表，应改为语法/权限层控制。
- **最小权限**：数据库账号只授予必要表的 SELECT，避免业务账号可读敏感表；对 `HANDLER` 等语句可在代理层（如 ProxySQL）做语句白名单。
- **检测**：审计日志中出现 `HANDLER`、连续多条语句、反引号包裹表名等异常模式；WAF 规则覆盖 MySQL 语句家族而非仅关键词。
