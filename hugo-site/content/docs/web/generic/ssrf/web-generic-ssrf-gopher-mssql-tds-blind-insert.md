---
id: web-generic-ssrf-gopher-mssql-tds-blind-insert
title: gopher 直连 MSSQL 1433：URL 编码 TDS 报文经 SSRF 盲打，INSERT 子查询把数据写回业务表再读页面外带
type: scenario
domain: web
path: web/generic/ssrf
technique: gopher-mssql-tds-blind-insert-exfil
tags:
- web
- ssrf
- gopher
- mssql
- tds
- protocol-smuggling
- blind
- sql
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1376
  verified_at: '2026-12-18T19:30:54+08:00'
  notes: 已对照原文与图17/20/21/22核对：源码泄露 sqlsrv_connect(db, pwd Foobar1! / uid challenger / Database challenge)、Wireshark 抓 TDS 改包 gopher://db:1433/A<urlencode，+ 换 %20，gopher 自动追加 \r\n（\x0a\x0a）需 SQL 末尾 -- - 注释，无回显用 INSERT INTO posts (userid, content, title, attachment) VALUES (123, (select flag from flag.flag), "foo", "bar");-- - 写回 posts 表再读页面外带，均与原文一致；与既有 MySQL/PostgreSQL gopher 卡数据库协议不同非重复；无比赛名，未设 affected_versions。
url: /docs/web/generic/ssrf/web-generic-ssrf-gopher-mssql-tds-blind-insert/
draft: false
kb_aliases:
- gopher 打 MSSQL
- gopher MSSQL TDS
- SSRF MSSQL 1433
- gopher 协议 sqlsrv 盲打
- MSSQL gopher INSERT 外带
---

## 一句话结论

当 SSRF 能发出 gopher 请求（直接或经重定向）时，可把一条真实 sqlsrv 会话的客户端→服务端 TDS 字节流（Login7 + SQL batch）URL 编码后作为 gopher 数据发给内网 MSSQL 1433 直接执行 SQL；无回显时用 `INSERT ... (select flag from flag.flag)` 把查询结果写回业务表（如 posts），再刷页面读取外带；gopher 会在末尾自动追加 `\r\n`，SQL 末尾需加 `-- -` 注释掉。

## 原理

- `gopher://host:port/_<data>` 会把 URL 解码后的 `<data>` 原样写入 TCP 连接——等于任意 TCP 报文发送器，可绕过 HTTP 直接与 MSSQL 1433 的 TDS 协议交互。
- 应用源码中泄露了 MSSQL 连接凭据：`sqlsrv_connect("db", array("pwd"=>"Foobar1!", "uid"=>"challenger", "Database"=>"challenge"))`；按该凭据构造/抓取 TDS Login7 即可通过认证。
- 报文构造：用 Wireshark 抓取一次访问 MSSQL 的真实流量（sqlsrv 客户端会话），取客户端→服务端方向的原始 TDS 字节，把 SQL batch 改成目标语句，整段 URL 编码拼进 gopher URL（本文 payload 中 `+` 需替换为 `%20`）。
- gopher 自动追加 `\r\n`（即 SQL 后多出 `\x0a\x0a`），MSSQL 的 batch 末尾会因此报错/无法完成；在 SQL 末尾加 `-- -`（行注释）把追加字节注释掉。
- 无回显：把查询结果写进业务表再经正常页面读出——`INSERT INTO posts (userid, content, title, attachment) VALUES (123, (select flag from flag.flag), "foo", "bar");-- -`，随后访问文章页面看 content 即为结果。
- 该 SSRF 入口在此场景中先经 SoapClient CRLF 请求分裂出 GET 打 miniProxy，miniProxy 重定向到 gopher 后到达这里（也可由任意 gopher 可达的 SSRF 触发）。

## 触发条件

- SSRF 允许 gopher 协议（直接或经 302/Location 重定向进入 gopher），或可经 miniProxy 等代理跳转。
- 内网 MSSQL 1433 可达；有可用凭据（源码泄露、弱口令、空口令）或能构造认证报文。
- 应用有可写入的业务表/可观察的读回页面用于盲外带（或有 error/time 盲注条件）。

## 利用步骤

1. 从源码/配置取到 MSSQL 连接凭据。
2. 抓一次真实的 MSSQL 会话流量（或自行拼 TDS Login7 + SQL batch），得到客户端→服务端字节流。
3. 把 SQL 改成目标语句；URL 编码（`+` 换成 `%20`），拼成 `gopher://db:1433/A<encoded>`。
4. 通过 SSRF 发送 gopher 请求（本文经 SoapClient CRLF → miniProxy Location → gopher）。
5. SQL 用 INSERT 把 flag 写进 posts 表后，访问页面看 content 得到结果。

## PoC

```sql
INSERT INTO posts (userid, content, title, attachment) VALUES (123, (select flag from flag.flag), "foo", "bar");-- -
```

```text
gopher://db:1433/A<urlencode(TDS Login7 + SQL batch，SQL 尾部带 -- -)>
```

## 变体与关联

- 同库 gopher 打 MySQL（tcpdump 重放）见 `web-generic-ssrf-curl-gopher-mysql-tcpdump-replay`；gopher 打 PostgreSQL 见 `web-generic-ssrf-gopher-postgresql-startup-query-termination`。本卡为 MSSQL/TDS 的报文构造 + 盲 INSERT 外带，数据库协议与载荷构造不同。
- gopher 自动追加 `\r\n` 的细节与 `web-generic-ssrf-redirect-gopher-localhost-portscan-omi` 中 OMI 的 Content-Length 修正同理。
- 上游：miniProxy 的 scheme 绕过与 SoapClient CRLF 请求分裂见对应卡。

## 检测与防御

- 禁用 gopher 协议（curl `CURLOPT_PROTOCOLS` 只留 http/https），并禁止跟随跨协议重定向。
- 数据库凭据不入源码/不硬编码；最小权限，隔离内网 DB 端口。
- 监控对 1433 的异常连接（尤其是来自 Web 主机、带完整登录+单条 SQL 的一次性连接）。
