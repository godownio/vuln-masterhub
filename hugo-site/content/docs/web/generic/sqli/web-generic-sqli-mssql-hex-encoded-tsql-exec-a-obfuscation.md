---
id: web-generic-sqli-mssql-hex-encoded-tsql-exec-a-obfuscation
title: SQL HEX 编码混淆：declare @a varchar(8000); set @a=0x<hex>; exec(@a) 动态执行十六进制 T-SQL，绕过 WAF/DAM/数据库防火墙的关键字检测
type: scenario
domain: web
path: web/generic/sqli
technique: mssql-hex-encoded-tsql-exec-obfuscation
tags:
- sqli
- mssql
- sql-server
- obfuscation
- hex-encoding
- waf-bypass
- dam
- dynamic-sql
- code-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1470
  verified_at: '2026-12-21T13:14:39+08:00'
  notes: 已对照原文及 img02 核对：MSSQL Pattern 1 的 declare @a varchar(8000); set @a=0x<hex>; exec(@a); 与原文图片一致，select * from passwords 的 hex 示例正确；原文未给受影响版本，未设 affected_versions。
url: /docs/web/generic/sqli/web-generic-sqli-mssql-hex-encoded-tsql-exec-a-obfuscation/
draft: false
kb_aliases:
- SQL HEX 编码混淆
- declare @a; set @a=0x; exec(@a)
- T-SQL 十六进制编码执行
- SQL 混淆绕过 WAF/DAM
- exec(@a) 动态执行
- 0x 十六进制 SQL 语句
---

## 一句话结论

SQL HEX 编码混淆是把可读的 SQL 语句整体转成十六进制（如 `select * from passwords` → `73656C656374202A2066726F6D2070617373776F726473`），在 MSSQL 里用 `declare @a varchar(8000); set @a=0x<hex_string>; exec(@a);` 还原后动态执行；WAF、数据库活动监控（DAM）、数据库防火墙（DBF）只看到 `0x…` 十六进制字面量，匹配不到 `select`/`exec`/`xp_cmdshell` 等关键字，从而绕过基于模式的安全检测。蜜罐监测显示 SQL Server 上约五分之一的攻击查询使用了 HEX 编码。

## 原理

- **编码而非加密**：`0x<hex>` 是 SQL Server 的二进制字面量常量，赋给 `varchar` 变量后按字符解释就是原 SQL 文本；`exec(@a)`（或 `sp_executesql`）动态执行变量里的语句。编码可逆、不需要密钥。
- **混淆的是"形式"**：原文把这类手法归为「混淆（obfuscation）」——主要针对基于模式的安全机制（WAF、DAM、DBF 的规则库匹配明文关键字/语句结构）。hex 串里没有这些关键字，载荷直到数据库还原执行时才变成真正的 SQL。
- **原文观察到的 MSSQL 形式**：
  ```sql
  declare @a varchar(8000); set @a=0x<hex_string>; exec(@a);
  ```
  整条要执行的语句被 hex 编码（原文称在 HEX 编码的查询语句后面发现了多种不同类型的攻击，即解码后才能看到具体攻击内容）。
- **跨库通用**：SQL HEX 编码适用于所有数据库（原文只聚焦 SQL Server 与 MySQL）；MySQL 侧对应 `SET @a=0x<hex>; PREPARE … FROM @a; EXECUTE …` 或 `0x<hex>` 字符串字面量，但蜜罐里 MySQL 用 HEX 编码的攻击很少见。
- **为什么常见**：成本低（一条转换即可）、不改变语义，攻击者/自动化工具/渗透人员常用；`varchar(8000)` 限定单次 hex 文本长度（约 4000 字节的原文语句）。

## 触发条件

- 数据库为 SQL Server（或其它支持 `0x` 十六进制字面量 + 动态 SQL 的 DB）。
- 攻击者能把 T-SQL 语句送进数据库执行（SQL 注入可控的堆叠语句、弱口令/后台 SQL 执行面板、已获得的 SQL 会话等）。
- 防护侧依赖明文模式匹配（WAF/DAM/DBF 未对 hex 解码、不做行为基线），且未拦截 `declare`/`exec(@…)`/长 hex 字面量等特征。
- 待执行语句 hex 后长度不超过变量/语句限制（原文 `varchar(8000)`，hex 串最长约 8000 字符）。

## 利用步骤

1. 把目标语句转 hex：`"select @@version".encode().hex().upper()` → `73656C65637420404076657273696F6E`。
2. 在 MSSQL 会话或堆叠注入语句末尾构造：
   ```sql
   ;declare @a varchar(8000); set @a=0x73656C65637420404076657273696F6E; exec(@a);--
   ```
3. 请求发出后，WAF/DAM 看到的是 `0x…` 字面量；数据库执行 `exec(@a)` 时解码并运行原语句。
4. 把同样结构套在配置篡改/载荷投递语句上（原文在 hex 查询后观察到多种后续攻击，如 OLE 自动化写文件、UDF 投递等，这些语句也可再 hex 编码）。
5. 若一次语句超过 8000 字符，拆成多条 `declare`/`exec` 或改用更短语句。

## PoC

```sql
-- 原文示例：select * from passwords 的 hex
declare @a varchar(8000);
set @a=0x73656C656374202A2066726F6D2070617373776F726473;
exec(@a);
-- 0x73656C656374202A2066726F6D2070617373776F726473 = "select * from passwords"

-- 按同一结构套用其它语句（示例）
declare @b varchar(8000);
set @b=0x73656C65637420404076657273696F6E;   -- select @@version
exec(@b);
```

说明：`73656C656374202A2066726F6D2070617373776F726473` 为原文给出的示例 hex；第二条为按同一结构构造的示例。原文未给出执行截图与受影响版本。

## 变体与关联

- 关联 `[[web-generic-sqli-mysql-stacked-prepare-execute-hex-char-keyword-bypass]]`：MySQL 侧用 `SET @a=0x…; PREPARE; EXECUTE` 及 `concat/char()` 构造被过滤关键字。
- 关联 `[[web-generic-sqli-mariadb-execute-immediate-base64-blacklist-bypass]]`：MariaDB `EXECUTE IMMEDIATE` + base64 动态 SQL。
- 关联 `[[web-generic-sqli-waf-newline-keyword-split-hex]]`：关键字拆行 + hex 字面量替代单引号。
- 关联 `[[web-generic-sqli-mssql-ole-adodb-stream-hex-direct-file-write]]`：hex 载荷经 OLE 自动化落盘（hex 在此用于传输二进制）。
- 关联 `[[web-generic-sqli-mssql-default-trace-disable-sp-trace-setstatus]]`：hex 混淆后的一类后续攻击（关默认跟踪、改安全配置）。
- 变体：`exec sp_executesql @a` 代替 `exec(@a)`；`convert(varchar(max), 0x…)` 直接当字符串；`nvarchar(4000)`；原文称 hex 编码可同时绕过 DAM 与 DBF。
- 边界：防护侧对长 hex 串/`exec(@` 做检测，或在数据库侧做解码后的语句审计（SQL Server Audit 记录实际执行语句）、应用层参数化且无动态 SQL 入口时失效。

## 检测与防御

- 检测：SQL 文本出现连续长 hex 字面量（`0x[0-9a-f]{40,}`）与 `exec(@`、`exec sp_executesql`、`declare @… varchar` 的组合；对 hex 片段解码后再做关键字/结构匹配；同来源突增的非常规 T-SQL 行为基线。
- 防御：应用层参数化查询、禁止动态拼接与多语句；数据库最小权限（禁用不必要的 sysadmin，撤 xp_cmdshell/OLE）；WAF/DAM 开启 hex/编码归一化解码；SQL Server 启用 SQL Server Audit/Extended Events 记录实际执行语句与 `exec` 调用。
