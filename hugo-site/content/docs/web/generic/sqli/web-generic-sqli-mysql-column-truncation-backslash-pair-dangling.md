---
id: web-generic-sqli-mysql-column-truncation-backslash-pair-dangling
title: MySQL 列宽截断吃掉转义反斜杠对的一半：超长 1 字节且末尾为 \\ 的输入经转义合法入库后落库值以悬空 \ 结尾，二次拼接时转义掉 SQL 包裹引号
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-column-truncation-dangling-backslash
tags:
- sqli
- php
- mysql
- truncation
- backslash
- second-order
- escape
- varchar
- non-strict-mode
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1374
  verified_at: '2026-12-18T19:08:52+08:00'
  notes: 已对照原文与全部 22 张图核对：MySQL 非严格模式按字节静默截断列宽、61 字节末尾双反斜杠输入经 db_escape 后当次 INSERT 合法、落库 60 字节以单反斜杠结尾（原文 select * from 0_grn_batch 截图第 3 行）、回读值在 LEFT('$reference',...) 处原样拼接形成二次注入；泛化后的触发条件/变体/检测防御表述合理。dedup 复查仅命中本卡自身，12 条 related（含同篇 FrontAccounting 完整链卡）为相邻但不同层次的场景。非版本化漏洞卡，未设 affected_versions。
url: /docs/web/generic/sqli/web-generic-sqli-mysql-column-truncation-backslash-pair-dangling/
draft: false
kb_aliases:
- mysql 截断 反斜杠
- 截断吃掉转义符
- 列宽截断 注入
- varchar 截断 悬空反斜杠
- MySQL truncation eats escape
- 超长截断 二次注入
- 转义对截断奇偶翻转
---

## 一句话结论

MySQL 非严格模式下向 `VARCHAR(N)` 列写入超长字符串会按字节静默截断；若输入是 N+1 字节且以 `\\`（两个反斜杠）结尾，客户端转义后的 SQL 字面量本身完全合法（`\\\\` 解转义回两个反斜杠），但 61→60 这类截断恰好把转义对砍掉一半，落库值变成以单个悬空 `\` 结尾；该值被应用当作「库里的可信数据」在别的 SQL 里原样拼进 `'...'` 时，`\` 转义掉闭合单引号造成字面量延续，形成二次注入。

## 原理

- 客户端转义（`mysql_real_escape_string` / `addslashes` / 框架的 `db_escape`）只在「当次 SQL 字面量」内保证安全：`\` → `\\`、`'` → `\'`。只要按规则转义，当次 INSERT 就合法，不产生注入。
- MySQL 解析字符串字面量时再把 `\\` 还原成单个 `\`。也就是说输入末尾 2 个反斜杠 → 字面量里 4 个 → MySQL 处理后得到 2 个——「偶数个反斜杠是合法转义对」，不会吃掉引号。
- 非严格模式（`sql_mode` 未含 `STRICT_TRANS_TABLES`/`STRICT_ALL_TABLES`）下，写入超过列宽 `VARCHAR(N)` 的值被静默截断（只给 warning）。截断发生在**解转义之后的字节串**上：N+1 字节、末尾为 `\\` 的串被砍到 N 字节后，只剩 1 个反斜杠——转义对被截断「吃掉一半」，奇偶性翻转，落库值以悬空 `\` 结尾。
- 此时该值已是数据库里的数据；若应用在另一条查询（二次注入 / second-order）里把它直接拼进 `'...'` 而没有再次转义，末尾 `\` 就把包裹引号转义掉，字符串字面量延续到后续 SQL 中，后面的内容被当作 SQL 解析。
- 关键点：不是转义写错了，而是**存储层的截断改变了反斜杠的奇偶性**；只要输入长度 = 列宽 + 1 且末尾是成对反斜杠就会发生。若直接输入长度不超长的单反斜杠，写入阶段同一请求里任何引用该值的查询（或转义本身）就会先出问题（原文：短的单反斜杠 `001/2018\` 会在插入时报错）。
- 边界：严格 SQL 模式下超长值直接报 `Data too long for column` 错误而不截断，不成立；落库值后续不进 SQL 拼接也不成立。

## 触发条件

- MySQL/MariaDB 运行在非严格模式（`sql_mode` 为空或未含 STRICT 模式，旧版 LAMP/MariaDB 默认如此）。
- 目标列为 `VARCHAR(N)` 等定长字符串列，写入值未经应用层长度校验，且应用依赖转义而非参数化。
- 输入可控且允许提交 N+1 字节、以 `\\` 结尾的串。
- 落库值随后在别的 SQL 里被**不再转义**地原样拼接（或同请求后续查询复用回读值）。

## 利用步骤

1. 找一个「用户可控输入 → 经转义入库 → 回读后原样拼入 SQL」的字段（引用号、备注、订单号等）。
2. 确认列宽 N：构造 N 字节、末尾 `\\` 的输入（需要 N+1 字节）提交；查库确认落库值是 N 字节且末尾只有一个 `\`（原文 `select * from 0_grn_batch` 中 reference 末尾为单 `\`，列宽 60、输入 61 字节）。
3. 找到该字段回读后进入的 SQL 上下文（如 `LEFT('$reference', ...)`），用同一个或配合的另一个可控参数构造闭合后的 SQL 尾巴（时间盲注 / 报错 / UNION）。
4. 让「写入」这一步保持合法：用 `\\` 而不是单 `\`，插入期间的转义与查询都不出错。

## PoC

```text
# 列宽 reference VARCHAR(60)，提交 61 字节、末尾两个反斜杠：
ref=001100422222222222222222222201700422222222222222212222/2018\\
# PHP db_escape/mysql_real_escape_string 后 SQL 字面量为 .../2018\\\\（合法）
# MySQL 解转义得 61 字节 "<59字节>/2018\\"，非严格模式按 60 字节截断后落库：
#   <59字节>/2018\
```

```sql
-- 落库结果（原文 select * from 0_grn_batch）
-- | 3 | ... | 001100422222222222222222222201700422222222222222212222/2018\ |

-- 二次使用（回读值被原样拼进字面量）：
SELECT * FROM 0_reflines
 WHERE trans_type='+25,25) or sleep(1)#'
   AND CHAR_LENGTH(`prefix`)
   AND LEFT('20170042222222222222222222220170042222222222222221222222221\', CHAR_LENGTH(`prefix`)) = `prefix`
--                                    ↑ 单 \ 转义掉 '，字面量延续到下一处引号
```

## 变体与关联

- 关联：[[web-generic-sqli-addslashes-then-substr-truncation-quote-breakout]]（应用层 `substr` 先转义后截断造成悬空反斜杠——同为「截断制造悬空反斜杠」家族，但截断发生在 PHP 层）；[[web-generic-sqli-insert-adjacent-params-backslash-quote-swallow]]（同请求内相邻参数用 `\` 吞引号）；[[web-generic-sqli-gbk-wide-byte-escape-bypass]]（宽字节吃掉转义反斜杠，另一种「吃掉转义符」）。
- 全文用例：[[web-generic-sqli-frontaccounting-void-transaction-reference-truncation-backslash]]（FrontAccounting 60 字节 reference + void_transaction 二次注入的完整链）。
- 变体：把列宽改成 N 即用 N+1 字节；末尾放 4 个反斜杠被截成 3 个时仍可能悬空，核心是让截断后反斜杠个数为奇数。
- 防御：参数化查询；严格 SQL 模式；写入前按列宽做应用层长度校验；回读值复用前再次转义。

## 检测与防御

- 检测：表中字符串字段出现以 `\` 结尾的值；写入出现 `1265 Data truncated` warning（`SHOW WARNINGS`）；SQL 日志出现字面量不闭合或跨语句延续；参数长度恰为列宽且末字符 `\`。
- 防御：开启 `STRICT_ALL_TABLES` 让超长写入报错；全程参数化/预编译；依赖转义时长度校验与转义必须同时做，且回读值二次拼接时也要转义；避免把库内值当可信输入直接拼 SQL。
