---
id: web-generic-sqli-http-split-comment-extractvalue-cross-param
title: HTTP 分割注入：用户名传 'or extractvalue /*、密码传 */(1,concat(0x5c,(select database()))) or '，跨参数 /**/ 注释掉 ' and password='
type: scenario
domain: web
path: web/generic/sqli
technique: http-split-comment-cross-param-extractvalue-injection
tags:
- sqli
- mysql
- http-splitting
- comment
- cross-parameter
- extractvalue
- error-based
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1286
  verified_at: '2026-12-15T04:56:37+08:00'
  notes: 已对照原文核对：拼接后 SQL select * from users where username=''or extractvalue /*' and password='*/(1, concat(0x5c,(select database()))) or '' 与原文一致，用户名/密码两段拆分还原正确，跨参数 /* */ 注释掉中间模板是核心机制。未本机复跑。
url: /docs/web/generic/sqli/web-generic-sqli-http-split-comment-extractvalue-cross-param/
draft: false
kb_aliases:
- HTTP 分割注入
- HTTP 参数分割注入
- 跨参数注释 SQL 注入
- 跨参数 /* */ 闭合
- username password 分割注入
- '''or extractvalue /* 绕过'
---

## 一句话结论

登录 SQL `where username='$u' and password='$p'` 把两个参数拼进同一条语句时，用 `u='or extractvalue /*`、`p=*/ (1, concat(0x5c,(select database()))) or '`，拼出 `select * from users where username=''or extractvalue /*' and password='*/(1, concat(0x5c,(select database()))) or ''`：SQL 注释 `/* … */` 可跨参数，把中间模板里的 `' and password='` 注释掉，`extractvalue` 报错把库名带进 XPATH 错误，完成报错注入。两个参数单独看都无害，合起来才是语句——即 HTTP 分割注入。

## 原理

- **SQL 注释跨越参数边界**：`$_GET['username']` 与 `$_GET['password']` 在被拼进同一个 SQL 字符串后没有参数边界，`/*` 来自 username 参数、`*/` 来自 password 参数，正好把中间的 `' and password='` 包进注释。
- **引号配对**：username 以 `'` 开头闭合模板 `username='` 的左引号，接 `or` 起新条件；`/*` 后面模板的 `'` 与 `and password='` 被注释；password 以 `*/` 开注释、接 `(1, concat(...))` 完成 extractvalue 的两个参数，末尾 `or ''` 平衡剩余引号语法。
- **报错注入**：`extractvalue(1, concat(0x5c,(select database())))` 中 0x5c 是 `\`，报错 `XPATH syntax error: '\库名'` 直接回显。
- **为什么叫 HTTP 分割注入**：攻击由多个 HTTP 参数分工完成（前半句放参数 A、后半句放参数 B），单参数 WAF/正则看不到完整语句。

## 触发条件

- 后端把多个请求参数直接拼进同一 SQL 字符串（未参数化），且未过滤 `/*`、`*/`。
- 至少一个参数的位置允许先闭合引号（`'` 未被过滤/转义）。
- 页面显示数据库报错（可用 extractvalue/updatexml 报错注入），或可用布尔/时间盲注替代。

## 利用步骤

1. 判断 SQL 结构（如 `where username='?' and password='?'`）。
2. username = `'or extractvalue /*`，password = `*/(1, concat(0x5c,(select database()))) or '`。
3. 观察报错 `XPATH syntax error: '\目标库名'`。
4. 替换子查询拖表名/列名/flag（如 `(select group_concat(table_name) from information_schema.tables where table_schema=database())`）。

## PoC

原文 payload（对应 SQL 如下）：

```text
username='or extractvalue /*&password=*/ (1, concat(0x5c,(select database()))) or '
```

```sql
select * from users where username=''or extractvalue /*' and password='*/(1, concat(0x5c,(select database()))) or ''
```

## 变体与关联

- **关联**：[[web-generic-sqli-waf-comment-cross-parameter-wrap-bypass]]（同样利用跨参数 `/* */`，但目的是夹带 payload 绕 WAF）；[[web-generic-sqli-php-multi-param-concat-backslash-cross-boundary]]（跨参数 + 反斜杠的另一种多参数注入）。
- **变体**：关闭报错时把 extractvalue 换成布尔/时间条件（`and if(...)`）；`#`/`-- ` 注释跨参数同理。
- **边界**：参数化查询、过滤 `/*`/`*/` 或引号时失效。

## 检测与防御

- 统一参数化查询；输入过滤 `/*`、`*/`、引号等注释与语法字符。
- 关闭数据库详细报错（extractvalue/updatexml 报错注入失效）。
- 检测：参数间出现跨参数的 `/*` 与 `*/`、`extractvalue`/`updatexml` 关键字。
