---
id: web-generic-sqli-hql-backslash-quote-doubling-bypass
title: escapeQuotes 把单引号双写：payload 用反斜杠吃掉双写中的一个引号，HQL 字符串闭合注入
type: scenario
domain: web
path: web/generic/sqli
technique: hql-quote-doubling-backslash-escape-bypass
tags:
- sqli
- hql
- hibernate
- mysql
- quote-doubling
- backslash-escape
- java
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1219
  verified_at: '2026-12-14T05:51:14+08:00'
  notes: 已对照原文与全部9张截图核对：escapeQuotes单引号双写被反斜杠绕过，payload返回1条记录证明注入；与Hibernate 5.6.15前词法差分卡触发条件不同，--force保留理由成立；原文未标版本
url: /docs/web/generic/sqli/web-generic-sqli-hql-backslash-quote-doubling-bypass/
draft: false
kb_aliases:
- 引号双写绕过
- 反斜杠转义绕过双写
- escapeQuotes 绕过
- HQL 注入
- \' or 1=1
---

## 一句话结论

代码用自实现的 escapeQuotes 把输入中的 `'` 替换为 `''` 后拼进 HQL 字符串常量；但 MySQL 默认把反斜杠当转义符，输入 `test\' or 1=1 #` 经双写变成 `test\'' or 1=1 #`，反斜杠先转义掉双写对中的第一个引号，第二个引号闭合字符串，`or 1=1 #` 进入语法，注入成立。

## 原理

- 引号双写（`'` → `''`）防御的前提是数据库按标准 SQL 把 `''` 解析为字符串内的字面引号。MySQL 默认 `NO_BACKSLASH_ESCAPES` 关闭，`\` 会转义紧随其后的字符。
- 输入 `test\'` 经过双写变成 `test\''`：解析时 `\'` 是字面引号，剩下的 `'` 结束字符串字面量。于是原本"两个引号代表一个"的配对被打断，字符串在第二个引号处闭合。
- 拼接后的 HQL 形如 `... where firstName ='test\'' or 1=1 #'`：`'test\''` 是完整字符串，`or 1=1` 成为查询条件，`#` 注释掉模板尾部多余的 `'`。HQL 最终交由数据库方言解析，MySQL 下同样受反斜杠规则影响。
- 结论：自实现转义（双写、addslashes、简单 replace）在 MySQL 默认模式下都绕不过"反斜杠+引号"的组合；只有参数化绑定才可靠。

## 触发条件

- Java 应用把用户输入拼进 HQL/SQL 字符串常量（未用 setParameter 绑定）；
- 过滤逻辑为单引号双写或类似自实现转义；
- 数据库为 MySQL 且默认反斜杠转义开启（或其它把 `\` 当转义符的方言）；
- 注入点位于字符串常量内部，且有报错/布尔/时间差异可观察。

## 利用步骤

1. 正常 name=ananaskr 请求返回 1 条记录，作为基线。
2. 提交 `name=test\' or 1=1 #`（URL 编码 `test%5C%27%20or%201%3D1%20%23`）。
3. 返回 1 条记录（而 `test\'` 本身应查不到），说明 `or 1=1` 生效、双写防御被绕过。
4. 按需扩展为布尔/时间盲注或 UNION（HQL 限制较多，盲注更稳）。

## PoC

```http
POST /findUsers HTTP/1.1
Content-Type: application/x-www-form-urlencoded

name=test\' or 1=1 #
```

服务端拼接后：`from UserEntity where firstName ='test\'' or 1=1 #'`。

## 变体与关联

- 宽字节注入：GBK 等编码下 `%bf%27` 让反斜杠与前一字节组成多字节字符，吃掉转义（addslashes 场景）。
- addslashes 后截断/截断到固定长度导致末尾悬空反斜杠吃掉包裹引号，见 [[web-generic-sqli-addslashes-then-substr-truncation-quote-breakout]]。
- 若数据库设置 `NO_BACKSLASH_ESCAPES`，双写才是安全的（但仍需考虑多字节编码）；不同数据库/驱动转义规则不一致是审计重点。
- HQL 拼接审计方法见 [[code-analysis-source-audit-jdbc-hql-concat-regex]]。

## 检测与防御

- 修复：HQL 一律用参数绑定（`setParameter`/命名参数），不要拼接；无法绑定的位置（排序字段等）用白名单映射。
- 加固：数据库连接启用 `NO_BACKSLASH_ESCAPES` 可消除该类绕过，但不替代参数化；统一使用框架的转义/ORM 绑定。
- 检测：代码审计搜索 `escapeQuotes`、`replace("'", "''")`、`addslashes` 等自实现转义后拼接的查询；WAF 日志中出现 `\'`、`%5C%27` 组合。
