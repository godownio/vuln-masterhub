---
id: web-generic-sqli-mysql-select-prefix-unary-literal-token-bypass
title: MySQL 中 SELECT 与列表达式之间不写空白：紧邻一元运算符、字符串字面量、用户变量与花括号别名，绕过 select\s+ 与 select+函数 类 WAF 正则
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-select-prefix-unary-literal-waf-bypass
tags:
- sqli
- waf-bypass
- mysql
- keyword-mutation
- unary-operator
- odbc-escape
- token-separator
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1180
  verified_at: '2026-12-13T19:01:15+08:00'
  notes: 已对照原文与55张图核对；图3至图10八种select紧邻形态均已按图复核，其中图9为select~user按位取反，已把原误写的反引号形态改为~；修正无效的注入测试形态与返回值描述，并补正Oracle/MSSQL等价写法；与five-position等既有卡非同链；未实测复跑
url: /docs/web/generic/sqli/web-generic-sqli-mysql-select-prefix-unary-literal-token-bypass/
draft: false
kb_aliases:
- select+user 绕过
- SELECT 后接一元运算符
- SELECT 紧邻字符串字面量
- select{x user} ODBC 别名
- select!user
- 关键字与表达式无空白
---

## 一句话结论

MySQL 的词法不要求 `SELECT` 与后面的列表达式之间有空白：`select+user`、`select-user`、`select!user`、`select@user`、`select'user'`、`select"user"`、`select~user`、`select{x`user`}` 都能正常执行（分别是一元正号/负号、逻辑非、用户变量、字符串常量、按位取反和 ODBC 别名语法）；WAF 若用 `select\s+user`、`select\s*\(` 这类“SELECT 后必须跟空白或括号”的正则，就会被紧邻的标点破坏匹配，从而放行仍合法的注入查询。

## 原理

- **词法上关键字与表达式不需要空白**：SQL 解析器按最长 token 匹配，`SELECT` 是关键字 token，紧跟的 `+`/`-`/`!`/`~`/`@`/引号/反引号/花括号都开启一个新的表达式 token；`select+user` 等价于 `SELECT +user`（一元正号作用于列），`select-user` 是一元负号，`select!user` 是逻辑非，`select~user` 是按位取反，`select@user` 是用户变量，`select'user'`/`select"user"` 是字符串常量列。
- **花括号是 MySQL 支持的 ODBC 转义**：`{ identifier expr }` 用 identifier 作为 expr 的别名；因此 `select{x`user`} from{x `mysql`.`user`}` 既能包裹标识符、又能给表和列起别名，还让 `select `、`from ` 的空白匹配失效。
- **为什么能绕 WAF**：黑名单/正则通常假设规范写法（关键字后是空格或左括号）。插入一元运算符/字面量后，`select` 后紧跟的不是空白也不是 `(`，RHS 关键字匹配失配；数据库侧仍然把该 token 解析成一个合法列表达式，查询可执行并回显。
- **与“关键字之间插分隔符”的区别**：五位置 fuzz、`union/**/select`、`union dd(select)` 等是在两个关键字之间放注释/别名；本手法是在 `SELECT` 与列表达式之间放运算符/字面量，改变的是列表达式的书写形态，不是关键字顺序。
- **边界**：需要目标为 MySQL/MariaDB（`@var`、反引号、ODBC 花括号语法成立）；`select'user'` 在 ANSI_QUOTES 模式下双引号会变成标识符而非字符串，需按 sql_mode 选择；WAF 若先做词法归一化（把标点与关键字分离后再匹配）则失效。

## 触发条件

- 目标为 MySQL/MariaDB，存在可回显或可布尔/时间观察的注入点。
- WAF/过滤器用字面正则或子串匹配 `select` 后的空白、函数名或括号（如 `select\s+`, `select\s*\(`, `select.*user`）。
- 注入点上下文允许 UNION 或子查询（把变体放进 SELECT 列位/条件位）。

## 利用步骤

1. 本地 MySQL 逐条验证形态：`select+user`、`select-user`、`select!user`、`select@user`、`select'user'`、`select"user"`、`select~user`、`select{x`user`}`，确认均可执行并观察返回值（`+user` 返回原值，`-user` 与 `~user` 为数值/按位运算结果，`!user` 返回 1，`@user` 返回 NULL 或变量值）。
2. 在目标注入点先用 `select` 变体替换常规 `select ` 前缀测试 WAF：例如 `id=1 and (select+user())=(select+user())`，看是否从拦截变为正常响应。
3. 把变体用于实际取数：UNION 列位里写 `select+user()`/`select@@version`/`select{x`user`}`，或函数用法改为 `user/**/(/**/)`、`database%0a()`；关键字之间的其余分隔仍可叠加注释/换行技巧。
4. 若某种符号被单独过滤，换用其它符号（`+ - ! ~ @ ' " ` {}`），逐个测试直到找到未被拦且语义可用的组合。
5. 组合成完整 payload 拖库；无回显时把同样的表达式放进布尔/时间盲注条件。

## PoC

```sql
-- 本地验证（MySQL）
select+user from mysql.user limit 1;      -- 一元正号，列名 user，值 root
select-user from mysql.user limit 1;      -- 一元负号
select!user from mysql.user limit 1;      -- 逻辑非，返回 1/0
select@user from mysql.user limit 1;      -- 用户变量，NULL
select'user' from mysql.user limit 1;     -- 字符串常量
select~user from mysql.user limit 1;      -- 按位取反，结果为 18446744073709551615
select{x`user`},.7from{x`mysql`.`user`} limit 1;  -- ODBC 别名语法

-- 注入点测试形态（示例）
id=1 and (select+user())=(select+user())
id=-1 union select+user(),2,3-- -
```

说明：上述形态按原文验证结果整理，实际可用符号取决于目标 sql_mode 与 WAF；未对真实目标执行。

## 变体与关联

- 与 [[web-generic-sqli-mysql-union-syntax-mutation-bypass]]、[[web-generic-sqli-five-position-delimiter-fuzz-waf-bypass]] 的关系：那两张处理“关键字之间”的分隔符/变形全集与 fuzz 方法；本卡是 `SELECT` 与列表达式之间的运算符/字面量紧邻写法，可作为它们的前缀替代。
- 函数名与括号之间同样可插注释：`user(/**/)`、`database%0a()`，与安全狗规则 fuzz 卡 [[web-generic-sqli-safedog-comment-parser-differential-regexp]] 中的函数名隔断思路一致。
- 版本注释形态：`/*!50000select*/` 等见 [[web-generic-sqli-ai-waf-mysql-versioned-comment-bypass]]、[[web-generic-sqli-versioned-comment-newline-tamper-waf-bypass]]。
- 边界：WAF 做 SQL 解析/归一化后本手法失效；非 MySQL 需换数据库支持的等价写法（原文提到 Oracle/MSSQL 同样支持关键字前后接特殊字符，如 Oracle 的 `union select++++++-1`）。

## 检测与防御

- 检测：参数中出现 `select` 紧邻 `+`/`-`/`!`/`~`/`@`/引号/`{` 等非常规字符、`{x...}` ODBC 花括号、`select@` 用户变量形态；对同一参数反复替换同义符号（fuzz 特征）。
- 防御：WAF 先做词法/语法解析并把关键字与表达式 token 规范化后再匹配，不要依赖“关键字+空白”的字面正则；对 `SELECT` 后跟非空白标点的写法单独建模。
- 应用侧：参数化查询从根源消除注入；数据库账号最小权限，关闭详细报错。
