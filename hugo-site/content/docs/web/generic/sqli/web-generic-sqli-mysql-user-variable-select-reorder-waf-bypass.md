---
id: web-generic-sqli-mysql-user-variable-select-reorder-waf-bypass
title: MySQL 用户变量 @var:= 重排 select…from 与 union 顺序，绕过 WAF 对 union select from 组合的拦截
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-user-variable-select-reorder-waf-bypass
tags:
- web
- sqli
- mysql
- waf-bypass
- user-variable
- union
- keyword-reorder
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1540
  verified_at: '2026-12-22T16:40:52+08:00'
  notes: 已对照原文核对：payload id=1|@pwd:=(select username from users where id=4)/*ddd*/union/*ddd*/select null,@pwd 与用 /*ddd*/union/*ddd*/select 拆开 union 与 select 均与原文一致；已修正规则探测结论的出处归属（该探测结论出自同篇另一云 WAF 案例，本案例原文表述为过滤 union+select+from）。原文截图未下载，未实测复现。
url: /docs/web/generic/sqli/web-generic-sqli-mysql-user-variable-select-reorder-waf-bypass/
draft: false
kb_aliases:
- '@pwd:= 绕过 WAF'
- MySQL 自定义变量绕过 union select from
- '@var:=(select from) union select'
- 用户变量赋值 重排注入
- select+from+union 顺序
- id=1|@pwd:=
---

## 一句话结论

当 WAF 按「union+select+from」这类连续关键字组合拦截时，可用 MySQL 用户变量把含 `from` 的子查询提前赋值：`@pwd:=(select username from users where id=4)`，再用 `/*ddd*/union/*ddd*/select null,@pwd` 回显变量——这样 `select…from` 出现在 union 之前、union select 之后不再接 from，WAF 的组合规则不再命中，注入照常执行。

## 原理

- **WAF 的规则形态**：这类 WAF 对「关键字 + 空白」的相邻组合做匹配（本案例原文表述为『过滤了 union+select+from』；同篇另一云 WAF 案例的探测结论为 `union+select` 拦截、`select+from` 拦截、`union+from` 不拦截），一条正常的 `union select … from …` 语句会整段命中。
- **用户变量提前求值**：MySQL 支持用户变量赋值 `@var := expr`，在 SELECT 中求值并保存。把需要 `from` 的子查询放到 union 之前执行：`@pwd:=(select username from users where id=4)`，随后在 union 的列里直接引用 `@pwd`，整条语句里就不再出现「union select … from」的相邻组合。
- **拆开 union 与 select**：由于回显变量仍需要 `union select`，原文用 `/*ddd*/union/*ddd*/select` 在 union 与 select 之间插注释（MySQL 视注释为空白），使 union+select 的邻接匹配失配。
- **原 payload 形态**：`id=1|@pwd:=(select username from users where id=4)/*ddd*/union/*ddd*/select null,@pwd`。`|` 为位或运算符，用于把赋值表达式接在 `1` 之后（原文未解释该处求值细节）；核心是赋值表达式先于 union 求值、union 列只引用变量。
- **本质**：WAF 用静态的相邻关键字组合匹配，而 SQL 语义允许用变量赋值改变「select…from」与「union select」的先后与组合关系，属于语义重排类绕过。

## 触发条件

- 目标为 MySQL（支持用户变量 `@var := expr`），存在可回显（或可布尔/时间观察）的 SQL 注入点。
- WAF 对 `union select`、`select from` 等相邻关键字组合做拦截（原文案例为某云 WAF，表述为『过滤了 union+select+from』；同篇另一云 WAF 案例探测到 `union from` 组合不拦截）。
- 能使用注释 `/*...*/` 拆开 union 与 select。
- 原文测试环境为 Windows Server 2008 + Apache + PHP + MySQL（版本未标注）。

## 利用步骤

1. 探测 WAF 规则：确认 `union+select`、`select+from` 等相邻组合被拦（原文案例表述为『过滤了 union+select+from』；可一并确认 `union+from` 是否放行）。
2. 把含 from 的子查询用用户变量提前求值：`@pwd:=(select username from users where id=4)`。
3. 用 `/*ddd*/union/*ddd*/select null,@pwd` 回显变量；按需把子查询换成取 password 等字段。
4. 列数或类型不符时调整 union 的列与占位值。

## PoC

```text
id=1|@pwd:=(select username from users where id=4)/*ddd*/union/*ddd*/select null,@pwd
```

（原文 Bypass Payload；原文以截图展示回显，截图未随文下载。）

## 变体与关联

- 变体：子查询可换成 `(select password from users where id=1)` 等任意取数表达式；`/*ddd*/` 可换其他注释串；用户变量也可用于承接函数结果。
- 关联：[[web-generic-sqli-safedog-ord-boolean-user-variable-function-bypass]]（`@s:=` 承接 database()/user() 绕过函数名过滤）、[[web-generic-sqli-mysql-union-syntax-mutation-bypass]]（union select 语法变形合集）、[[web-generic-sqli-mysql-select-prefix-unary-literal-token-bypass]]（SELECT 后紧邻用户变量等写法）。
- 边界：需要 MySQL 用户变量语法；WAF 若对 `:=`/`@` 变量或整句做词法/语义分析则失效；原文未给出受影响 WAF 版本。

## 检测与防御

- WAF/网关：不要只匹配相邻关键字组合；对 `:=`、`@` 用户变量赋值与 union 的组合做检测；对注释剥离后的语句做词法/语义分析。
- 服务端：参数化查询，避免拼接。
- 检测特征：参数中出现 `:=`、`@变量` 与 `union/*...*/select` 混排；`union select` 之后列中出现 `@` 变量。
