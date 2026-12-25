---
id: web-generic-sqli-division-null-boolean-oracle-like-binary
title: MySQL 布尔盲注：") 闭合后用 1/(case when 条件) 除零取 NULL 作 oracle，ascii 被 WAF 拦时改用 substr(...) like binary
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-division-null-boolean-blind-like-binary
tags:
- sqli
- mysql
- blind
- boolean
- waf-bypass
- like-binary
- division
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V976
  verified_at: '2026-11-20T21:07:05+08:00'
  notes: 已对照原文与 12/12 图核对（含 04 源码放大）：p_card() 中 input('card') 直接拼入 where('p_card=', '"'..'"')（图 04），确认双引号闭合上下文，')' 与 --+ 的用法与原文 payload 一致；图 07 card=1")/(case when 3>1 then 1 else 0 end)+--+ 返回数据行，图 09 Intruder 仅在 payload=14 时响应长度 558（其余 252），对应图 08 枚举出 length(user())=14，与除零 NULL 布尔 oracle 描述吻合；like binary 替代被拦 ascii/char 的写法与正文一致。小差异：原文 SQL 包裹为 where 生成的双引号+括号，卡内 原理写 card = ('$card') 为形如示意，不影响 payload 与 oracle；PoC 未在本机执行。
url: /docs/web/generic/sqli/web-generic-sqli-division-null-boolean-oracle-like-binary/
draft: false
kb_aliases:
- 除零盲注
- 1/(case when) oracle
- like binary 盲注
- ascii 被 WAF 拦截
- ThinkPHP 业务系统 card 注入
---

## 一句话结论

注入点把参数包在引号/括号里时，用 `1")` 闭合字符串与右括号、`--+` 注释剩余 SQL，再把条件写成 `1/(case when <条件> then 1 else 0 end)`：条件真时 1/1 返回行、条件假时 1/0 得到 NULL 使 WHERE 不成立，以“页面有无数据”的差异构建布尔盲注；当 WAF 拦截 `ascii()` 时，用 `substr(user(),1,1) like binary 'a'` 做大小写敏感的逐字符比较即可继续注出数据。

## 原理

- 闭合：业务 SQL 形如 `... card = ('$card')`（引号+括号包裹），传 `1")` 可同时闭合字符串与右括号，再用 `--+`（或 `#`）注释掉模板剩余部分，使后续表达式进入 SQL 语法。
- 除零 oracle：`/ (case when 条件 then 1 else 0 end)` 中条件真 → 除以 1 = 1，WHERE 成立返回数据；条件假 → 除以 0 在 MySQL 中返回 NULL（非严格模式为警告），WHERE 不成立、无数据返回。应用页面“有个人数据/无数据”的差异即布尔信号，无需 sleep 也不依赖报错回显。
- 字符比较：默认 collation 下字符串比较大小写不敏感，`like binary` 强制按二进制（大小写敏感）比较；在 `ascii()` 被 WAF 拦截、`char()` 等函数受影响时，`substr(user(),1,1) like binary 'a'` 仍可逐字符判断。
- 为什么成立：条件完全由攻击者构造，除法把布尔值映射为“行是否返回”的可观测差异；`length()`、`substr()` 与 `like binary` 不在目标 WAF 黑名单内。
- 目标为 ThinkPHP 5.0.5 二次开发业务系统；多处查询均为直接拼接、无过滤（文中称注入点很多）。

## 触发条件

- 存在字符串上下文 SQL 注入，且注入值被引号/括号包裹（可用 `")` 闭合）。
- WAF 拦截 `ascii()` 等函数/关键字，但放行 `case when`、`substr`、`like binary`、`--+`。
- 页面在“查询命中”与“查询为空/无数据”时有可区分响应（数据字段、长度或状态）。
- 后端为 MySQL。

## 利用步骤

1. 正常传参拿到个人数据，确认 `card` 参数有回显/有数据状态可作真值基线。
2. 构造 `card=1")/(case when length(user())=14 then 1 else 0 end)+--+`，遍历长度值观察页面差异，确定 `user()` 长度（本例 14）。
3. 逐字符注入：`card=3")/(case when substr(user(),1,1) like binary 'a' then 1 else 0 end)+--+`，按字符集枚举，条件真时页面返回数据、假时为空/NULL。
4. 同理枚举 `database()`、表名、管理员口令哈希等；`ascii()` 被拦时始终用 `substr(...) like binary '<字符>'`。
5. 提取到足够信息（如管理员用户名/哈希）后离线破解或继续扩大注入面。

## PoC

```http
POST /index/index/p_card.html HTTP/1.1
Content-Type: application/x-www-form-urlencoded

card=1")/(case when length(user())=0 then 1 else 0 end)+--+
```

```http
POST /index/index/p_card.html HTTP/1.1
Content-Type: application/x-www-form-urlencoded

card=3")/(case when substr(user(),1,1)like binary 'a' then 1 else 0 end)+--+
```

```text
# 逻辑等价示意
条件真: 1/(case when cond then 1 else 0 end) -> 1/1 -> 行返回
条件假: 1/(case when cond then 1 else 0 end) -> 1/0 -> NULL -> 无行
```

## 变体与关联

- 除法 oracle 可换成 `exp(710-(条件))` 溢出、`if(条件,sleep(3),0)` 时间盲注等，见 [[web-generic-sqli-mysql-exp-710-boolean-oracle]]。
- `like binary` 可换 `regexp binary`、`strcmp` 等大小写敏感比较；闭合符号按实际 SQL 结构调整（`'`、`")`、`\` 等）。
- 与 [[web-generic-sqli-paren-filter-cartesian-union-where-blind]] 的区别：本卡不依赖小括号被过滤，而是用除法 NULL 作布尔信号。
- 边界：WAF 若拦截 `case`/`substr`/`like binary`/`--+` 组合，或页面无差异响应、MySQL 严格模式把除零升级为错误且应用统一报错，则需换 oracle。

## 检测与防御

- 检测：同一参数高频请求且 payload 含 `")/`、`case when`、`like binary`、`--+`、`substr(user()`；响应在“有数据/无数据”间规律交替；访问日志出现被 WAF 记录的 ascii 尝试后改为 like binary。
- 防御：参数化查询/严格类型转换（intval）；统一错误与空结果响应，避免布尔差异；WAF 覆盖除零表达式与 `like binary` 组合；数据库账号最小权限。
