---
id: web-generic-sqli-login-paren-space-mid-from-for-time-blind
title: 登录 SQL 注入空格与逗号被过滤：括号替代空格 + mid(...from...for...) 免逗号，sleep 条件时间盲注拖库
type: scenario
domain: web
path: web/generic/sqli
technique: login-sqli-parenthesis-whitespace-mid-from-for-time-blind
tags:
- sqli
- mysql
- login
- blind-injection
- time-based
- waf-bypass
- whitespace-filter
- comma-filter
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1027
  verified_at: '2026-12-10T05:10:12+08:00'
  notes: 已对照原文与图05/06/07核对：登录注入用括号代空格、mid((select database())from(1)for(1))免逗号、sleep(ascii(...)>N)时间盲注，脚本二分拖出double_check与账号密码，机制与结果一致；dedup同族登录盲注卡均related非同链。原文未标注组件版本，未设affected_versions；卡内PoC的(select(database()))与原文(select database())为等价写法；未复跑PoC
url: /docs/web/generic/sqli/web-generic-sqli-login-paren-space-mid-from-for-time-blind/
draft: false
kb_aliases:
- 空格过滤用括号绕过
- 逗号过滤 mid from for 绕过
- sleep(ascii(mid(...))) 时间盲注
- 登录点时间盲注拖二次验证码
---

## 一句话结论

登录接口拼接单引号 SQL 且同时过滤了空格与逗号时，可以用括号充当词法分隔（`or(`、`sleep(`、`mid((select ...))`）替代空格，用 MySQL 标准的位置式写法 `mid(str from N for 1)` 替代需要逗号的 `mid(str,N,1)`，再用 `sleep(ascii(...)>N)` 构造「条件为真才延迟 1 秒」的时间 oracle，二分逐位拖出库名、表名、列名与二次验证码。

## 原理

- **注入点形状**：登录查询把用户名/密码直接拼进 `WHERE username='$u' AND password='$p'`；用户名处单引号未过滤，`admin'` 提前闭合字符串，`#` 注释掉剩余部分。
- **空格过滤的等价物**：SQL 词法层只需要 token 边界，不要求是空格字符。`or(` 中左括号紧贴 `or` 也能分词；函数调用本身 `sleep(...)`、嵌套 `mid((select ...))` 都不需要空格。把每个原本的空格换成「括号开合」即可得到完全无空格的表达式。
- **逗号过滤的等价物**：MySQL 同时支持 `MID(str, pos, len)` 与 SQL 标准 `MID(str FROM pos FOR len)`，后者不含逗号；`LIMIT n OFFSET m` 同理。`information_schema` 子查询整段放进 `mid((select ...)from(N)for(1))` 即可逐位取值。
- **时间 oracle**：`SLEEP()` 返回 0（或 NULL 时立即返回），`ascii(...)>N` 为真时执行 `sleep(1)`、为假时 `sleep(0)`，服务端响应时间差约 1 秒即可判定条件真假；对 ASCII 值做二分即可逐字符还原任意字符串。
- **为什么成立**：过滤器在字符层面删除/拦截空格与逗号，但 SQL 语法本身存在无需这两个字符的等价写法；只要注入点、引号、注释符和 `sleep/ascii/mid` 仍可用，黑名单就补不上所有等价语法。

## 触发条件

- MySQL 后端，登录（或任意查询参数）以单引号字符串拼接，未使用预处理语句。
- 过滤器拦截空格（0x20）与逗号，但未拦单引号、`#`/`--`、括号、`information_schema` 等。
- `SLEEP`、`ASCII`、`MID` 等函数未被禁用；请求到响应的时延可观察（无回显也能用时间差）。
- 目标库账号可读 `information_schema`（默认成立）。

## 利用步骤

1. 在用户名处提交 `admin'#`，确认单引号闭合与注释生效；再测空格/逗号是否被拦（含空格与不含空格的对照请求）。
2. 构造无空格、无逗号的探测式：`admin'or(sleep(1))#` 应稳定延迟约 1 秒，确认时间 oracle 可用。
3. 用二分法逐位取库名：`admin'or(sleep(ascii(mid((select(database()))from(1)for(1)))>N))#`，每轮根据响应是否 >1s 调整上下界。
4. 依次把子查询换成 `group_concat(table_name) from information_schema.tables where table_schema=database()`、`group_concat(column_name) from information_schema.columns where table_schema=database()`，再换成目标表字段（如二次验证码 `double_check` 与用户密码表）。
5. 解出验证码与账号密码后正常登录；若登录后仍有命令执行点，可继续利用（见关联的写马卡）。

## PoC

```sql
-- 逐位判定库名第 1 个字符 ASCII 是否 > 108，成立则 sleep 1 秒
admin'or(sleep(ascii(mid((select(database()))from(1)for(1)))>108))#
```

```sql
-- 表名/列名枚举（同样无空格、无逗号）
admin'or(sleep(ascii(mid((select(group_concat(table_name))from(information_schema.tables)where(table_schema=database()))from(N)for(1)))>M))#
```

```python
# 二分脚本骨架：每轮只改 N 与比较值 M，响应耗时 >1s 视为真
payload = "admin'or(sleep(ascii(mid((select({}))from({})for(1)))>{}))#"
# subquery 依次为 database()、表名/列名/字段的 select 子查询
```

原文据此拖出二次验证码 `double_check` 与账号密码，随后完成登录。

## 变体与关联

- 空白替代的其它写法：`%09`/`%0a`/`%0b`/`%0c`/`%0d`、`/**/`、括号（本卡）；若过滤的是 Tab 而非空格，则反过来用空格或括号。
- 逗号替代：`substr(... FROM ... FOR ...)`、`left/right`、`limit n offset m`、`substring_index`。
- 时间替代：`sleep` 被禁时用 `benchmark`、`get_lock` 或笛卡尔积，见 [[web-generic-sqli-blind-filter-bypass-functions]]；布尔 oracle 变体见 [[web-generic-sqli-boolean-blind-parenthesis-closure-discovery]]。
- 同族不同滤集：登录框空格用 `%09`、逗号用 `substr from for`、引号被 ban 用反斜杠吞引号并走布尔 `like` 的写法见 [[web-generic-sqli-login-quote-escape-tab-substr-from-for-ascii-blind]]；本卡滤集是「空格+逗号」且引号可用，走时间盲注，PoC 与环境不同。
- 边界：预处理语句、对空格/括号/逗号统一归一化后再做语义检测、禁用 `sleep` 且限制查询耗时、或注入点被 `intval` 强转时失效。

## 检测与防御

- **修复**：登录查询一律参数化/预处理，禁止字符串拼接；不要以字符黑名单作为 SQL 注入防护。
- **加固**：数据库账号最小权限（禁止读 `information_schema` 不必要部分、禁用 `FILE`）；设置语句超时；对登录失败高频请求限速。
- **检测**：请求体中出现 `from(1)for(1)`、`sleep(ascii(mid`、`or(` 紧贴、`information_schema` 与无空格长表达式；同一 IP 大量登录请求且响应时间呈规律性 1 秒阶梯。
