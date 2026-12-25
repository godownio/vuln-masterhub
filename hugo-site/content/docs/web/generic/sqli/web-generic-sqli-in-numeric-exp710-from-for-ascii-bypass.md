---
id: web-generic-sqli-in-numeric-exp710-from-for-ascii-bypass
title: 数字型 IN() 注入遇逗号过滤与单引号转义：CASE WHEN exp(710) 错误 oracle + substr FROM FOR + ascii() 免引号注出库名
type: scenario
domain: web
path: web/generic/sqli
technique: sqli-in-numeric-exp710-from-for-ascii-bypass
tags:
- sqli
- mysql
- error-based
- boolean
- exp
- waf-bypass
- comma-bypass
- ascii
- source-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1064
  verified_at: '2026-12-11T13:06:11+08:00'
  notes: 已对照原文与15图核对：in($id)上下文与11)闭合（图1-3）、exp(710)真假oracle（图4-7）、substr逗号报错与from/for本地+实战对比（图8-11）、引号转义后ascii十进制比较（图12-13）、Intruder与ASCII转换工具（图14-15）均一致；卡片PoC按图5报错SQL补全了末尾闭合括号，库名本身原文打码故示例值仅示意；无来源URL泄漏；原文未标组件版本未设affected_versions
url: /docs/web/generic/sqli/web-generic-sqli-in-numeric-exp710-from-for-ascii-bypass/
draft: false
kb_aliases:
- IN($id) 数字型注入
- id in (11) 闭合
- CASE WHEN exp(710) 报错 oracle
- substr from for 代替逗号
- ascii() 免引号比较
- 单引号被转义 注入
- 逗号被过滤 SQL注入
---

## 一句话结论

目标把 id 参数直接拼进 `select * from xlz where id in ($id);` 且会回显 SQL 报错；当单引号被转义、逗号被过滤时，用 `11)` 闭合 IN 括号，以 `CASE WHEN(条件) THEN 1 ELSE exp(710) END` 把布尔条件变成"报错/不报错"的 oracle，字符串函数改用 `substr(database() from N for M)` 无逗号写法、字符比较改用 `ascii(...)=十进制` 免引号写法，即可二分长度并逐字符注出库名。

## 原理

- **注入点上下文**：页面报错信息中出现 `in('')`，说明后端把用户输入直接拼进 `select * from xlz where id in ($id);`。`$id` 是数字型位置，但原样式右括号仍可闭合：输入 `11)` 使语句变为 `in (11)`，后续再拼接 `AND (...)`。
- **错误回显 + 引号转义**：单引号被转换为 `\'`（反斜杠转义），且单引号、双引号、反斜杠都会触发报错，说明存在字符串转义函数且报错信息回显 SQL 语句；因此所有需要字符串字面量的写法（如 `database()='xlz'`、`substr(...,1,1)='a'`）都不可用。
- **exp(710) 错误 oracle**：`CASE WHEN (条件) THEN 1 ELSE exp(710) END` 在条件为真时返回 1、查询正常；条件为假时执行 `exp(710)`，DOUBLE 溢出（`exp(709)` 约 8.2e307 正常，`exp(710)` 超上限）抛错，页面报错。真/假对应"正常/报错"两种响应，构成布尔 oracle，无需 union 回显。
- **逗号过滤的绕过**：`substr(database(),1,1)` 因逗号被过滤而报错；改用 SQL 标准 `substr(str FROM pos FOR len)` 语法（`substr(database() from 1 for 1)`），用 from/for 关键字分隔参数，等价且不含逗号。
- **引号转义的绕过**：不能用 `='a'` 比较字符，改为 `ascii(substr(...))=97` 的十进制比较；`ascii()` 参数是表达式而非字符串字面量，全程不需要引号。
- **二分提取**：长度判断用 `CASE WHEN(length(database())>N)` 之类无引号条件；库名逐字符用 `ascii(substr(database() from N for 1))` 与猜测值比较，`exp(710)` 报错与否给出每一位。
- **URL 编码**：浏览器/代理发包时空格常写为 `+`（原文 payload 中 `+` 即空格），服务端解码后仍是合法 SQL。

## 触发条件

- 数字型拼接注入（如 `IN($id)`），能通过数字 + 右括号闭合原括号；
- 应用回显数据库错误（至少能区分报错/正常两种响应）；
- 存在单引号转义/过滤与逗号过滤；
- 后端为 MySQL 且 `exp()` 溢出行为可用，查询函数（`substr`、`ascii`、`length`、`database`）未被拦截。

## 利用步骤

1. 触发报错确认上下文：出现 `in('')` 或类似片段，判断原语句为 `where id in ($id)`，构造 `11)` 闭合。
2. 确认 oracle：提交 `11) AND (CASE WHEN (1=1) THEN 1 ELSE exp(710) END)`（注意 AND 括号与 CASE 的闭合）应正常，`1=2` 应报错。
3. 二分法测长度：把条件换成 `length(database())>N`，观察报错变化，得到库名长度（原文为 14）。
4. 发现 `substr(database(),1,1)` 报错，改用 `substr(database() from 1 for 1)`。
5. 发现不可用引号，改为 `ascii(substr(database() from N for 1))=M` 的十进制比较，逐位二分/枚举出库名字符。
6. 拼接完整库名，必要时继续用同法注出表名、列名与数据。

## PoC

```http
# 1) oracle 验证（+ 为空格；末尾 ) 闭合 AND(...)）
GET /path?id=11)AND(CASE+WHEN(1=2)+THEN+1+ELSE+exp(710)+END) HTTP/1.1
#    条件假 → exp(710) 溢出 → 页面报错；1=1 时正常

# 2) 长度二分
GET /path?id=11)AND(CASE+WHEN(length(database())>14)+THEN+1+ELSE+exp(710)+END) HTTP/1.1

# 3) 逗号过滤绕过 + 免引号字符比较（取库名第 1 位）
GET /path?id=11)AND(CASE+WHEN(ascii(Substr(database()+from+1+for+1))=120)+THEN+1+ELSE+exp(710)+END) HTTP/1.1
```

```text
# 原文实测：库名长度 14；以 ascii(Substr(database() from N for 1))=十进制 逐位判断，
# 最终注出库名。
```

## 变体与关联

- exp 报错族的其他方向：`exp(~(select ...))` 把子查询结果带进错误信息（报错回显数据）；`if(cond, exp(710), 1)` 与 `CASE WHEN` 为等价错误 oracle。库内已有 exp(710) 布尔 oracle（rlike/hex 绕过）与 exp(~) dump 卡，本卡差异是数字型 IN 上下文 + 逗号过滤 FROM FOR + 单引号转义 ascii 免引号。
- 逗号过滤的其他替代：`substring(str from pos for len)`、`mid`、`left/right` 组合、`limit offset`、多参数函数改用 `concat_ws` 等。
- 引号被转义/过滤的其他替代：`ascii()/ord()` 十进制、`hex()`/`0x…`、`char()` 拼接、`regexp`+十六进制。
- 报错被关闭时，同样的 CASE WHEN 可改为时间盲注（`sleep`/`benchmark`）或布尔内容差异。

## 检测与防御

- 检测：请求参数出现 `exp(71`、`case when`、`substr(... from ... for ...)`、`ascii(` 与递增十进制常量；同一参数在正常/报错响应间规律交替；错误页面泄露 SQL 语句本身也是强信号。
- 防御：参数化查询/预编译；数字型参数做类型转换；关闭生产环境详细数据库错误；WAF 覆盖 `exp(`、`from...for`、`ascii(` 组合；数据库账号最小权限。
