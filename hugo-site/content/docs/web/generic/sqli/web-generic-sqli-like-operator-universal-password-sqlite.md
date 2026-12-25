---
id: web-generic-sqli-like-operator-universal-password-sqlite
title: SQL 注入 OR 被过滤时的 LIKE 万能密码：SQLite 下 admin' like '%' -- 借比较运算符同优先级左结合恒真绕过登录
type: scenario
domain: web
path: web/generic/sqli
technique: like-operator-universal-password-sqlite
tags:
- web
- sqli
- sqlite
- universal-password
- like
- login-bypass
- filter-bypass
- operator-precedence
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1417
  verified_at: '2026-12-20T10:03:00+08:00'
  notes: 已对照原文与截图核对：机制、前提、步骤与 PoC 一致；无未验证点
url: /docs/web/generic/sqli/web-generic-sqli-like-operator-universal-password-sqlite/
draft: false
kb_aliases:
- LIKE 万能密码
- admin' like '%' --
- OR 被过滤改用 like
- SQLite like 注入
- 黑名单过滤 OR 绕过
- 比较运算符同优先级左结合
---

## 一句话结论

登录接口的后端 SQL 为 `SELECT 1 FROM users WHERE name='$username' AND password='$password'`，校验只用一个正则拦截“引号后跟 OR”的注入；当 `OR` 被拦时改用 `LIKE` 运算符：SQLite 中 `=` 与 `LIKE` 同优先级且左结合，用户名填 `admin' like '%' --` 会被求值为 `(name='admin') LIKE '%'`，布尔结果转成文本 `'1'`/`'0'` 都匹配 `%`，整个 `WHERE` 对任意行恒真，空密码也能登录成功。

## 原理

- **注入点与黑名单**：`$query = "SELECT 1 FROM users WHERE name='$username' AND password='$password'";` 直接拼接。过滤逻辑是 `preg_match("/.*['\"].*OR.*/i", $username)`，命中就输出 "SQLi detected." 而不执行——它只检测“引号 + OR 关键字”这一种写法。
- **过滤正则本身还有漏洞**：源码里 `$user_match = preg_match($pattern, $username); $password_match = preg_match($pattern, $username);` 两次都检查了 `$username`，`$password` 从未被检查；即使不绕过用户名过滤，也可直接把注入放进 password 字段（如 `password=x' or '1'='1`，`AND` 优先于 `OR` 后变成 `(name='…' AND password='x') OR ('1'='1')` 恒真）。
- **用 LIKE 替代 OR**：payload `admin' like '%' --` 不含 `OR` 关键字，引号后是 ` like`，正则不命中，进入执行。SQL 变成 `SELECT 1 FROM users WHERE name='admin' like '%' -- ' AND password=''`，`--` 把后面的 `' AND password=''` 注释掉。
- **为什么恒真**：SQLite 的比较运算符 `=`、`==`、`!=`、`IN`、`LIKE`、`GLOB` 等处于同一优先级且左结合，所以 `name='admin' like '%'` 按 `(name='admin') LIKE '%'` 求值。`name='admin'` 返回 `1` 或 `0`，数字被转成文本 `'1'`/`'0'` 后都能匹配通配符 `%`（`%` 匹配任意长度字符串），因此对每一行都是真；`SELECT 1 FROM users` 只要有任意用户就返回一行，程序判定登录成功。
- **与 MySQL 的差异**：MySQL 中 `LIKE` 优先级高于 `=`，同样写法会解析成 `name = ('admin' like '%')` → `name = 1`，对非数字用户名不成立；所以本写法在 SQLite 上天然成立，在其他库需按运算符优先级另选 payload（例如把 `LIKE` 结果与列比较）。
- **为什么“like '%'”能当万能密码**：它不校验密码、不依赖知道具体用户名（`admin` 也可换成任意前缀，如 `x' like '%' --`，因为 `(name='x') LIKE '%'` 同样恒真），只要返回第一行即可通过认证。

## 触发条件

- 后端为 SQLite（`new SQLite3($database_file)` 等），登录查询用字符串拼接，用户输入未参数化。
- 过滤是简单正则/黑名单，只拦 `OR` 之类关键字，未覆盖 `LIKE`、`GLOB` 等运算符。
- 登录成功判定只看查询是否返回行（如 `$row = $result->fetchArray(); if ($row) 登录成功`）。
- 存在至少一个用户行（任意用户名即可）。

## 利用步骤

1. 读登录页源码 / 报错信息，确认拼接 SQL 结构、过滤正则（拦截 `['"]` 后出现 `OR`）与数据库类型（SQLite）。
2. 用正常账号确认过滤提示：用户名填 `admin' or '1'='1` 会被拦（“SQLi detected.”）。
3. 换成不出现 OR 的运算符：用户名填 `admin' like '%' --`（或 `admin' like '%' -- ` 带空格），密码留空/随意，提交。
4. 观察响应：返回登录成功/后台页面即绕过；若页面用 `-- ` 注释失败，可试 `#`（MySQL）或把 `--` 后补空格。
5. 也可在 password 字段注入（源码漏检 password）：`password=x' or '1'='1`。
6. 进入后台后按授权范围验证功能，结束恢复/报告。

## PoC

```http
POST /login.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=admin%27%20like%20%27%25%27%20--%20&password=&debug=0
```

等价 SQL：

```sql
SELECT 1 FROM users WHERE name='admin' like '%' -- ' AND password=''
-- SQLite 解析为 (name='admin') LIKE '%'，结果为真
```

## 变体与关联

- **运算符替换**：`LIKE '%'`、`GLOB '*'`、`NOT NULL` 等不依赖 `OR` 的恒真写法；`admin' like '%' --` 与 `admin' like 'a%' --` 等价（左值为 0/1 都匹配）。
- **字段漏检**：过滤代码只检查 username、不检查 password 时，改为 `password=x' or '1'='1`。
- **与 MySQL LIKE 优先级卡的区分**：[[web-generic-sqli-mysql-like-precedence-boolean-universal-column-oracle]] 讲的是 MySQL 中 `col=('x' like 0)` 型的 like 万能密码；本卡是 SQLite 比较运算符同优先级左结合使 `(name='admin') LIKE '%'` 恒真，二者依赖的求值顺序相反。
- **关联**：[[web-generic-sqli-login-username-comment-universal-password]]（注释符万能密码）、[[web-generic-sqli-blind-filter-bypass-functions]]（OR/AND 被过滤时的替代原语集合）。
- **边界**：查询改为参数化/预编译、或过滤覆盖所有运算符与通配符（应做语法级检测而非黑名单）时失效。

## 检测与防御

- **修复**：所有查询使用参数化语句（`SQLite3::prepare` + `bindValue`）；不要用字符串拼接后 `query()`。
- **过滤**：黑名单只能抬高成本，不能作为安全边界；至少不要把“引号 + OR”当完整规则。
- **检测**：登录请求参数中出现 `like`、`glob`、`--`、`%` 与引号组合；同 IP 短时间内多次尝试 `' OR`/`' LIKE` 类 payload；SQL 错误日志中出现 `LIKE` 紧接比较表达式的异常语法。
- **加固**：统一错误提示，不暴露 SQL 结构；对登录失败做速率限制；监控异常登录成功（空密码、非预期来源）。
