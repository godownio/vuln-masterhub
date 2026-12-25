---
id: web-generic-sqli-session-username-db-value-second-order-or-one
title: 二次注入：注册 username 经 addslashes 入库后还原为 `admin' or 1#`，登录把数据库回读值写入 `$_SESSION['username']`，user.php 直接拼进 `WHERE username='...'` 查出全部文章
type: scenario
domain: web
path: web/generic/sqli
technique: session-username-db-value-second-order-injection
tags:
- sqli
- php
- second-order
- session
- username
- addslashes
- mysql
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1326
  verified_at: '2026-12-16T16:54:52+08:00'
  notes: 已对照原文与图01-02核对：注册 addslashes 入库后还原为 admin' or 1#、登录后 session username 回读、user.php WHERE username='{$_SESSION['username']}' 拼出 username='admin' or 1# 查出全部文章（图02 登录态 admin' or 1# 列出全部文章）均属实；stripos union 过滤器存在；无 CVE/版本；未执行 PoC。
url: /docs/web/generic/sqli/web-generic-sqli-session-username-db-value-second-order-or-one/
draft: false
kb_aliases:
- 二次注入 session username
- 注册用户名二次注入
- admin' or 1# 二次注入
- $_SESSION username 拼接 SQL
- login 回填 username 二次注入
- 用户表二次注入
---

## 一句话结论

注册/登录接口用 `addslashes($_POST['username'])` 转义后再拼 SQL，但注册时入库的单引号在 MySQL 中还原为原始字符；登录成功后 `$_SESSION['username'] = $row['username']` 把**数据库回读的原始值**存入 session，随后 user.php 用 `"SELECT * FROM posts WHERE username='{$_SESSION['username']}'"` 直接拼接——攻击者注册用户名 `admin' or 1#` 并以该用户名登录，第二条查询就变成 `username='admin' or 1#`，返回所有用户的文章（二次注入）。

## 原理

- **第一段（写入）**：注册代码 `$username = addslashes($_POST['username']); $password = md5($_POST['password']);` 后执行 `INSERT INTO users VALUES('{$username}', '{$password}')`；`addslashes` 把 `'` 变成 `\'`，这次 INSERT 语法合法、没有注入。MySQL 解析字符串字面量时会把 `\'` 还原为 `'`，所以**存进 `username` 列的值是原始 `admin' or 1#`**（含单引号）。
- **第二段（读取）**：登录代码同样 `addslashes` 输入后查 `SELECT * FROM users WHERE username = '{$username}'`，匹配到我们注册的行、密码核对通过后执行：
  ```php
  $_SESSION['login'] = 1;
  $_SESSION['username'] = $row['username'];   // 来自数据库的原始 admin' or 1#
  ```
- **第三段（再次拼接）**：登录后页面执行 `$sql = "SELECT * FROM posts WHERE username='{$_SESSION['username']}';";`，session 里的值不再转义，拼出
  `SELECT * FROM posts WHERE username='admin' or 1#';`
  `'admin'` 闭合字符串、`or 1` 恒真、`#` 注释掉尾部 `'`，于是查出 posts 表所有用户（含他人）的文章——原文截图在名为 `admin' or 1#` 的登录态下显示了全部文章。
- **为什么成立**：addslashes 的保护只对“当次拼接”有效，不会改变落库后的字节；应用从数据库/ session 取出值后把它当“可信数据”直接拼接，二次信任边界失守。
- **过滤器**：注册与登录都只检查 `stripos($username, 'union') !== False` 就拦截——“union”关键字被禁，但 `or 1#` 不含 union，照样成立。

## 触发条件

- 应用有“用户可控字段经转义写入数据库 → 回读值写入 session/变量 → 再未转义拼进另一条 SQL”的链路（本例：注册 username → 登录回填 session → 文章列表查询）；
- 第一段允许攻击者控制该字段（开放注册）且写入成功；
- 回读值在第二阶段进入 SQL 且没有重新转义/参数化；
- 过滤只按关键字（如 union）匹配、未对引号做二次处理。

## 利用步骤

1. 读注册代码：`addslashes($_POST['username'])` + `INSERT INTO users VALUES('{$username}', '{$password}')`；读登录代码：成功后 `$_SESSION['username'] = $row['username']`；读登录后查询：`WHERE username='{$_SESSION['username']}'`。
2. 注册一个用户名 `admin' or 1#`（不含 union，绕过 `stripos` 检查），密码自定。
3. 用同一用户名 `admin' or 1#` 和自定密码登录（登录输入的 addslashes 转义后仍能匹配库里存储的原始 `admin' or 1#` 行，且 password 与 md5 一致）。
4. 登录后访问用户页，后端拼出 `SELECT * FROM posts WHERE username='admin' or 1#'`，页面列出所有用户的文章（原文截图即 `admin' or 1#` 登录态下显示全部 posts）。
5. 进一步可用 `or updatexml(...)`/布尔/时间条件读取其他数据，或换成 `' union select ...`（union 被拦时用其它语法）。

## PoC

```http
POST /register.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin%27+or+1%23&password=p@ss
```

```http
POST /login.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin%27+or+1%23&password=p@ss
```

```php
// 登录成功后
$_SESSION['username'] = $row['username'];   // = admin' or 1#

// user.php
$sql = "SELECT * FROM `posts` WHERE username='{$_SESSION['username']}';";
// 实际执行：SELECT * FROM `posts` WHERE username='admin' or 1#';
```

## 变体与关联

- 变体：把 session/回读字段换成交互式功能里的其他字段（昵称、邮箱、地址、订单备注）同样成立；`#` 在 MySQL 注释到行尾，也可用 `-- `（MySQL 要求空格）。
- 变体：`stripos($username,'union')` 只挡 union，可用 `or 1#`、`and if(...,sleep(...),0)` 或注释截断。
- 关联：[[web-generic-sqli-second-order-injection]]（二次注入通用原理卡）；[[web-generic-sqli-stripslashes-cancel-addslashes]]（入库转义被 stripslashes 抵消的另一类）；[[web-generic-sqli-insert-htmlspecialchars-single-quote-tuple-values-readback]]（同文章的第一段：INSERT 注入拿 admin 口令）。
- 边界：若回读值在 session 里被再次转义、第二阶段用了参数化/整型转换，或登录时用户键入的转义串无法匹配存储值（碰撞失败）则不成立。

## 检测与防御

- 检测：审计 `$_SESSION[...] = $row[...]` 之后直接拼进 SQL 的代码；所有把“数据库读出的值”再拼进 SQL 的位置；用户表 username 中出现引号/`or`/`#` 字符；注册与登录用户名一致性告警。
- 防御：所有 SQL 一律参数化（包括来自数据库/session 的值）；不要 `addslashes` 代替预处理；session 里存用户 id（整型）而非 username；关键字黑名单（union）不能替代转义；注册时限制用户名字符集。
