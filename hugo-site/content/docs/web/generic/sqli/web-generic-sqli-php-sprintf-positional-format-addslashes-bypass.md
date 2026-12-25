---
id: web-generic-sqli-php-sprintf-positional-format-addslashes-bypass
title: PHP 用户密码被插值进 sprintf 格式串：pass=%1$'=0# 借 %1$ 吞掉 addslashes 反斜杠后 SQL 变 password=''=0#' 恒真，绕过 addslashes 登录 admin
type: scenario
domain: web
path: web/generic/sqli
technique: php-sprintf-format-string-sqli-addslashes-bypass
tags:
- web
- sqli
- php
- sprintf
- format-string
- addslashes
- bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1308
  verified_at: '2026-12-15T20:57:34+08:00'
  notes: 已对照原文与图21核对并修正载荷漏字：原文请求为 pass=%251$'%3d0%23（解码后 %1$'=0# 含单引号；addslashes 加的转义反斜杠被紧随 %1$ 的格式说明符解析吞掉），原卡误写为不含单引号的 %1$=0#，已同步修正标题/别名/正文/PoC；未复跑。未验证点：PHP sprintf 内部解析细节按原文请求-响应 SQL 推断。
url: /docs/web/generic/sqli/web-generic-sqli-php-sprintf-positional-format-addslashes-bypass/
draft: false
kb_aliases:
- PHP sprintf 格式化字符串 SQL 注入
- '%1$''=0#'
- addslashes sprintf 绕过
- password=''=0#
- 格式串注入登录 admin
- sprintf SQL 注入
---

## 一句话结论

登录查询对 username/password 都做了 addslashes，看似常规 SQLi 走不通；但代码把 username 作为 `%s` 参数、把 `$pass` 直接插进 sprintf 的格式串（`sprintf("select * from user where username='%s' and password='$pass'", $user)`）。攻击者提交 `user=admin&pass=%251$'%3d0%23`（URL 一次解码后 pass 为 `%1$'=0#`）：addslashes 会把 `'` 转义成 `\'`，但 sprintf 解析位置参数 `%1$` 时把紧跟其后的转义反斜杠 `\` 当作转换说明符一并吞掉（输出为空），反斜杠消失、`'` 原样进入 SQL，最终语句变为 `select * from user where username = 'admin' and password=''=0#'`——MySQL 中 `(password='') = 0` 对非空密码恒真，`#` 注释掉尾部引号，WHERE 恒真返回 admin 行，调试回显的 password 字段即 flag。

## 原理

- **脆弱代码（原文按行为推断）**：
  ```php
  $user = addslashes($_GET['user']);
  $pass = addslashes($_GET['pass']);
  $sql = sprintf("select * from users where username='%s' and password='$pass'", $user);
  ```
  当 username=admin 时页面回显 `Admin's debug info:` 后跟执行的 SQL。
- **addslashes 为何失效**：addslashes 会把 payload 里的单引号转义成 `\'`，直接闭合 SQL 引号本不成立；注入面在 PHP 的 sprintf 语义——`$pass` 被双引号插值进 format 字符串，其中的 `%` 会被当作格式说明符解析：`%1$` 之后紧跟的那个转义反斜杠 `\` 被当作（无效的）转换说明符消耗掉，反斜杠消失，`'` 恢复为未转义状态。
- **payload `%1$'=0#` 的效果**：sprintf 的位置参数语法以 `%<n>$` 指定参数序号（此处 `%1$` 指向第 1 个参数 `$user`，其后没有合法转换字符）。原文实测：请求 `pass=%251$'%3d0%23`，服务端一次 URL 解码后 pass 为 `%1$'=0#`，经 addslashes 变成 `%1$\'=0#`；sprintf 输出中 `%1$` 与随后的 `\` 一起消失、`'=0#` 原样保留，SQL 成为 `select * from user where username = 'admin' and password=''=0#'`。
- **MySQL 语义**：`=` 左结合，`password=''=0` 即 `(password = '') = 0`。对非空密码串，`password=''` 求值为 0，`0=0` 为真；末尾 `#` 把格式串原来自带的闭合单引号 `'` 注释掉，于是 WHERE 剩余 `username='admin'` 且恒真 → 查出 admin 行。
- **结果泄露**：结果以 debug 数组打印（array(2){username, password}），admin 的 password 字段直接是 flag{...}。
- **为什么常规注入不行**：username 走 `%s` 参数位、靠 addslashes 挡引号；password 在 format 里被 addslashes 过，`'`、`"` 都被加反斜杠无法闭合。本手法利用的是「用户数据变成格式串的一部分」这个次级解释器：用 `%1$` 把 addslashes 加上的反斜杠当作格式说明符吞掉，让单引号重新裸露。

## 触发条件

- PHP 代码把用户可控值拼进 `sprintf` 的第一个参数（格式串，如 `"..." . $pass` 或双引号插值 `$pass`），而另一参数用 `%s` 占位。
- 用户输入中的 `%` 未被转义/过滤（addslashes 不处理 `%`、数字、`$`）。
- 存在可读的 SQL 结果回显/调试输出，或该 SQL 直接用于登录判定。
- 数据库为 MySQL（`''=0` 左结合比较语义按 MySQL）。
- PHP 的 sprintf 对该 payload 的解析结果与原文一致（本机无 PHP 未复验内部解析细节，按原文请求/响应 SQL 推断）。

## 利用步骤

1. 先观察：`?user=admin&pass=x`，看页面是否回显 debug SQL，确认 `%s` 参数与 `$pass` 插值的位置。
2. 构造 payload：`user=admin&pass=%251$'%3d0%23`（URL 一次解码后为 `%1$'=0#`）。
3. 服务端返回的 SQL 应为 `select * from user where username = 'admin' and password=''=0#'`，Result 中出现 admin 行。
4. 读取 password 字段（flag）；或该 SQL 成功即等同于以 admin 登录。

## PoC

```http
GET /result.php?user=admin&pass=%251$'%3d0%23 HTTP/1.1
Host: target
```

解码后 `pass` 值为 `%1$'=0#`。响应中的调试 SQL：

```text
select * from user where username = 'admin' and password=''=0#'<br>
array(2) {
  ["username"]=> string(5) "admin"
  ["password"]=> string(38) "flag{...}"
}
```

## 变体与关联

- 同类"用户可控数据进入格式化函数"缺陷：PHP `sprintf/printf/vsprintf` 的占位符/位置参数/自定义填充；字符串在与 SQL 拼接前必须过常量格式串或全部走参数位（`sprintf("... '%s' ... '%s'", $user, $pass)` 则本手法不成立，因 `%1$` 只能引用已存在的参数且 pass 不再被当格式串）。
- addslashes 绕过的其它路线：substr 截断吃掉反斜杠、stripslashes 抵消、先转义后 urldecode 顺序错位、数组参数回调写错等（库内 addslashes 系列卡）。
- 修复：用预处理语句（PDO/mysqli prepare+bind），绝不把用户值拼进 sprintf 格式串；即便使用 sprintf，格式串必须是源码中的字面常量。

## 检测与防御

- 代码审计 grep：`sprintf(` 的格式串参数是否含变量插值/拼接（如 `"...'$pass'"`）；`printf(`、`vsprintf(` 同理。
- 防御：全部用户输入进 SQL 一律走预处理/参数绑定；不能改代码时对 `%` 做处理并改用 `%s` 参数位。
- 检测：请求参数中出现 `%` 后跟数字与 `$` 的位置参数模式（`%1$`）、`=0#`、含 `#` 注释符与 `%1$` 组合的 sql 载荷；WAF 对 sprintf 格式串注入特征拦截。
