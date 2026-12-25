---
id: web-generic-sqli-mysqli-user-controlled-connect-loadfile
title: 调试接口直通 mysqli_real_connect：连接参数与 SQL 语句全可控导致任意 SQL 执行与 load_file 文件读取
type: scenario
domain: web
path: web/generic/sqli
technique: php-user-controlled-mysqli-connect-arbitrary-query
tags:
- php
- mysqli
- arbitrary-sql
- database
- load-file
- debug-endpoint
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V960
  verified_at: '2026-11-18T07:16:53+08:00'
  notes: 已对照原文、exp 与图7（同篇 debug SQL 回显环境）核对：mysql_test 方法把 dbserver/dbuser/dbpass/dbname/dbport/dbquery 全参数直通 mysqli_real_connect/mysqli_query，exp 以 localhost + user/123456 执行 select load_file('/flag')。与 rogue MySQL LOAD DATA LOCAL INFILE 卡非同链（本卡为合法凭据直连任意SQL）。未执行PoC
url: /docs/web/generic/sqli/web-generic-sqli-mysqli-user-controlled-connect-loadfile/
draft: false
kb_aliases:
- mysqli_real_connect 参数可控
- 测试接口任意 SQL 执行
- mysql_test 任意查询
- 可控 dbserver dbquery
- load_file 读文件
---

## 一句话结论

应用把数据库连接参数（`dbserver`/`dbuser`/`dbpass`/`dbname`/`dbport`）和待执行 SQL（`dbquery`）全部作为 HTTP 参数直接传给 `mysqli_real_connect` + `mysqli_query` 的调试/测试接口时，攻击者可在数据库侧以 `load_file()` 读取服务器文件，或连接本地/内网数据库执行任意语句。

## 原理

业务代码形如：

```php
public function mysql_test($dbname, $dbuser, $dbpass, $dbserver, $dbport, $dbquery) {
    $m = mysqli_init();
    $conn = mysqli_real_connect($m, $dbserver, $dbuser, $dbpass, $dbname, intval($dbport));
    $result = mysqli_query($m, $dbquery) or die(mysqli_error($conn));
    $data = mysqli_fetch_all($result, MYSQLI_ASSOC);
    var_dump($data);
}
```

- 连接目标完全由请求参数决定：既能指定 `dbserver=localhost` 让 Web 服务器用本机 MySQL 身份发起连接，也能指向内网其他 MySQL（横向/SSRF 面）；
- `mysqli_query` 的第一个参数是用户提交的 SQL 原文，等于把"任意 SQL 执行"直接暴露给未认证请求者；
- 查询结果通过 `mysqli_fetch_all` + `var_dump` 原样回显，是非盲的完整原语；
- 以 `localhost` 连接时，MySQL 侧文件读写受服务器 FILE 权限与 `secure_file_priv` 约束；若当前库用户拥有 FILE 权限，`load_file('/flag')` 直接读出目标主机文件。

## 触发条件

- 存在该调试/测试方法且路由可达（示例：`/index.php?m=Home&c=test&a=mysql_test`）；
- 攻击者知道一组可用的数据库凭据（示例环境给出了 `user/123456` 这类弱口令），或目标 MySQL 允许无口令/匿名连接；
- 需要文件读取时数据库账号具备 `FILE` 权限且 `secure_file_priv` 允许目标路径。

## 利用步骤

1. 从源码/泄露信息中拿到接口与一组数据库凭据（测试环境常为弱口令）；
2. 直接构造请求，`dbserver` 填 `localhost`（或内网目标）、`dbquery` 填任意 SQL；
3. 用 `select load_file('/flag')` 读取服务器文件；用 `select ... from information_schema` 枚举库表；
4. 若返回错误，`die(mysqli_error($conn))` 会把 MySQL 错误信息回显，可用于调整查询与确认权限。

## PoC

```text
GET /index.php?m=Home&c=test&a=mysql_test&database=ctf&dbname=ctf&dbuser=user&dbpass=123456&dbserver=localhost&dbport=3306&dbquery=select+load_file('/flag');
```

返回体中的 `var_dump` 数组包含 `load_file` 结果，即 `/flag` 内容。

## 变体与关联

- `dbserver` 指向内网地址即为数据库层的 SSRF/横向探测（本场景原文因网络不通未打通远程，但参数面成立）；
- 若数据库账号权限足够且 `secure_file_priv` 为空，可用 `select ... into outfile` 写 WebShell；
- 与该文章同目录的 SQL 注入场景区别：本场景不是拼接注入，而是业务接口本身把"连接 + SQL"作为功能暴露，属于功能滥用类任意 SQL 执行。

## 检测与防御

- 删除或严格鉴权调试/测试类控制器方法，生产环境不注册此类路由；
- 数据库连接参数由服务端配置固定，绝不接受外部输入；
- 数据库账号最小权限：业务账号不授予 `FILE`，`secure_file_priv` 指向受控目录；
- 审计：监控 Web 进程向 MySQL 发起的非常规连接（尤其 `localhost` 之外的地址）与 `load_file`/`into outfile` 语句。
