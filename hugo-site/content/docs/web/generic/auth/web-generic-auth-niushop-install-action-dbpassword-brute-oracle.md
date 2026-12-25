---
id: web-generic-auth-niushop-install-action-dbpassword-brute-oracle
title: Niushop B2C install.php 在 install.lock 判断前 mysql_connect：?action=true 以返回 1/0 作 MySQL 密码爆破 oracle
type: scenario
domain: web
path: web/generic/auth
technique: niushop-install-action-dbpassword-oracle
tags:
- php
- install
- oracle
- credential-bruteforce
- mysql
- cms
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1381
  verified_at: '2026-12-18T22:03:30+08:00'
  notes: 已对照原文及截图05核对：install.php 第38-62行 action 分支在 file_exists(install.lock) 之前 mysql_connect 并 SHOW DATABASES LIKE，成功 echo 1/失败 echo 0；原文抓包（Cookie action=db，action=true）返回 1 与 PoC 字段一致；卡片已如实写明原文作者自评属逻辑错误、危害有限，severity low/confidence medium 与证据相符。
url: /docs/web/generic/auth/web-generic-auth-niushop-install-action-dbpassword-brute-oracle/
draft: false
kb_aliases:
- install.php 爆破 mysql 密码
- install.php?action=true dbpassword
- Niushop install.php 密码 oracle
- 安装向导残余 密码 oracle
---

## 一句话结论

Niushop B2C 的 install.php 把 `if($_GET['action'])` 的数据库校验放在 `file_exists(install.lock)` 判断之前：安装完成后仍可请求 `install.php?action=true&dbserver=..&dbusername=..&dbpassword=..&dbname=..`，它用这些参数 `mysql_connect` 再 `SHOW DATABASES LIKE dbname`，成功 echo `1`、失败 echo `0` —— 成为一个 MySQL 密码（连接凭据）的布尔爆破 oracle（原文作者自评属逻辑错误、危害有限）。

## 原理

- install.php 关键代码（原文第 38~62 行）：
```php
if($_GET['action']){
    $dbserver   = $_GET['dbserver'];
    $dbusername = $_GET['dbusername'];
    $dbpassword = $_GET['dbpassword'];
    $dbname     = $_GET['dbname'];
    $link = mysql_connect($dbserver, $dbusername, $dbpassword);
    $query = mysql_query("SHOW DATABASES LIKE '{$dbname}';");
    if(mysql_fetch_assoc($query) != false){ echo 1; exit(); }   // 连通且库存在
    else { echo 0; exit(); }
}
$actions = array('license', 'env', 'db', 'finish');
$action = $_COOKIE['action'];
$action = in_array($action, $actions) ? $action : 'license';
...
if(file_exists(IA_ROOT . '/install.lock') && $action != 'finish') {
    header('location: ./index.php/shop');
    exit;
}
```
- `action` 分支在 `install.lock` 检查之前就执行并 `exit()`，所以安装完成后（install.lock 已存在）该数据包还能重放：响应 body 只会是 `1` 或 `0`。
- 语义：`1` = 用给的 dbserver/dbusername/dbpassword 能连上 MySQL 且 `SHOW DATABASES LIKE dbname` 有结果（用户名密码正确且该库存在）；`0` = 连接失败或库不存在。因此固化一个存在的 dbname（如安装时的库名）与用户名，就能按 1/0 字典爆破 dbpassword。
- 限制：只有一位布尔信息；需要目标 `mysql_*` 函数可用、数据库端口可达；作者亦评「如果外网可连接 mysql 何必通过此处爆破」——属弱危害的逻辑问题。

## 触发条件

- install.php 未删除、仍可访问（安装完成后未清理）。
- 应用用 `mysql_connect` 校验安装时的数据库连接，且该分支位于 install.lock 检查之前。
- 知道一个存在的 dbname / dbusername（如安装时用的 niushop_b2c、root）。

## 利用步骤

1. 请求 `install.php?action=true` 并带 `dbserver/dbusername/dbpassword/dbname`（Cookie 带 `action=db`）。
2. 看响应 body：`1` → 密码正确（且库存在）；`0` → 不对，换下一个字典。
3. 爆破出 MySQL 密码后可再进 install 流程或从别处连库。

## PoC

```http
GET /install.php?action=true&dbserver=127.0.0.1&dbusername=root&dbpassword=<guess>&dbname=niushop_b2c HTTP/1.1
Host: target
Cookie: action=db
```

响应 `1` = 密码正确，`0` = 错误（原文实测）。

## 变体与关联

- 安装锁判断缺陷的类型归纳见 [[web-generic-auth-cms-reinstall-install-lock-check-patterns]]（不判锁 / 不 exit / 只判 step1 / 需删锁）；本卡是其中「判断顺序反了：安装锁检查前先跑安装逻辑」的凭据 oracle 变体。
- 同类安装目录残留泄露见 [[web-php-cms-install-sql-json-unauth-db-credential-disclosure]]。

## 检测与防御

- 安装完成后删除 install.php（或整个 install 目录）；至少把 install.lock 检查放到文件最前面并 exit。
- 不要把 `$_GET` 的 dbserver/username/password 直接传给 mysql_connect 做连通性探测；限制数据库端口只允许本机/内网。
- 检测：install.php 的 `action=` 访问、同一 IP 高频更换 dbpassword 的请求。
