---
id: web-php-db-restore-file-content-sql-log-predictable-exfil
title: 数据库还原把文件内容当 SQL 执行：语句写入 md5(当天时间戳+库用户+库密码) 命名的 Web 可读日志，任意文件经日志外带
type: scenario
domain: web
path: web/php
technique: db-restore-loadfile-sqllog-predictable-name-exfil
tags:
- php
- zzzcms
- arbitrary-file-read
- database-restore
- sql-log
- predictable-filename
- exfiltration
- admin
cve: []
severity: high
confidence: high
affected_versions: 1.7.5
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1217
  verified_at: '2026-12-14T05:27:07+08:00'
  notes: 已对照原文与截图核对：restore()无白名单直接load_file、db_exec无条件str_log、md5(当天0点时间戳+库用户+库密码)命名已复算(67c25c5ff0a31b97a574125967f4b7f6=md5(1581609600rootroot))、日志匿名可读均一致；未在本机复现
url: /docs/web/php/web-php-db-restore-file-content-sql-log-predictable-exfil/
draft: false
kb_aliases:
- 数据库还原任意文件读取
- SQL 日志外带文件内容
- runtime/log 可预测文件名
- md5(日期+数据库账号密码) 日志
- zzzcms 任意文件读取
---

## 一句话结论

zzzcms 后台数据库还原接口把 POST 的 `path` 直接拼到 `DOCUMENT_ROOT` 后 `load_file` 读取（无白名单/穿越过滤），再按 `;\n` 分段逐条交给 `db_exec` 当 SQL 执行；`db_exec` 无论执行成败都会用 `str_log` 把语句原文写入 `runtime/log/` 下名为 `md5(当天 0 点时间戳 + 数据库用户 + 数据库密码).zzz` 的日志，而该目录可被 Web 匿名访问——攻击者据此把“任意文件读取”变成“读文件→写日志→按可预测文件名匿名取回”的外带链。

## 原理

- **还原接口直接读任意路径**：`save.php?act=restore` 的 `restore()` 取 `$path=safe_url(getform('path','post'))`，拼接 `$backpath=$_SERVER['DOCUMENT_ROOT'].$path`，只做 `is_file($backpath)` 判断后即 `$sql=load_file($backpath)`——没有目录白名单，也没有拒绝 `..`。
- **文件内容被当作 SQL 执行**：读取内容后 `$data=explode(';'.PHP_EOL,$sql)`，逐段 `echo db_exec($value)`。也就是说被读取文件的每一段都会进入数据库执行路径。
- **执行语句被原样写日志**：`db_exec($sql,...)` 执行后（无论成功或报错）调用 `str_log($sql."\t",'log')`；`str_log` 把 `时间/IP/URL/uid + 语句原文` 追加写入日志文件。
- **日志文件名低熵可预测**：mysql 类型下 `$name = md5( strtotime(date("Y-m-d"), time()) . $dbtype['user'] . $dbtype['password'] ) . ".zzz"`，即“当天 0 点的时间戳 + 数据库用户名 + 数据库密码”的 md5，位于 `runtime/log/`。时间可知、默认口令常见（root/root），或先读取配置文件拿到库账号后即可精确计算。
- **为什么能外带**：`runtime/log/` 位于 Web 根下且无需登录即可访问；日志内容包含被读文件的原文（作为“SQL 语句”被记录，即使语法错误也照记）。于是形成 oracle：读取目标文件 → 原文落到日志 → 匿名 GET 日志取回。
- **原文实测验证**：`POST /admin371/save.php?act=restore`，`path=/config/zzz_config.php` 后，访问 `/runtime/log/67c25c5ff0a31b97a574125967f4b7f6.zzz` 返回配置文件原文；该文件名恰等于 `md5('1581609600'.'root'.'root')`（2020-02-14 当天 0 点时间戳 + root + root），与代码公式一致。
- **危害**：已登录后台者可读取 Web 进程有权限的任意文件（配置文件、数据库凭据、其他站点源码等），并把内容外带成匿名可下载的日志，绕过“读取接口无直接回显”的限制。

## 触发条件

- 后台数据库还原/导入功能允许用户指定服务器文件路径，且路径只做 URL 安全处理、没有目录白名单或 `..` 过滤。
- PHP 进程对目标文件有读权限，文件内容能被 `load_file` 读入并进入 `db_exec` 日志路径。
- 日志目录（如 `runtime/log/`）位于 Web 根下且可匿名访问；日志文件名由可获知的低熵要素（日期、数据库账号密码）决定。
- 数据库类型为 mysql（或同类使用该命名公式的类型），且库账号密码为默认/已知（原文为 root/root）。
- 攻击者已获得后台权限（可先通过验证码绕过+爆破进入）。

## 利用步骤

1. 登录后台，找到数据库还原入口（本例 `save.php?act=restore`），确认 `path` 参数会拼接到 `DOCUMENT_ROOT` 并被读取。
2. 提交 `path=/config/zzz_config.php`（或目标文件相对路径），接口返回 200；文件内容随后作为 SQL 语句被 `db_exec` 执行并写入日志。
3. 计算日志文件名：`md5(strtotime(当天日期) . 数据库用户名 . 数据库密码) + ".zzz"`。库账号可用默认 root/root，或先从已读到的配置文件获得。
4. 匿名请求 `/runtime/log/<md5>.zzz`，读取日志中的语句原文，即目标文件内容；若文件被 `;\n` 分成多段，日志中会按序追加多条记录，拼接还原。
5. 对更大范围的文件重复步骤 2-4，实现批量任意文件读取与外带。

## PoC

```http
# 1) 后台还原接口读取任意文件（path 直接拼 DOCUMENT_ROOT）
POST /admin371/save.php?act=restore HTTP/1.1
Content-Type: application/x-www-form-urlencoded
Cookie: zzz920_adminname=admin; zzz920_adminpass=0

path=%2Fconfig%2Fzzz_config.php
# 响应 200，文件内容被分段当作 SQL 执行并写入日志

# 2) 计算日志名：md5(当天0点时间戳 + 数据库用户 + 数据库密码) + .zzz
#    示例：md5('1581609600'.'root'.'root') = 67c25c5ff0a31b97a574125967f4b7f6
GET /runtime/log/67c25c5ff0a31b97a574125967f4b7f6.zzz HTTP/1.1
# 响应：zzz_config.php 原文（含数据库账号密码等配置）
```

要点：日志名的时间戳取当天 0 点（本地时区），库账号密码需已知；文件内容即使 SQL 语法错误也会被 `str_log` 记录。未在本机复现，md5 公式已按原文截图中的 URL 复算验证。

## 变体与关联

- 同入口不同 sink：[[web-php-ibos-database-restore-key-unlink-traversal]]（数据库恢复功能只滤正斜杠，`..\` 穿越任意文件删除）。
- SQL 日志作为写原语：[[web-php-rce-kyxscms-admin-sqlexecute-general-log-webshell]]（后台 SQL 执行 + MySQL general_log 写 webshell）。
- 相邻：[[web-php-pigcms-database-export-backup-sql-unauth-download]]（数据库导出备份未授权下载）、[[web-php-weengine-backup-authkey-password-crack]]（备份口令破解）。
- 变体：日志命名若改为 md5(日期+文件名)（代码中 `$file` 非空分支即 `md5($file).".zzz"`），可用已知文件名直接计算；日志目录若有目录列表可枚举；也可用错误日志/调试日志等其它“输入原文落盘”的点作为 oracle。
- 边界：还原功能只允许固定备份目录/固定扩展名、日志目录移出 Web 根或加鉴权、库账号密码未知且非默认、`path` 被规范化过滤时，本链失效或需换外带通道。

## 检测与防御

- 还原/导入只允许来自受控备份目录的文件，使用规范化路径 + 前缀白名单，拒绝 `..` 与绝对路径；校验文件扩展名与内容格式，不把任意文件当 SQL 执行。
- 日志目录移出 Web 根或加访问控制；日志中不记录原始 SQL 参数/用户输入，敏感内容脱敏。
- 数据库账号最小权限、禁止 root/默认口令；还原功能使用独立低权限库账号。
- 检测：`runtime/log/` 目录出现匿名访问或批量下载；还原接口 `path` 指向配置/源码等非备份文件；日志中出现非 SQL 语法的文件内容；后台账号在还原后立即访问日志目录的行为链。
