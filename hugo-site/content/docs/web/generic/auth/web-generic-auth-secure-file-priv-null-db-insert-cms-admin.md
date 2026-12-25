---
id: web-generic-auth-secure-file-priv-null-db-insert-cms-admin
title: secure_file_priv=NULL 无法 outfile 写马时：借 phpMyAdmin 数据库权限直接 INSERT CMS 管理员表自建账号（自设 md5 密码）登录后台
type: scenario
domain: web
path: web/generic/auth
technique: secure-file-priv-null-db-insert-cms-admin-account
tags:
- phpmyadmin
- mysql
- secure-file-priv
- admin-account
- insert
- md5
- cms
- post-exploitation
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1281
  verified_at: '2026-12-15T01:55:34+08:00'
  notes: 已对照原文与图片核对：secure_file_priv=NULL、在 phpMyAdmin 的另一张 admin 表插入 test 用户后登录 phpMyWind 后台成功（截图 admin 表 test 行哈希 f35af92cd8efdc303d03cd80156f366e = md5(md5('testtesttestaaa'))，已据此把卡内 PoC 的 MD5(MD5(...)) 修正为双重 md5）。dedup 复核（dedup_b.out）：recommendation=new，related 4 均为 outfile/general_log 写马路线，非同链。
url: /docs/web/generic/auth/web-generic-auth-secure-file-priv-null-db-insert-cms-admin/
draft: false
kb_aliases:
- secure_file_priv NULL 提权后台
- 数据库插入管理员
- phpMyAdmin 添加管理员
- insert admin md5 登录后台
- 解不出原哈希改插新账号
---

## 一句话结论

拿到 MySQL 高权限（如 phpMyAdmin 用 root 登录）后，若 `secure_file_priv=NULL` 让 `INTO OUTFILE` 写马被禁、又不知道 Web 绝对路径写不了日志马，可以放弃写文件：在库里翻出 CMS 的后台管理员表，按其密码字段格式（如 phpMyWind 为 md5(md5(password))，截图中 test 行哈希 f35af92cd8efdc303d03cd80156f366e = md5(md5('testtesttestaaa'))）直接 INSERT 一条自选用户名/自设密码的管理员记录，用新账号登录 CMS 后台（原文插 `test/testtesttestaaa` 登录 phpMyWind 后台成功），把“只有数据库权限”放大成后台权限，再走后台文件读取/上传等入口。

## 原理

- **数据库即管理员来源**：CMS 的后台账号存在 MySQL 表中（如 phpMyWind 的 `admin` 表：id/username/password/nickname/question/answer/levelname/checkadmin/loginip/logintime），登录时把表里的哈希与按同格式计算的输入密码哈希比对（如 phpMyWind 为 md5(md5(password))）。拿到数据库写权限等于能改后台账号。
- **为什么插新用户而不是破原哈希**：原 admin 的 md5 可能是强口令解不出（原文另一张 admin 表的哈希 md5 解不开）；INSERT 新行 + 自选密码（按该 CMS 的哈希格式算）不依赖破解。列结构照着已有 admin 行填（`levelname=1`、`checkadmin='true'` 等权限字段照抄）即可。
- **为什么说“绕开 secure_file_priv”**：MySQL `secure_file_priv` 为 NULL 时 `INTO OUTFILE` 被 1290 拒绝，且写 general_log 需要知道 Web 绝对路径；这两条写文件路都不通时，改库插管理员是零文件写入的替代方案。
- **前置**：能登录 phpMyAdmin/执行 SQL（弱口令、复用数据库口令、SQL 注入写权限等）；CMS 使用同一数据库且管理员表名/列可辨认。

## 触发条件

- 已取得 MySQL 写权限（phpMyAdmin 管理台、SQLi 堆叠写权限、db 凭据泄露等）。
- 目标 CMS 管理员表在库中，可直接 INSERT/UPDATE；密码哈希为 md5 等可自算格式（或能按现有行推断）。
- 文件写入通道不可用（`secure_file_priv=NULL`、无 Web 绝路径、general_log 不可改）或只是不想写文件。

## 利用步骤

1. 登录 phpMyAdmin（例：root/强口令复用自泄露 SQL）确认 `secure_file_priv=NULL`，outfile/写日志路径受阻。
2. 在库中找 CMS 管理员表：`SELECT * FROM admin;` 看现有列与密码哈希格式（原文发现另一张 admin 表）。
3. INSERT 新管理员：`INSERT INTO admin(username, password, levelname, checkadmin, ...) VALUES('test', md5(md5('testtesttestaaa')), 1, 'true', ...)`（phpMyWind 为双重 md5；其它字段照已有 admin 行补齐）。
4. 用 `test/testtesttestaaa` 登录 CMS 后台（原文 `/superadmin/default.php` 登录成功，界面显示软版本 5.3 Beta / PHP 5.3.29 / MySQL 5.60 等）。
5. 从后台继续：后台任意文件读（读 conn.inc.php 等）→ 改上传类型/传 webshell → 命令执行。

## PoC

SQL 示意（列按目标 admin 表实际结构照抄原 admin 行）：

```sql
SELECT * FROM `admin` LIMIT 1;   -- 看列结构 / 密码格式（phpMyWind 为 md5(md5(password))）
INSERT INTO `admin` (`username`, `password`, `nickname`, `question`, `answer`,
                     `levelname`, `checkadmin`, `loginip`, `logintime`)
VALUES ('test', MD5(MD5('testtesttestaaa')), '', '', '', 1, 'true', '0.0.0.0', 0);
```

（原文截图 test 行哈希 f35af92cd8efdc303d03cd80156f366e 即 md5(md5('testtesttestaaa'))；若目标 CMS 为单层 md5 则去掉一层。）

随后以 `test / testtesttestaaa` 登录后台（原文 phpMyWind 后台 `/superadmin/default.php`）。

## 变体与关联

- 同族：[[web-generic-auth-database-admin-password-hash-reset-2fa-disable]]（控制数据库后按哈希格式改写 admin 密码 + 关 2FA）、[[web-php-empirecms-db-insert-admin-enewsuseradd]]（EmpireCMS 后台 db insert admin）、[[web-php-joomla-db-root-reset-admin-password-hash]]（Joomla 改库 admin 密码）、[[web-php-bt-panel-default-db-user-table-admin-takeover]]（宝塔默认库用户改 admin 表）。
- 文件写通道对比：[[pentest-initial-access-phpmyadmin-weak-password-general-log-webshell]]（secure_file_priv 阻断时改 general_log 写 webshell）、[[pentest-initial-access-mysql-outfile-webshell-apache-config-webroot]]（outfile 写马前先确认 DocumentRoot）。
- 变体：若 md5 表有盐（如 md5(md5(pass)) —— phpMyWind 即如此 / md5(salt+pass)）照源码计算；若密码列是 bcrypt 则用同一 cost 的 password_hash 生成或改走“重置哈希”。
- 边界：管理员表有唯一约束（用户名重复）换用户名；CMS 有登录 IP 白名单/二次验证时需相应调整（原文 allow_diff_ip 类逻辑在看到 SSRF 场景另论）；数据库账号无 INSERT 权限时不可行。

## 检测与防御

- 数据库侧：应用使用最小权限账号（不给 root/DROP/INSERT 管理员表的自由），限制 phpMyAdmin 暴露面与登录来源；`secure_file_priv` 设为 NULL 仍然必要但不充分。
- CMS 侧：管理员登录加 2FA/登录通知；密码哈希用带盐强哈希（password_hash/bcrypt）；审计 admin 表 INSERT/UPDATE。
- 检测：phpMyAdmin 登录日志与异常 SQL（`SELECT * FROM admin`、向管理员表 INSERT 自命名用户、MD5() 函数出现在 INSERT）；新增管理员立即告警。
