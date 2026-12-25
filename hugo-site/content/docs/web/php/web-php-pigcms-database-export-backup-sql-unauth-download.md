---
id: web-php-pigcms-database-export-backup-sql-unauth-download
title: PigCMS action_export 未授权数据库导出：backup 目录 .sql 可匿名下载，泄露管理员口令哈希
type: scenario
domain: web
path: web/php
technique: pigcms-database-export-backup-sql-download
tags:
- php
- cms
- pigcms
- unauthenticated
- information-disclosure
- database-backup
- credential-leak
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V869
  verified_at: '2026-11-16T18:28:08+08:00'
  notes: 已对照原文与47张图片核对：action_export/export_database 源码、无 Cookie 请求、backup/data 日期目录、admin MD5 21232f297a57a5a743894a0e4a801fc3 与下载路径均与截图一致；冒号/NTFS ADS 截断仅生成 0 字节 .php，内容未写入，未构成写马；已修正后缀截断相关表述。目标侧导出完成度原文未给全，PoC 未在本机执行。
url: /docs/web/php/web-php-pigcms-database-export-backup-sql-unauth-download/
draft: false
kb_aliases:
- PigCMS 数据库备份下载
- 小猪CMS 数据导出未授权
- action_export 未授权导出
- backup data sql 泄露管理员哈希
---

## 一句话结论

PigCMS 后台数据库管理器的 `action_export` 在未登录状态即可调用：向 `admin.php?m=manage&c=database&a=action_export` 提交 `tables[]` 等参数，程序把所选表的完整 dump（DROP/CREATE/INSERT）写成 `.sql` 放入 Web 根下的 `backup/data<日期>/` 并置 0777，下载地址回显在响应里。直接下载即可拿到 `pigcms_user` 表的用户名与 MD5 口令哈希，离线爆破或口令复用后登录后台。

## 原理

- 路由 `m=manage&c=database&a=action_export` 对应源码中的 `action_export()`：它从 `$_POST`/`$_GET` 取 `tables`、`sizelimit`、`fileid`、`random`、`tableid`、`startfrom`，转交 `export_database()`。
- `export_database()` 逐表执行 `SHOW CREATE TABLE` 与 `SELECT * FROM ... LIMIT`，把建表语句和逐行 `INSERT`（字符串值经 `mysql_real_escape_string`）拼成备份内容；文件名格式为 `date('Ymd').'_'.random.'_'.fileid.'.sql'`，写入 `ABS_PATH/backup/data<Y-m-d>/`，`chmod 0777`，随后 `showmessage()` 输出带备份文件名的跳转页。
- 两个设计缺陷叠加：其一，该导出 action 未纳入登录/权限校验——原文抓包请求中没有任何 Cookie/会话头即成功触发导出；其二，`backup/` 位于站点根目录之下，Web 服务器把 `.sql` 当作静态文件直接提供下载，无需任何凭据。
- 泄漏内容示例：`INSERT INTO \`pigcms_user\` VALUES(...)` 中含 `username='admin'` 与 32 位 MD5 口令哈希（原文示例为 `md5('admin')` 的 `21232f297a57a5a743894a0e4a801fc3`），足以离线爆破、撞库或直接复用。导出接口还能枚举并导出会员、会话、配置等其他表，数据面完全暴露。
- 边界说明：`random`、`fileid` 由客户端控制，源码在文件名末尾固定拼接 `.sql`；原文尝试用 fileid 追加扩展名、冒号截断与 NTFS `::$DATA` 流截断改变最终后缀，虽可生成 `.php` 文件，但实测为 0 字节或流文件未生成，内容并未写入，该写入链未打通，不能作为 getshell 依赖。

## 触发条件

- PigCMS 该版本的数据库控制器 `action_export` 未受登录/权限校验保护（作者在本地源码环境无 Cookie 直接导出成功；对目标站点发出导出请求后入口文件被蓝队删除，目标侧完成度未在原文中给出）。
- `backup/` 目录可写且位于 Web 根内、可被匿名访问。
- 已知或可猜表名（默认前缀 `pigcms_`，用户表 `pigcms_user`）。
- 版本不确定时，先小规模导出单表，看响应是否回显 `.sql` 备份文件名来验证。

## 利用步骤

1. 确认 PigCMS 指纹与 `admin.php` 入口可达。
2. 无需登录，直接 POST `tables[]=pigcms_user&sizelimit=10&fileid=1&random=1234` 到 `action_export`。
3. 响应 HTML 中回显备份文件名（形如 `20211031_1234_1.sql`），对应 URL 为 `/cms/backup/data2021-10-31/20211031_1234_1.sql`。
4. 直接下载该 `.sql`，检索 `INSERT INTO \`pigcms_user\``，提取管理员用户名与口令哈希。
5. 离线爆破哈希或用口令复用登录后台，再结合后台配置修改、上传等功能做权限维持。
6. 需要更多数据时批量导出其他表（会员、订单、配置、session 等）。

## PoC

```http
POST /cms/manage/admin.php?m=manage&c=database&a=action_export HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

tables[]=pigcms_user&sizelimit=10&fileid=1&random=1234&tableid=&startfrom=
```

响应 200，正文含备份文件名 `20211031_1234_1.sql` 与下载路径；随后：

```bash
curl -s 'http://target/cms/backup/data2021-10-31/20211031_1234_1.sql' \
  | grep -i 'INSERT INTO `pigcms_user`'
```

## 变体与关联

- 文件名中的 `random`、`fileid` 可控；作者用 fileid/冒号/NTFS ADS 截断尝试把后缀改成 `.php`，能生成 `.php` 文件但内容未写入，不构成任意文件写入。
- 与同文章的上传入口组合：先导出管理员哈希进后台，再用 [[web-generic-file-upload-pigcms-flashupload-content-type-filename-php]] 或后台模板功能维持 webshell。
- 同类「备份/导出产物落在 Web 根」问题参见 [[web-php-wordpress-backup-sql-phpass-credential]]（WordPress 备份 SQL 泄露 phpass 哈希）。
- 边界：若 `backup/` 被 Web 服务器拒绝访问、移出站点根，或导出 action 已加鉴权，则仅剩有限信息面。

## 检测与防御

- 检测：访问日志中匿名请求 `action_export`；`backup/data*` 目录出现新增 `.sql`；单来源短时间内导出多张表；响应体出现备份文件名与 `DROP TABLE`/`INSERT INTO` 内容。
- 防御：manage 模块所有 action 强制登录与角色权限校验；备份目录移出 Web 根或对 `backup/` 做 deny 规则；备份文件名使用不可枚举随机值；导出功能最小权限运行并记录审计日志；口令使用加盐强哈希替代裸 MD5。
