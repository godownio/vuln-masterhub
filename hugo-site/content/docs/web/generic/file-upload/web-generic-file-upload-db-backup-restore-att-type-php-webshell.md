---
id: web-generic-file-upload-db-backup-restore-att-type-php-webshell
title: 后台上传类型设置过滤 php：用数据库备份-修改 SQL-恢复篡改 att_type 白名单后上传 PHP getshell
type: scenario
domain: web
path: web/generic/file-upload
technique: db-backup-restore-upload-type-config-tamper
tags:
- php
- cms
- file-upload
- backup-restore
- config-tamper
- whitelist
- webshell
- admin
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1241
  verified_at: '2026-12-14T10:24:02+08:00'
  notes: 已对照原文全文与17张图核对：配置页 att_type 经 str_replace('php','x',strtolower(addslashes(...))) 过滤、后台数据库备份下载 emlog_*.sql、INSERT INTO emlog_options 的 att_type 行改为含 php、导入本地备份恢复后设置页显示 php、文章附件上传 shell.php 后 /content/uplo... 返回 PHP 5.5.38 phpinfo 均一致；插件 ZIP 上传 a/a.php 返回 /content/plugins/a/a.php phpinfo 亦与 skipped 理由一致。dedup 重跑 top 候选 web-generic-file-upload-admin-upload-type-setting-append-php 为 likely_duplicate/append_scenario（trigram 0.12），核对为『配置页可直接编辑无过滤』场景，本卡前提是表单层过滤后用备份恢复写库，写库原语与触发条件不同，dedup_review 理由成立，保留。原文未写 CMS 全名与版本（按 emlog_ 表前缀等证据识别为 emlog 系），未设 versions。PoC 未本机复跑；frontmatter 无 sources/source_url。
url: /docs/web/generic/file-upload/web-generic-file-upload-db-backup-restore-att-type-php-webshell/
draft: false
kb_aliases:
- 备份恢复改上传配置
- att_type 追加 php
- 数据库备份绕过上传限制
- 恢复备份 getshell
- 上传后缀黑名单绕过
- 配置存数据库备份篡改
---

## 一句话结论

当后台把「允许上传的附件类型」存在数据库、配置页保存时用 `str_replace('php','x',...)` 过滤危险后缀时，已进入后台的攻击者可以走另一条写库通道：用后台「数据库备份」下载 SQL，把 `att_type` 的值改成含 `php`，再用「导入本地备份」恢复，配置即被绕过；随后在文章附件上传处上传 `.php` 文件，落到 Web 目录执行 getshell。

## 原理

- 上传接口的校验依据是数据库里的 `att_type`（允许的附件类型串），不是代码常量；配置页的 `str_replace('php','x', strtolower(addslashes($_POST['att_type'])))` 只过滤「表单提交」这一条路径，配置项本身仍是普通数据行。
- 后台「数据库备份」把整库导出成纯文本 `.sql`，其中的 `INSERT INTO <prefix>options ... 'att_type'` 行可直接编辑；「导入本地备份」再把编辑后的 SQL 导回数据库——等价于绕过配置页过滤，直接写配置表。
- 恢复后配置页与上传接口读到的新白名单已含 `php`，`str_replace` 不会再介入（它只在保存表单时执行）；上传 `.php` 附件不再被拒，文件按业务逻辑落到 Web 可访问目录（如 `content/upload/`），Web 服务器按后缀交给 PHP 解析执行。
- 为什么成立：安全限制被放在 UI/表单层，而数据库备份/恢复是写同一份配置的另一条合法通道；备份文件是明文、可任意编辑，恢复时也没有「危险后缀」二次校验。
- 文章目标为 emlog 系 PHP CMS（备份文件名 `emlog_*.sql`、表前缀 `emlog_`、`EM_AUTHCOOKIE`），但「配置存库 + 备份恢复可写」的模式在同类 CMS 中普遍存在。

## 触发条件

- 攻击者已持有后台管理员会话（弱口令、Cookie 伪造、越权等）。
- 后台提供数据库备份下载与本地备份导入（或任意可写配置表的 SQL 执行入口）。
- 上传类型等安全配置存放在数据库，且上传接口从数据库读取该配置。
- 上传目录位于 Web 可访问路径且允许执行 PHP。

## 利用步骤

1. 进入后台「设置」，尝试在附件类型里添加 `php`，确认被替换（如 `php` → `x`），说明存在表单层过滤。
2. 打开后台「数据/数据库备份」，全选数据表备份，下载 `.sql` 文件到本地。
3. 在 SQL 中定位附件类型配置行（如 `INSERT INTO emlog_options ... 'att_type' ...`），在值末尾追加 `,php` 后保存。
4. 使用后台「导入本地备份」上传修改后的 `.sql` 完成恢复。
5. 回到设置页确认附件类型已包含 `php`（说明配置生效）。
6. 在文章发布/附件上传处上传 `shell.php`（如 `<?php phpinfo();?>` 或一句话），访问上传后的落地路径验证执行。

## PoC

修改备份 SQL 中的配置行（示意）：

```sql
INSERT INTO emlog_options (option_id, option_name, option_value, ...)
VALUES (30, 'att_type', 'rar,zip,gif,jpg,jpeg,png,txt,pdf,docx,doc,xls,xlsx,php', ...);
```

```php
<?php phpinfo(); ?>
```

恢复备份后，通过文章附件上传 `shell.php`，请求其落地路径（原文在 `/content/uplo...` 下返回 PHP 5.5.38 的 phpinfo 页面）即证明执行。

## 变体与关联

- **同 sink 的其它写库原语**：前台 SQL 注入直接 `UPDATE` 配置表改白名单（见 [[web-php-rce-frphp-cms-sqli-upload-whitelist-cache-php]]）；后台配置页本身允许追加 `php` 时无需绕过（见 [[web-generic-file-upload-admin-upload-type-setting-append-php]]）。
- **黑名单形态**：若配置是「禁止上传类型」，则从黑名单值里删掉 `php` 后恢复，效果相同。
- **备份功能自身的其它风险**：备份文件可预测/可匿名下载、恢复参数路径穿越等（见库内备份类卡片）。
- **其它后台 getshell 路径**：插件/模板 ZIP 上传经解压落 PHP（见 [[web-generic-file-upload-emlog-admin-plugin-zip-same-name-php-webshell]]、[[web-generic-file-upload-emlog-template-zip-header-php-rce]]）。
- **边界**：不同 CMS 的备份/恢复实现（导出格式、是否校验、是否需清缓存）不同，改库后可能需要清缓存/重新登录才生效；上传目录禁脚本执行时降级为任意文件写。

## 检测与防御

- **修复**：上传白名单在服务端硬编码或在保存时强制剔除危险后缀（不能只靠 `str_replace` 单次替换），并对最终入库值做二次校验；恢复备份时校验配置项合法性，危险变更需二次确认。
- **加固**：上传目录禁止脚本执行（Nginx/Apache 配置）；后台备份/恢复操作做审计与告警（下载后紧接导入、`att_type` 变更）；备份文件加密或限制下载权限。
- **检测**：`att_type` 等安全配置出现 `php`/`phtml`/`php5`；数据库备份下载与恢复在时间上紧邻；上传目录新增 `.php` 并被访问；Web 日志出现 `/content/uplo*/*.php` 等异常路径。
