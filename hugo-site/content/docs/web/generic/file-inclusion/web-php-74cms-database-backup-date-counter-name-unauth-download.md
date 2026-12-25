---
id: web-php-74cms-database-backup-date-counter-name-unauth-download
title: 74CMS 后台数据库备份文件名可预测：/data/backup/database/YYYYMMDD_N/YYYYMMDD_N_1.sql，按日期枚举即可未授权下载整库 SQL
type: scenario
domain: web
path: web/generic/file-inclusion
technique: 74cms-database-backup-date-counter-name-bruteforce-download
tags:
- php
- cms
- 74cms
- database-backup
- predictable-filename
- information-disclosure
- brute-force
- unauthenticated
- credential-leak
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
affected_versions: 74cms 4.x（原文：测试版本 74cms_Home_Setup_v4.2.3，作者称「4.X均通用」）
verification:
  verified_by: V1378
  verified_at: '2026-12-18T20:01:31+08:00'
  notes: 已对照原文与 13 张截图核对：_make_backup_name()（date('Ymd_')+当天序号）与 _sava_sql()（$_backup_name.'_'.vol.'.sql'）源码、路径 data/backup/database/20190105_1/20190105_1_1.sql（截图 11）、Python 脚本按 2017-2019 日期枚举并命中 20170417_1/20170417_1_1.sql（截图 12）均一致；原文明确称「4.X均通用」，affected_versions 保留 74cms 4.x 正确；dedup 复查 top 候选 kyxscms 为不同产品（/public/database/、Ymd-His 秒级时间戳、.sql.gz），非同链，保留独立卡理由成立；其它 related 为不同 CMS 备份下载/删除卡。关联卡均存在。
url: /docs/web/generic/file-inclusion/web-php-74cms-database-backup-date-counter-name-unauth-download/
draft: false
kb_aliases:
- 74cms 数据库备份下载
- 74cms 备份文件名可预测
- data/backup/database 下载
- 74cms 备份文件爆破
- 骑士CMS 备份下载
- Ymd 日期序号 备份命名
---

## 一句话结论

74CMS 后台数据库备份把 SQL 写到 Web 根下的 `/data/backup/database/<date>_<n>/<date>_<n>_<vol>.sql`：`_make_backup_name()` 用 `date('Ymd_', time())` 拼出当天序号（`20190105_1`），`_sava_sql()` 再拼 `_<vol>.sql`（`20190105_1_1.sql`）——文件名只由备份日期、当天序号和分卷号决定且目录可匿名访问，按日期枚举 `YYYYMMDD_1/YYYYMMDD_1_1.sql` 即可未授权下载整库备份，从中拿到管理员口令哈希等敏感数据。

## 原理

- **命名规则**（`Application/Admin/Controller/DatabaseController.class.php` 第 130-162 行 `_make_backup_name()`）：`$today = date('Ymd_', time());` 然后扫描 `DATABASE_BACKUP_PATH` 下以 `$today` 为前缀的目录，取 `intval(str_replace($today,'',$file))` 作为当天已有序号；当天已有备份则 `$today .= max($today_backup) + 1`，否则 `$today .= '1'`。得到 `YYYYMMDD_1`、`YYYYMMDD_2`… 形式。
- **文件名拼接**（第 214-217 行 `_sava_sql($vol)`）：`file_put_contents(DATABASE_BACKUP_PATH . $this->backup_name . '/' . $this->backup_name . '_' . $vol . '.sql', $this->dump_sql)`，即 `data/backup/database/20190105_1/20190105_1_1.sql`。
- **未授权可达**：备份目录在 Web 根下，`.sql` 是静态文件，Web 服务器直接提供下载，不需要登录态；命名中没有任何随机数，日期（服务器日期，可由 Date 头/页面时间推算）+ 序号（一般从 1 开始）+ 分卷号（一般 1）即可构造路径。
- **攻击方式**：按日期逐天尝试 `{YYYYMMDD}_1/{YYYYMMDD}_1_1.sql`；命中 200 即拿到整库 dump（备份由各种表的 INSERT 组成，含管理员/会员账号与 MD5 口令哈希）。
- **原文验证**：作者用 Python 脚本遍历 2017-2019 每一天的 `YYYYMMDD_1/YYYYMMDD_1_1.sql`，实战成功下载到 `20170417_1/20170417_1_1.sql`；原文同时提到该问题「4.X 均通用」。

## 触发条件

- 目标为 74CMS 4.x，且管理员曾执行过（或被诱导执行）后台数据库备份，备份文件仍留在 Web 可访问目录。
- `/data/backup/database/` 目录未禁止 Web 访问（无 .htaccess deny / 反代拦截）。
- 攻击者能估算备份发生的日期范围（可用服务器 Date 头、前台时间等）。

## 利用步骤

1. 确认目标 74CMS 指纹与 `/data/backup/database/` 目录路径。
2. 按日期范围枚举：`GET /data/backup/database/{YYYYMMDD}_1/{YYYYMMDD}_1_1.sql`；若同日有多次备份，再试 `_2`、`_3`… 及分卷 `_1`、`_2`…
3. 命中 200 下载 `.sql`，在 `INSERT INTO` 中找管理员/会员口令哈希、邮箱、配置值等。
4. 对 MD5 哈希离线爆破或撞库，登录后台或复用到其它系统。

## PoC

```python
import requests, datetime
d = datetime.date(2017, 1, 1)
while d <= datetime.date(2019, 12, 31):
    s = d.strftime("%Y%m%d")                      # 原文脚本按 2017-2019 每天枚举
    url = f"http://target/data/backup/database/{s}_1/{s}_1_1.sql"
    r = requests.get(url)
    if r.status_code == 200:
        print("HIT:", url); break
    d += datetime.timedelta(days=1)
```

```text
# 命中示例（原文实战）
http://target/data/backup/database/20170417_1/20170417_1_1.sql
```

## 变体与关联

- 同类「备份文件名可预测 → 匿名下载」：[[web-generic-file-inclusion-kyxscms-backup-timestamp-name-bruteforce-download]]（Ymd-His 时间戳 + .sql.gz）、[[web-php-pigcms-database-export-backup-sql-unauth-download]]（导出接口未授权直接给出文件名）。
- 关联：[[web-php-wordpress-backup-sql-phpass-credential]]（备份 SQL 泄露口令哈希的后续利用）。
- 变体：日期范围未知时结合 74CMS 备份目录的目录列表（若开启）或日志/缓存文件；同日多次备份时序号递增；分卷号按 `_1`..`_n` 枚举。
- 边界：备份目录被 Web 服务器拒绝访问、文件名改随机、备份文件被清理或移出 Web 根时失效。

## 检测与防御

- 修复：备份文件名加入高熵随机串，或把备份目录移出 Web 根/加鉴权（下载需管理员会话与令牌）。
- 加固：Web 服务器对 `/data/backup/` 目录做 deny；备份完成后及时清理或移走。
- 检测：日志中对 `/data/backup/database/` 的大量 404/200 请求（日期枚举特征）；备份目录匿名访问。
