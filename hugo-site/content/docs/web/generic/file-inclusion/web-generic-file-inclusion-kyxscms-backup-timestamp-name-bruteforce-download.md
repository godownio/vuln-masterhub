---
id: web-generic-file-inclusion-kyxscms-backup-timestamp-name-bruteforce-download
title: 后台数据库备份文件名可预测且存于公开目录：爆破 Ymd-His 时间戳下载 .sql.gz 拖库（含管理员哈希）
type: scenario
domain: web
path: web/generic/file-inclusion
technique: database-backup-timestamp-filename-bruteforce-download
tags:
- php
- cms
- database-backup
- predictable-filename
- information-disclosure
- brute-force
- password-hash
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-14'
verification:
  verified_by: V1199
  verified_at: '2026-12-14T00:59:33+08:00'
  notes: 已对照原文及全部13张图片核对；Databasec备份文件名Ymd-His-1.sql.gz、/public/database公开路径、exp输出URL、浏览器下载16.5KB、解压后ky_member含admin的32位MD5哈希均与卡片一致；原文未给CMS版本，affected_versions未填正确
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-kyxscms-backup-timestamp-name-bruteforce-download/
draft: false
kb_aliases:
- 数据库备份文件名爆破
- 时间戳备份文件下载
- /public/database 备份泄露
- sql.gz 拖库
- 备份文件可预测文件名
- 后台导出数据库泄露
---

## 一句话结论

CMS 后台「数据库备份」把导出的 SQL 备份按 `date('Ymd-His')-<part>.sql.gz` 命名并存放在 Web 公开目录（如 `/public/database/`），文件名只取决于备份时刻、无需登录即可下载；在备份时间窗口内爆破时间戳（或用已知的触发时间直接构造）即可拿到整库备份，其中包含管理员账号密码哈希等敏感数据。

## 原理

- **导出实现**：`Database.php->export()` 生成 `$file = ['name' => date('Ymd-His', time()), 'part' => 1]`，交给 `Databasec` 类写备份；`open()` 里文件名拼接为 `{$path}{$file['name']}-{$file['part']}.sql`，压缩开启时追加 `.gz`。路径默认 `/public/database/`，可在设置中修改。
- **可预测性**：文件名唯一变量是备份时刻（精确到秒），格式固定 `Ymd-His`；分片从 1 开始。攻击者只要知道大致备份时间（例如自己触发的导出、管理员操作时间、页面时间戳、服务器 Date 头），就能在秒级窗口内枚举出文件名。
- **公开可访问**：备份文件落在 Web 根下且无访问控制，下载不需要会话——即使没有后台权限，只要备份文件存在且名字被猜中即可下载。
- **数据内容**：备份为全库 SQL，含 `ky_member` 等表的结构与数据；原文解压后可见管理员行 `INSERT INTO ky_member VALUES ('1','admin','6a50db79846a12803917c3df317fa0c7',...)`——32 位 MD5 口令哈希，可离线爆破/撞库，进一步接管后台。
- **利用链**：获取后台权限（默认口令/其它漏洞）→ 触发一次数据库导出 → 用服务器时间构造/爆破文件名 → 未授权下载备份 → 解压取哈希/敏感数据。
- **为什么算漏洞**：备份命名无随机性、目录公开、下载无鉴权；即使备份功能本身需要后台，泄露面也扩展到任何知道文件名的人。

## 触发条件

- 目标 CMS 后台具备数据库导出功能，备份文件写入 Web 可访问目录（原文默认 `/public/database/`）。
- 备份文件已存在（管理员曾导出，或攻击者用后台权限触发一次导出）。
- 攻击者能估计备份时间（触发时间、服务器时间头、页面时间）。
- 目录列表关闭也不影响：文件名规则已知，直接按时间戳拼 URL 请求即可。

## 利用步骤

1. 确认备份目录与命名规则（默认 `/public/database/Ymd-His-1.sql.gz`；可在设置中改路径/是否压缩）。
2. 触发或估计一次备份时间：有后台权限时调用导出接口；无权限时依据管理员操作时间/服务器时间推测。
3. 在时间窗口内枚举文件名：以秒为单位生成 `YYYYmmdd-HHMMSS-1.sql.gz`，逐个 GET；可先请求 `-1` 分片，命中后按分片序号继续。
4. 下载 `.sql.gz` 解压，检索 `INSERT INTO` 语句中的管理员/会员密码哈希、邮箱、密钥等。
5. 对哈希离线爆破或撞库，登录后台/其它系统，扩大控制。

## PoC

```python
# 触发导出后按时间戳构造文件名（原文 exp 思路，省略登录部分）
import time, requests
t = time.strftime("%Y%m%d-%H%M%S", time.localtime())   # 以服务器时间为准，可前后扩窗口
url = f"http://target/public/database/{t}-1.sql.gz"
r = requests.get(url)
print(r.status_code, len(r.content))
```

```text
# 备份内容片段（解压后）
INSERT INTO `ky_member` VALUES ('1','admin','6a50db79846a12803917c3df317fa0c7','30','2130706433','1585136962','1');
```

说明：原文 exp 登录后台（默认 admin/admin）触发导出并输出备份 URL，浏览器直接下载 16.5KB 的 `.sql.gz`，解压可见全库与管理员哈希。实战中无后台权限时按时间窗口爆破文件名即可。仅限授权环境。

## 变体与关联

- [[web-generic-file-inclusion-backup-downfile-name-traversal-read]]：备份下载参数路径穿越读取，与本卡的「可预测文件名直接下载」互为补充。
- [[web-php-file-inclusion-jfinalcms-database-delete-backup-name-traversal]]：备份文件名/路径处理不当的另一类问题。
- [[web-php-wordpress-backup-sql-phpass-credential]]、[[web-php-dujiaoka-admin-password-hash-reproduce]]：从备份/数据库泄露口令哈希并复现的后续链。
- 变体：文件名规则可能是 `Ymd-His`、Unix 时间戳、`backup_<time>` 等，按源码/报错确认；压缩关闭时为 `.sql`；分片多时枚举 `-2`、`-3`。
- 边界：备份目录禁止访问、文件名加入随机串、备份不落 Web 根时失效；时间窗口过大时爆破成本上升，可结合服务器时间偏差校准。

## 检测与防御

- **修复**：备份文件名使用高熵随机串，备份目录移出 Web 根或加鉴权；下载需管理员会话与一次性令牌。
- **加固**：导出后通知管理员文件名（邮件/站内信）；备份文件定期清理；Web 服务器禁止访问备份目录。
- **检测**：对 `/public/database/` 等目录的高频 404/200 请求（时间戳枚举特征）；备份目录访问日志；数据库中管理员哈希变更监控。
