---
id: web-generic-sqli-mysql-load-file-root-directory-listing-freebsd
title: MySQL LOAD_FILE(char(47)) 在 FreeBSD/SunOS 回显根目录列表：SQL 注入逐层列目录定位 Web 根
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-load-file-directory-listing-freebsd-path-discovery
tags:
- sqli
- mysql
- load_file
- directory-listing
- freebsd
- path-discovery
- file-read
- union
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V864
  verified_at: '2026-11-16T15:08:07+08:00'
  notes: 已对照原文与23张图核对：图5 明确 load_file(char(47)) 可列 FreeBSD/Sunos 根目录，图6 LOAD_FILE(/) UNION 回显根目录条目，图7/8 逐层到 /home/db/www/<站点> 并列出 index.php/upload 等，图19 PHP 5.2.17 FreeBSD 9.2-RELEASE；原语与逐层列目录方法一致。原文未解释底层实现且仅 FreeBSD 9.2 验证，confidence=medium 合理；未标组件版本，未设 affected_versions 正确；与 web-generic-sqli-mysql-union-load-file-read（读普通文件）非同链；未复跑 PoC
url: /docs/web/generic/sqli/web-generic-sqli-mysql-load-file-root-directory-listing-freebsd/
draft: false
kb_aliases:
- load_file 列目录
- load_file(char(47))
- FreeBSD load_file 根目录
- SQL 注入目录遍历找 web 根
- SunOS load_file 目录列表
---

## 一句话结论

在 FreeBSD/SunOS 上，MySQL `LOAD_FILE()` 以目录路径（如 `char(47)` 即 `/`）为参数时会把该目录的条目列表返回，SQL 注入点把 `LOAD_FILE('/')` 放在 UNION 回显列即可「列目录」；从根目录逐层向下读（`LOAD_FILE('/home')`、`LOAD_FILE('/home/db/www')` …）可以定位 Web 根，再配合 `LOAD_FILE('文件路径')` 读取源码/配置拿数据库凭据与后台口令。

## 原理

- 正常认知里 `LOAD_FILE()` 只能读普通文件；但在 FreeBSD（原文 9.2）以及 SunOS 等系统的 MySQL 构建中，对目录路径调用 `LOAD_FILE()` 会把目录项内容以某种形式返回，UNION 回显后表现为目录列表（原文截图可见 `bin boot dev etc ...` 等根目录条目）。
- 用 `char(47)` 表示 `/` 可以避免注入上下文中的引号/斜杠过滤（原文注入点把空格用 `explode(" ",$id)[0]` 截断，因此 payload 用 `/**/` 代替空格）。
- 拿到目录列表后，按已知目录名逐层拼接读取：先列 `/`，再列 `/home`、`/home/db`、`/home/db/www`、站点目录……直到看到 `index.php`、`upload/` 等 Web 根特征，即得到 Web 根的绝对路径；同一入口还能直接读 `newsform.php` 等源码，确认注入点的过滤逻辑与数据库连接配置。
- 该原语的价值：在无法通过报错/`@@datadir`/默认路径猜测获得 Web 根时，用数据库自身的文件读取把文件系统「列」出来，属于信息收集阶段的完整文件读取原语。

## 触发条件

- SQL 注入可执行 UNION 且页面有回显位；数据库用户具备 `FILE` 权限（本例 `--is-dba` 为 True），`secure_file_priv` 允许读取目标路径。
- 数据库服务器为 FreeBSD/SunOS（Linux 下 `LOAD_FILE()` 对目录通常返回空/报错，需要改用其他路径发现方式）。
- 注入点过滤了空格或引号，需要用 `/**/`、`char()` 等编码形式构造。

## 利用步骤

1. 确认列数与回显位（本例 8 列 UNION）。
2. 提交 `id=1/**/union/**/select/**/1,2,3,4,5,6,7,LOAD_FILE(char(47))`，观察响应中是否出现根目录条目。
3. 逐层列目录：把参数换成已知目录（如 `LOAD_FILE('/home')`），从列表中选择下一层目录名继续，直到找到 `index.php`/`upload` 等 Web 根特征。
4. 对找到的 Web 根读取 `config.php`/`newsform.php` 等源码，提取数据库账号口令、后台路径与过滤逻辑。
5. 后续结合数据库写文件或后台上传继续 getshell（见关联卡）。

## PoC

```text
GET /newsform.php?id=13237/**/union/**/select/**/1,2,3,4,5,6,7,LOAD_FILE(char(47)) HTTP/1.1
```

响应回显（原文）：`bin boot dev etc home ...` 根目录列表；随后逐层 `LOAD_FILE('/home/db/www/...')` 定位站点根目录，最终在 Web 根看到 `index.php`、`upload/` 等路径。

## 变体与关联

- 通用 `LOAD_FILE` 文件读取：[[web-generic-sqli-mysql-union-load-file-read]]。
- 读到的 Web 根/可写目录可用于 SQL 写马：[[web-generic-sqli-mysql-outfile-upload-dir-writable-discovery-webshell]]、[[web-generic-sqli-mysql-outfile-general-log-webshell]]。
- 平台差异：Windows 下 `LOAD_FILE('C:/')`、Linux 下目录读取通常不可用，需改用 `@@datadir/@@basedir`、报错路径、应用配置等来源。
- 本卡 confidence 为 medium：原文有截图佐证目录列表回显，但未解释底层实现，且仅 FreeBSD 9.2 环境验证。

## 检测与防御

- 数据库：撤销业务账号 `FILE` 权限，`secure_file_priv` 指向固定目录或 NULL；监控 `LOAD_FILE(` 异常调用与大范围目录读取。
- Web：SQL 全部参数化，禁止注入；应用账号与数据库账号分离，数据库不暴露在本机外。
- 检测：SQL 日志/流量中出现 `LOAD_FILE(char(47))`、`LOAD_FILE('/')` 等目录探测特征；同一注入点短时间内大量 `LOAD_FILE` 请求。
