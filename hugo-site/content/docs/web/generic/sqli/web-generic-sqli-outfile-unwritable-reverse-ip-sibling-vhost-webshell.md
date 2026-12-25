---
id: web-generic-sqli-outfile-unwritable-reverse-ip-sibling-vhost-webshell
title: SQL 注入 INTO OUTFILE/--file-write 遇目标 web 目录不可写：反查同 IP 历史域名找可写旁站 webroot 写 WebShell
type: scenario
domain: web
path: web/generic/sqli
technique: sqli-outfile-unwritable-reverse-ip-sibling-vhost
tags:
- sqli
- mysql
- into-outfile
- file-write
- webshell
- reverse-ip
- vhost
- recon
- writable-directory
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V910
  verified_at: '2026-11-17T15:32:36+08:00'
  notes: '已对照原文全文与21张图核对：图02登录API account/password 报错回显完整 SQL（Invalid query: select ... where password=...）；图03端口扫描含80/888/9090/9091；图10 info.php 泄露 DOCUMENT_ROOT=/var/www/html/25u_ft、SERVER_ADDR=172.18.9.49；图11 sql-shell INTO OUTFILE 因不支持堆叠查询被拒；图12 --file-read 成功；图17 IP反查历史域名 www.m****n.cn（2019-04-18—2019-07-10）；图18 ThinkPHP 报错页泄露 /var/www/html/<forum>/ThinkPHP/Common/functions.php；图19 旁站 1.php 执行 phpinfo（PHP 5.3.3，主机 iZ94gta4o3uZ）；图20 文件管理器浏览 /var/www/html/25u_ft；图21 whoami=apache、ifconfig 172.18.9.49 与图10一致。原文未展示旁站写入的具体 --file-write 命令（仅称''重复之前的写入操作一下就成功了''），卡片第6步已标注为推断，confidence medium 恰当。dedup：与 general-log 写马卡（已知可写 webroot）、upload-dir 发现卡（同站上传确认可写目录）触发条件与发现路径不同，非同一条链，append 可成立；其余候选（瑞友/phpstudy/order-by/弱口令）均 related。原文无版本信息，未设 affected_versions；wikilink 三张目标卡均存在。未复跑 PoC（原文为不可信数据）。'
url: /docs/web/generic/sqli/web-generic-sqli-outfile-unwritable-reverse-ip-sibling-vhost-webshell/
draft: false
kb_aliases:
- SQL 注入写马权限不足 旁站
- 反查 IP 历史域名写 shell
- 同机多站点 OUTFILE 写马
- --file-write 不可写绕道旁站
- 历史域名遗留站点 getshell
---

## 一句话结论

SQL 注入账号具备 FILE/高权限、`--file-read` 能读文件，但 `INTO OUTFILE`/`--file-write` 往当前站点 webroot 写入被拒时，可反查目标 IP 的**历史绑定域名**，找到同主机上的遗留/共用站点（旁站），把 WebShell 写进旁站可写的 webroot——同一台服务器、同一个 mysqld，换一个目录即可完成从 SQL 注入到 RCE。

## 原理

- MySQL 的 `FILE` 权限同时控制 `LOAD_FILE()`、`INTO OUTFILE/DUMPFILE`，但**写入能否落盘还取决于 mysqld 进程 OS 用户对目标目录的文件系统写权限**：目录属主/权限不允许时，语句报错或写入失败，而 `LOAD_FILE` 读取 world-readable 文件仍然成功——这正是原文“只有读取权限，没有写入权限”的表现。
- 单台服务器常同时承载多个 vhost（历史项目、旧域名、旁站）。过期未清理的域名可能仍解析到同一 IP、站点文件与 webroot 一并遗留，且其目录权限往往比主站宽松（可被 mysqld/apache 写入）。
- 通过 IP 反查服务可得到“该 IP 绑定过的域名 + 时间区间”；旧域名仍可访问时，报错页/phpinfo 等会泄露其绝对路径（本例旧论坛是 ThinkPHP，异常页给出 `FILE: /var/www/html/<forum>/ThinkPHP/Common/functions.php`），为 OUTFILE 提供精确目标路径。
- 写入旁站 webroot 的 webshell 由 web 服务器用户执行（原文 `whoami` 为 apache），可直接浏览 `/var/www/html/` 下其它站点目录（包括原目标站源码目录）并打包带走。
- 本链前半段说明“如何拿到写入条件”：登录 API 参数拼接造成报错注入，错误页回显完整 SQL（`Invalid query: select ... where password=...`），sqlmap 得到低权 DB 用户（developer@%）与多库列表，原文称进一步拿到数据库 root 权限；再 dump `g_user` 表的 `g_name/g_password` 登录 9090 管理后台（后台无上传功能，才转向文件写入）。

## 触发条件

- 注入账号具备 `FILE` 权限（DBA/root 或被显式授予），`--file-read` 可读文件、能枚举库表。
- 当前站点 webroot 对 mysqld 进程不可写（目录权限、属主或 `secure_file_priv` 不覆盖该路径）。
- 同一 IP 上存在其它 vhost，且其 webroot 可写、可通过历史域名/旁站扫描到达。
- 能通过 IP 反查等方式获得该 IP 的历史域名。

## 利用步骤

1. 确认注入点：请求参数加单引号，页面报错并回显完整 SQL 语句（`Invalid query: ...`），闭合后恢复正常。
2. sqlmap 接管：枚举当前用户/库/表；`--file-read` 读取目标站 `info.php` 等文件成功，同时从 phpinfo/报错页获得绝对路径（如 `/var/www/html/<site>/`）。
3. 尝试写马：`--sql-shell` 中 `select "<?php ... ?>" into outfile ...` 被 sqlmap 拒绝（非查询语句需堆叠查询）；改用 `--file-write` 指向该 webroot，仍失败——当前目录不可写。
4. 转向后台：dump 管理表（原文 `g_user` 的 `g_name,g_password`）得到管理员口令，登录管理端口（原文 9090）后台；后台无上传功能，回到文件写入路线。
5. 反查 IP：在 IP 反查站点查到该 IP 绑定过的历史域名（原文 `www.m****n.cn`，2019 年绑定区间），访问发现是与目标同机的旧论坛（ThinkPHP），其报错页泄露绝对路径。
6. 重复写入：对同一注入点再次 `--file-write`，把 PHP 马写到旁站可写 webroot（如 `/var/www/html/<forum>/1.php`），一次成功（原文只写“重复之前的写入操作，一下就成功了”，未展示具体命令，此处为结合上下文的推断，故本卡 confidence 为 medium）。
7. 访问 `http://<旧域名>/1.php` 执行命令（apache 权限，`uname`/`ifconfig` 确认与目标同机、IP 一致），浏览 `/var/www/html/<site>/` 打包目标源码。

## PoC

```bash
# 读文件确认 FILE 权限与绝对路径
sqlmap -r req.txt --file-read "/var/www/html/<site>/info.php"

# 写当前站点 webroot：失败（目录不可写）
sqlmap -r req.txt --file-write ./shell.php --file-dest "/var/www/html/<site>/1.php"

# 反查 IP 历史域名后，对同机可写旁站 webroot 重试：成功
sqlmap -r req.txt --file-write ./shell.php --file-dest "/var/www/html/<forum>/1.php"

# 访问旁站马并执行
curl "http://<old-domain>/1.php" -d "x=phpinfo();"
```

## 变体与关联

- 与 [[web-generic-sqli-mysql-outfile-upload-dir-writable-discovery-webshell]] 对比：同属“OUTFILE 写马遇不可写目录后找可写路径”，该卡用站点自身上传功能确认同站可写目录；本卡在无上传、目标目录不可写时，通过反查 IP 历史域名找到**同机旁站**的 webroot。
- 相关写文件通道：[[web-generic-sqli-mysql-outfile-general-log-webshell]]、[[web-generic-sqli-error-based-into-outfile-phpstudy-webshell]]。
- 变体：`secure_file_priv` 限制目录时改用 general_log/slow_query_log 写文件，或堆叠查询/写 UDF；旁站可写目录也可通过全端口扫描与站点指纹发现，不必依赖历史域名。

## 检测与防御

- 检测：MySQL 进程对 web 目录的异常写操作；webroot 出现新的 `.php` 文件；同一主机多 vhost 目录权限不一致；过期域名仍解析到生产 IP；登录接口报错页回显完整 SQL。
- 防御：数据库账号最小权限（业务账号去掉 `FILE`）、`secure_file_priv` 指向非 web 目录；web 目录与 mysqld 运行用户隔离（mysqld 不得写 webroot）；清理历史域名解析与遗留站点文件；同机多站点统一目录权限；生产环境关闭 SQL 报错回显。
