---
id: web-php-rce-pbootcms-upgrade-controller-sql-error-file-read
title: PbootCMS 后台升级功能任意文件读取：list 参数进 SQL 执行分支，报错回显文件内容（Windows 路径穿越）
type: scenario
domain: web
path: web/php/rce
technique: pbootcms-upgrade-sql-error-file-read
tags:
- php
- pbootcms
- cms
- backend
- arbitrary-file-read
- sql-error
- path-traversal
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: PbootCMS v2.0.7
verification:
  verified_by: V1191
  verified_at: '2026-12-13T21:52:09+08:00'
  notes: 已对照原文核对：UpgradeController::update 的 list->/script/ 分支、RUN_PATH+/upgrade 拼接 file_get_contents、upsql 按分号拆分经 amd/query/exec 执行、error 回显 SQL 原文与源码一致；payload list=/script/../../../config/database.php 及 Windows 可穿越/Linux 需真实 script 目录的边界与原文一致；原文未给该步响应截图，confidence medium 合理；affected_versions 按原文 v2.0.7
url: /docs/web/php/rce/web-php-rce-pbootcms-upgrade-controller-sql-error-file-read/
draft: false
kb_aliases:
- UpgradeController 任意文件读取
- PbootCMS 升级功能读文件
- SQL 报错回显文件内容
- /script/ 路径穿越读文件
- upsql 读文件
---

## 一句话结论

PbootCMS 后台升级接口 `UpgradeController::update()` 把 POST `list` 拆成文件列表，值中含 `/script/` 的项进入“SQL 更新”分支：拼出 `RUN_PATH . '/upgrade' . $value` 后 `file_get_contents` 读取、按 `;` 拆分逐条执行，SQL 失败时 `error()` 把整条语句（也就是读到的文件内容）拼进错误信息返回。把 `list` 设为 `/script/../../../config/database.php`，配置文件内容就被当作“SQL 语句”原样回显，形成任意文件读取；Windows 的路径解析允许穿过不存在的 `script` 目录上跳，Linux 则要求目标存在真实的 `/script/` 目录。

## 原理

- **入口与分支**：`update()` 接收 `post('list')` 后 `explode(',', $list)`；对每项判断 `stripos($value, '/script/') !== false` 为真时放入 `$sqls`（跳过文件更新分支），否则按升级文件处理（`copy` 备份/覆盖）。
- **读取与执行**：`$sqls` 非空时，对每项拼 `$path = RUN_PATH . '/upgrade' . $value`，`file_exists` 后 `$sql = file_get_contents($path)`，再交给 `upsql($sql)`。
- **SQL 报错回显**：`upsql()` 用 `;` 拆分字符串并逐条 `Model::amd()` → `query($sql,'master')` → 数据库驱动直接 `exec($sql)`；执行失败调用 `error($sql,'master')`，后者把 `lastErrorMsg()` 与**整条 SQL 原文**拼进“执行SQL发生错误！…语句：…”返回。由于“SQL”实际是文件内容，第一条非法语句必然失败，错误信息就把文件内容完整带出。
- **路径穿越的成立条件**：`RUN_PATH . '/upgrade' . '/script/../../../config/database.php'` 中 `script` 目录并不存在。Windows 对路径做词法归一化，允许不存在组件的 `..` 上跳，最终落到站点根 `config/database.php`；Linux 解析路径时要求中间目录真实存在，`script` 不存在则无法上跳，需要目标上恰有可用的 `/script/` 目录（例如框架/程序自带）才能复用。
- **危害**：升级功能要求后台管理员权限，但文件读取本身不依赖数据库类型（SQLite/MySQL 驱动都会执行并回显错误），可读取 `config/database.php` 等配置获得数据库口令，或读取其它 Web 用户可读文件；同时 `$sqls` 分支的本质是“执行任意 SQL”，若攻击者能控制 `runtime/upgrade` 下文件内容则可进一步执行任意 SQL。

## 触发条件

- 已取得后台管理员权限（升级功能在后台）。
- 目标为 Windows 部署（或不存在的中间目录可被穿越的平台），或目标上存在真实的 `/script/` 目录。
- `config/database.php` 等目标文件对 Web 进程可读；升级接口未被禁用或加额外校验。
- 数据库中不存在会提前中断流程的其它因素（首条非法 SQL 即触发回显，通常必然满足）。

## 利用步骤

1. 登录后台，确认升级接口可访问：`/admin.php?p=/Upgrade/update`。
2. 发送 POST，`list` 指向目标文件：`list=/script/../../../config/database.php`。
3. 读取响应中的错误信息，“语句：”之后即文件内容（Windows 下直接成功）。
4. 用读到的数据库配置（类型、路径/口令）衔接后续利用，或继续读取其它绝对/相对路径文件。
5. Linux 目标先探测站点上是否存在 `/script/` 一类真实目录，再按目录深度调整 `../` 数量。

## PoC

```http
POST /admin.php?p=/Upgrade/update HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: <后台会话>

list=/script/../../../config/database.php
```

```text
响应（示意）：执行SQL发生错误！错误：...，语句：<?php return array('database'=>array('type'=>'sqlite',...));
```

说明：原文未给出该步的响应截图，按源码路径与原文描述整理，标 confidence medium；Windows 下路径词法归一化是成立关键。

## 变体与关联

- **换读取目标**：任何 Web 用户可读文件都可作为“SQL 文件”读回；配置文件、`.env`、其它 PHP 源码均可。
- **任意 SQL 执行**：`$sqls` 分支本质是执行文件内的 SQL；若能通过上传/备份恢复等方式把可控内容写进 `runtime/upgrade/script/...`，即可执行任意 SQL。
- **文件更新分支**：同一接口的另一分支会对 `RUN_PATH/upgrade` 与站点根之间做 `copy`（备份/覆盖），属于潜在的任意文件覆盖/备份原语，本文未展开。
- **同 CMS 完整链**：[[web-php-rce-pbootcms-backup-sqlite-admin-template-rce]]（SQLite 数据库下载 → 后台 → 模板 RCE）与本卡同属 PbootCMS 后台能力面；本卡补足“后台读文件”一环。
- **同类模式**：升级/恢复/备份功能把用户可控路径拼接后交给 `file_get_contents`/`readfile`，再经错误信息或响应回显，是 CMS 后台常见任意文件读取模式。

## 检测与防御

- **检测**：升级接口 POST `list` 出现 `/script/`、`../`、绝对路径或敏感文件名；响应错误信息包含 PHP 源码/配置内容；`runtime/upgrade` 出现异常路径访问。
- **防御**：升级接口做权限与来源二次校验；`list` 只允许白名单文件名，拒绝 `..`、斜杠与绝对路径，拼接后 `realpath` 必须落在 `runtime/upgrade` 内；错误信息不回显 SQL 原文（只记日志）；升级/恢复功能默认关闭，维护模式下再启用。
