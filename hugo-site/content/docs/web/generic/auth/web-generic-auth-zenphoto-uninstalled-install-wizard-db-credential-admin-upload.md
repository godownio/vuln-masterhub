---
id: web-generic-auth-zenphoto-uninstalled-install-wizard-db-credential-admin-upload
title: 未安装的 Zenphoto 安装向导暴露 + 已知数据库凭据：用 dbuser/dbpassword 完成 1.4.10 安装并自设管理员，后台启用 elFinder 插件上传 PHP shell
type: scenario
domain: web
path: web/generic/auth
technique: zenphoto-uninstalled-install-wizard-db-credential-admin
tags:
- web
- auth
- installer
- zenphoto
- cms
- elfinder
- file-upload
- webshell
- db-credential
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1375
  verified_at: '2026-12-18T19:09:49+08:00'
  notes: 已对照原文与截图（Zenphoto 1.4.10 Setup、Plugins 启用 elFinder、Upload→Files (elFinder) uploaded/t1.php、db_conn.php 常量）核对；无版本区间声明，affected_versions 留空；dedup 仅自身重复
url: /docs/web/generic/auth/web-generic-auth-zenphoto-uninstalled-install-wizard-db-credential-admin-upload/
draft: false
kb_aliases:
- Zenphoto 安装向导
- 未安装 CMS 安装向导
- Zenphoto 重装
- 安装向导暴露
- Zenphoto elFinder 上传
- 用数据库凭据安装 CMS
- Zenphoto 1.4.10
---

## 一句话结论

站点某目录下的 CMS 处于“未安装/未初始化”状态时，其安装向导就是一个未授权管理员创建入口：访问 `/zenphoto/zp-core/setup/index.php` 会进入 Zenphoto 1.4.10 Setup 页，只要填上可用的数据库账号口令（如从源码备份 `db_conn.php` 泄露的 `dbuser`/`dbpassword`，库名 `quizdb`）即可完成安装并自设管理员；登录后台后在 Plugins 启用 elFinder 插件，经 Upload → Files (elFinder) 上传 PHP 即落到 `/zenphoto/uploaded/t1.php` 拿到 webshell。

## 原理

- **未安装的 CMS 安装向导无屏障**：`/zenphoto/zp-core/setup/index.php?autorun=gallery` 显示 “Welcome to Zenphoto! This page will set up Zenphoto 1.4.10 on your web server.”，Systems Check 之后就是数据库配置与管理员账号创建步骤；任何能访问该页并填出合法 DB 凭据的人都能完成安装，并用自己的账号成为管理员。
- **数据库凭据来自别处泄露**：同站 `/backups/` 目录索引里的源码备份含 `db_conn.php`，硬编码 `DB_USER='dbuser'`、`DB_PASSWORD='dbpassword'`、`DB_HOST='localhost'`、`DB_NAME='quizdb'`。
- **拿到管理员后的 getshell 面**：Zenphoto 后台 Plugins 页可启用 elFinder 文件管理插件，Upload 页随之出现 Files (elFinder)，可直接把 `t1.php` 上传到 `uploaded/` 目录并由 Web 解析执行。
- **对比“重装漏洞”**：已安装 CMS 的重装依赖安装锁判断缺陷；这里站点根本没安装完，安装向导本来就该被删除/锁定而未删，同样等价于重装接管。

## 触发条件

- 目标 Web 下存在未安装或未完成初始化的 Zenphoto（或其它带安装向导的 CMS）且安装脚本可从外网访问。
- 攻击者持有该站点可用的数据库凭据（源码备份 / 配置文件 / 弱口令等泄露）。
- 后台带可启用的文件管理/上传插件（本例 elFinder），上传目录可写且可访问。

## 利用步骤

1. 目录扫描发现 `/zenphoto` 目录；访问 `/zenphoto/zp-core/setup/index.php?autorun=gallery` 进入 Setup（v1.4.10）。
2. 在安装向导填数据库配置（dbuser / dbpassword / localhost / quizdb），并设置自己的管理员用户名与密码。
3. 安装完成后登录 `/zenphoto` 后台，进入 Plugins，勾选启用 elFinder 插件并 Apply。
4. 打开 Upload → Files (elFinder)，把 `t1.php` 拖进去；文件落在 `/zenphoto/uploaded/t1.php`。
5. 访问该 shell 执行命令，`python -c 'import pty; pty.spawn("/bin/bash")'` 升级为交互 shell。

## PoC

```text
安装向导   http://<target>/zenphoto/zp-core/setup/index.php?autorun=gallery
后台       http://<target>/zenphoto/              -> Plugins: 启用 elFinder
上传       Upload -> Files (elFinder) -> 拖入 t1.php
shell      http://<target>/zenphoto/uploaded/t1.php
```

数据库配置泄露片段（db_conn.php）：

```php
DEFINE ('DB_USER', 'dbuser');
DEFINE ('DB_PASSWORD', 'dbpassword');
DEFINE ('DB_HOST', 'localhost');
DEFINE ('DB_NAME', 'quizdb');
```

## 变体与关联

- 关联：[[web-generic-auth-cms-reinstall-install-lock-check-patterns]]（已安装 CMS 的安装锁判断缺陷）、[[web-generic-auth-oa-setup-unauth-reinstall-admin-password]]（setup 未下线重装覆盖管理员口令）、[[web-generic-auth-testlink-default-admin-install-dir-reinstall]]（安装目录未清理）、[[pentest-initial-access-backups-dirlisting-source-tar-db-credential]]（本例 DB 凭据的来源）、[[web-generic-file-upload-buildengine-elfinder-jquery-file-upload-unauth-webshell]]（另一例 elFinder 上传面）。
- 变体：WordPress/Drupal 等任何未完成安装的 CMS 安装向导同理；有合法 DB 凭据即可自装自设管理员。上传环节若 elFinder 被删也可换后台主题/模板/插件上传。

## 检测与防御

- 部署流程里完成安装后立即删除 `zp-core/setup` 等安装目录或加访问控制（IP 白名单）。
- 源码/备份中禁止硬编码数据库口令；DB 账号最小权限；数据库只监听 localhost。
- 后台插件启用审计；上传目录禁止 PHP 解析；监控 `/zenphoto/uploaded/` 下新增的 `.php` 文件。
