---
id: web-php-install-step-config-form-db-credential-disclosure
title: 已安装 PHP CMS 残留 install.php：安装锁只置 $ierror 不 exit，访问 ?step=5 配置步骤页仍用 base.inc.php 的已存值回填表单，回显数据库主机/账号/口令/库名
type: scenario
domain: web
path: web/php
technique: install-step-config-form-db-credential-disclosure
tags:
- php
- info-disclosure
- install
- install-lock
- config
- database-credential
- cms
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1468
  verified_at: '2026-12-21T10:20:16+08:00'
  notes: 已对照原文与全部图片核对：安装锁分支只置 $ierror 不 exit、step=5 表单用 base.inc.php 已存值回填（password 明文 value）、step=7 runquery 因 CREATE TABLE 无 IF NOT EXISTS 报 Errno 1050 均与原文一致；与重装类卡机制不同，非同链。
url: /docs/web/php/web-php-install-step-config-form-db-credential-disclosure/
draft: false
kb_aliases:
- install.php 泄露数据库配置
- 安装向导 回显 数据库密码
- install.php step=5
- 重装页面 配置泄露
- base.inc.php 回显
---

## 一句话结论

已安装的 PHP CMS 若没删除 install.php：安装锁分支 `elseif(file_exists($lockfile)){ $ierror = lang('lockexist'); }` 只给 `$ierror` 赋值而没有 `exit`，流程继续进入 `if($step == '5'){...}`；该步骤的数据库配置表单用早已 `include` 进来的 base.inc.php 里的 `$dbhost/$dbuser/$dbpw/$dbname/...` 直接回填，访问 `install.php?step=5` 即可从页面（HTML 源码）读到站点的数据库主机、账号、口令、库名与表前缀。

## 原理

- 安装入口开头 `@include './base.inc.php';`（数据库配置文件），随后判断安装锁：
  ```php
  if(!isset($dbhost) || !isset($ckpre)){
      ...
  }elseif(file_exists($lockfile)){
      $ierror = lang('lockexist');   // lang() 内部不 exit
  }elseif(!class_exists('cls_mysql')){
      ...
  }
  ```
  锁存在时只是给 `$ierror` 赋了「已安装」提示，没有 `exit/die`，后面 `if($step == 1){...}elseif($step == '2'){...}...elseif($step == '5'){...}` 的分步代码照常执行。
- step=5 分支里 `if(!$ierror)` 挡住了「写 base.inc.php」（所以配置写不了、重装也走不通），但没有挡住页面渲染：`ins_header(1); trbasic(array(lang('database server'), input_str('dbhost',$dbhost,...), ...))`，表单值取自 base.inc.php 中的现有变量 → 已安装站点的真实数据库配置被回填显示（密码字段是 password 框，HTML 源码里是明文 value）。
- 因为 `$step` 由请求控制（`?step=5`），不需要走完前面的安装步骤，直接带上 step=5 就能把该页拉出来；页面底部最多再显示一行「已安装」提示（`$ierror && ins_message($ierror)`），不影响上面表单的回显。
- 为什么同文件的其他路走不通（原文结论）：step=5 的配置写入被 `if(!$ierror)` 挡住；step=7 的 `runquery($sql)` 直接跑安装 SQL 文件，其 `CREATE TABLE` 没有 `IF NOT EXISTS`（也不 DROP），表已存在时 MySQL 报 `Errno.: 1050 Table '...alangs' already exists`，重装建表/插入管理员失败。也就是说「缺 exit」在本例只留下信息泄露，不构成重装。

## 触发条件

- 站点使用该安装器且安装完成后 install.php 未被删除、未被 Web 服务器限制访问。
- 已安装判断分支没有 exit/die（本例用 $ierror 标记）；step 参数可控。
- base.inc.php 存在且定义了 dbhost/dbuser/dbpw/dbname 等变量（已安装站点都有）。
- PHP 版本能跑这套旧代码（`$k{0}` 等 PHP 5 风格）。

## 利用步骤

1. 识别 CMS 并确认 `/install.php`、`/install/` 等安装入口可访问。
2. 直接请求 `GET /install.php?step=5`（不带 POST）；也不要带 `saveconfig`（会进配置校验分支）。
3. 页面出现「设置项目/设置值/guide」表格：数据库服务器、数据库用户、数据库密码、数据库名称、系统Email、数据表前缀，值即站点当前配置；查看 HTML 源码取明文 password 的 value。
4. 用拿到的数据库账号口令：直连 3306（若可达）、复用口令尝试后台/主机登录、或经 phpMyAdmin/SSRF 读库。
5. 顺带尝试 step=6/7 走重装：原文该 CMS 在 `runquery($sql)` 处报 `CREATE TABLE` already exists（Errno 1050）失败，可换用同族「能重装」的 CMS 思路评估。

## PoC

```http
GET /install.php?step=5 HTTP/1.1
Host: target
```

```html
<!-- 返回页面（示意，值来自被 include 的 base.inc.php） -->
数据库服务器   localhost
数据库用户     <dbuser>
数据库密码     <input type="password" value="<明文口令>">
数据库名称     <dbname>
系统Email      admin@your.com
数据表前缀     cms_
<!-- 底部还可能出现：已安装 lockexist 提示 -->
```

## 变体与关联

- 关联 [[web-php-missing-exit-installer-lock-reinstall]]：同为「安装锁判断后不 exit 流程继续」，那张是流程继续后能直接重装；本卡是继续后 step=5 表单回显已存数据库配置（重装被 `if(!$ierror)` 与 `CREATE TABLE` 已存在挡住）。
- 关联 [[web-generic-auth-cms-reinstall-install-lock-check-patterns]]：CMS 重装安装锁四种缺陷总卡。
- 关联 [[web-php-cms-install-sql-json-unauth-db-credential-disclosure]]：同属「install 目录残留 → 数据库凭据泄露」，那张读静态 sql.json，本卡是 install.php 步骤页渲染配置变量。
- 边界：install.php 被删/限制访问、锁判断后 exit、base.inc.php 不存在或变量未定义、Web 服务器拒绝 /install.php 时失效；确认写成功前不要 POST saveconfig（被 $ierror 挡住，无效果）。

## 检测与防御

- 检测：已安装站点访问 `/install.php?step=5` 返回 200 且含数据库配置表单；日志中对 install.php 带 step 参数的 GET 请求。
- 防御：安装完成后删除 install.php / install 目录或 Web 层 403；安装锁判断后立即 exit/die；安装向导结束后清空 base.inc.php 之外的表单回填逻辑；数据库账号最小权限。
