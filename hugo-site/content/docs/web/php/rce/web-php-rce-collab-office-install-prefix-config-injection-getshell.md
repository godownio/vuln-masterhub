---
id: web-php-rce-collab-office-install-prefix-config-injection-getshell
title: 某协同办公系统安装向导配置字段未过滤直接写入 PHP 配置文件：建表前缀填 ';phpinfo();// 闭合单引号注入代码 Getshell（删配置触发重装后利用）
type: scenario
domain: web
path: web/php/rce
technique: installer-prefix-field-config-php-code-injection
tags:
- php
- rce
- installer
- config-injection
- code-injection
- file-write
- cms
- reinstall
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1474
  verified_at: '2026-12-21T14:46:01+08:00'
  notes: 已对照原文与图05/06核对：安装向导数据库配置表单建表使用的前缀填 ';phpinfo();//'，保存后 install.php?step=4 返回 PHP Version 5.5.38 phpinfo，可用自建远程 MySQL 推进安装；原文未贴 my.php 写入源码，卡内配置片段已注明为按单引号拼接模板示意，confidence=medium 合理；与库内 install-config-unescaped-dbname 相比产品、注入字段、配置文件与重装前置不同，并列保留；原文未给受影响版本，affected_versions 未设。未验证点：PoC 未执行。
url: /docs/web/php/rce/web-php-rce-collab-office-install-prefix-config-injection-getshell/
draft: false
kb_aliases:
- 某协同办公系统 安装 Getshell
- 安装向导 建表前缀 代码注入
- my.php 配置写入 phpinfo
- 重装 Getshell
- install.php 配置字段 未过滤
- 删配置文件 触发重装
---

## 一句话结论

某协同办公系统进入安装流程后，安装向导把数据库配置表单的各字段未经任何过滤直接写进 PHP 配置文件（原文 `config/my.php`）；在"建表使用的前缀"字段填 `';phpinfo();//`，保存后单引号闭合配置里的字符串赋值，`phpinfo()` 作为独立语句进入配置文件，安装流程继续执行到包含该配置的步骤（如 `install.php?step=4`）时即返回 phpinfo 页面；换成一句话木马即可 Getshell。

## 原理

- **触发场景**：系统尚未安装；或原配置文件被删（如经任意文件删除删掉 `config/my.php`）后，应用自动回到重新安装流程。
- **写入点**：安装页面 `sys/install.php` 的数据库配置表单含数据库服务器/端口/用户名/口令/库名/"建表使用的前缀"等字段。原文："安装时并未进行过滤输入字符，所有的配置信息都会直接写入 my.php 文件中"。
- **代码注入**：配置文件是 PHP 源码（把字段拼进单引号字符串赋值，示意：`$config->db->prefix = '<前缀>';`）。字段值 `';phpinfo();//` 里第一个 `'` 闭合字符串，`;` 结束语句，`phpinfo();` 成为下一条语句，`//` 注释掉本行剩余部分；生成的文件仍是合法 PHP。
- **为什么能触发**：安装流程保存配置后会继续进入后续步骤，该步骤 include / 执行刚写入的配置文件，`phpinfo()` 立即执行——原文截图返回 PHP Version 5.5.38 的 phpinfo 信息页。
- **不需要对方数据库口令**：原文提示，如果不知道对方数据库密码，可以填写自己可控的远程 MySQL 服务器，让安装流程继续走完并触发配置写入。
- 将 `phpinfo()` 换成一句话/系统命令语句即可转化为持久控制。

## 触发条件

- 目标处于安装/重装状态：新部署未装，或配置文件被删除（可衔接任意文件删除）。
- 安装向导 `sys/install.php` 可访问、表单可提交，配置字段能写入 PHP 配置文件且未转义。
- 安装流程能继续到 include / 执行配置文件的步骤（需要一个可连接的 MySQL，自己的远程库即可）。

## 利用步骤

1. 让系统进入安装状态（首次部署，或先删除 `config/my.php` 触发重装）。
2. 访问 `sys/install.php` 的数据库配置界面，填写数据库参数（可用自己可控的远程 MySQL 服务器）。
3. 在"建表使用的前缀"字段填 `';phpinfo();//`（原文截图操作）。
4. 点击保存并继续安装步骤；当安装脚本 include 新生成的配置文件（原文为 `install.php?step=4`）时，页面输出 phpinfo，证明代码执行。
5. 把载荷换成写马/命令执行语句（如 `';system($_GET['c']);//`）写入配置文件，再触发一次即可 Getshell；若配置文件不可直接请求，等应用正常加载配置时触发。

## PoC

"建表使用的前缀"字段值：

```text
';phpinfo();//
```

生成的配置文件片段（示意；原文未贴出 `my.php` 写入代码，按单引号拼接的配置模板推断）：

```php
<?php
$config->db->prefix = '';phpinfo();//';
```

触发步骤（保存后随安装流程执行）：

```http
POST /<app>/www/sys/install.php?step=4 HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded
```

响应为 phpinfo 页面（原文实测 PHP Version 5.5.38）。

## 变体与关联

- 同类"安装向导配置字段写入 PHP 配置文件导致代码执行"：[[web-php-rce-install-config-unescaped-dbname]]（库名字段）、[[web-php-rce-jms-install-prefix-config-injection]]（表前缀 + JSON 逃逸）、[[web-php-rce-dcr-cms-install-tablepre-config-injection]]、[[web-php-rce-hsycms-install-write-config-dbname-prefix-injection]]、[[web-php-rce-discuz-install-lock-reinstall-tablepre-config-injection]]。
- 前置链：[[web-generic-file-inclusion-collab-office-sqli-sysfile-pathname-unlink-arbitrary-delete]]（删 `config/my.php` 触发重装）与 [[web-generic-sqli-collab-office-printtradeblock-orderby-limit-stacked-hex-blind]]。
- 同族的重装前置条件卡：[[web-generic-auth-cms-reinstall-install-lock-check-patterns]]。
- 变体：凡进入配置模板的字段（库名、用户名、表前缀、站点 URL）都可作为注入点；若 install 流程不 include 配置，可通过直接访问或文件包含触发。

## 检测与防御

- 修复：配置写入一律 `var_export($value, true)` 或模板占位符，禁止字符串拼接；表前缀等字段做白名单（`[A-Za-z0-9_]+`）。
- 流程：安装完成后删除 `install/` 或安装脚本，并在安装入口强制校验安装锁（`install.lock`）；配置文件放 Web 根外并禁止 Web 访问。
- 检测：安装表单字段含 `'`、`;`、`phpinfo`、`eval`、`system`、`//`、`?>`；新增或修改的配置 PHP 文件含函数调用/短标签；配置被删后立即出现安装页访问。
