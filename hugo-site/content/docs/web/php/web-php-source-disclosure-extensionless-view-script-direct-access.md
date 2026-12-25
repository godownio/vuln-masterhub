---
id: web-php-source-disclosure-extensionless-view-script-direct-access
title: Web 根目录内无 .php 扩展名的 PHP 视图文件可直接下载泄露源码：/views/<name> 被当静态文本返回，配合 require_once views/ 前缀包含暴露模板与调试入口
type: scenario
domain: web
path: web/php
technique: extensionless-php-view-script-raw-source-disclosure
tags:
- php
- apache
- source-disclosure
- misconfiguration
- view
- info-leak
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1472
  verified_at: '2026-12-21T13:49:48+08:00'
  notes: 已对照原文与全部42图核对：views 下无 .php 扩展名的视图脚本直连（/views、/views/login、/views/register、/views/profile、/views/publish、/views/delete、/views/index、/views/phpinfo）被当静态文本返回源码、views/phpinfo 源码 system("php -r phpinfo()")、index.php require_once views/.action、~ 备份文件、LFI 与 phpinfo 竞态环境等均与原文一致；仅将「8 个无后缀脚本」修正为 8 个路径（/views 及 7 个脚本）。卡内无赛事/题名/作者名；dedup=new（top related 0.905 htaccess engine off、0.884 下载接口大小写绕过等非同链），dedup_review 成立；原文未给受影响版本与 CVE；未实机复现。
url: /docs/web/php/web-php-source-disclosure-extensionless-view-script-direct-access/
draft: false
kb_aliases:
- 无扩展名 PHP 视图源码泄露
- 无后缀视图文件直接访问泄露源码
- views 目录源码泄露
- extensionless PHP source disclosure
- 无 .php 后缀 PHP 文件明文返回
---

## 一句话结论

PHP 应用若把视图/模板脚本以不含 `.php` 扩展名的文件放在 Web 根目录下（如 `views/login`、`views/index`、`views/phpinfo`，配合 `require_once 'views/'.$action` 这类按 action 含入的写法），直接请求 `/views/login` 等路径时文件不会被 PHP 解释器处理，而是被 Web 服务器当静态文本原样返回，攻击者可据此读取视图源码、路由名与隐藏调试入口（原文由目录/文件枚举发现 8 个无后缀视图路径：`/views` 及其下 7 个脚本，其中 `views/phpinfo` 源码为 `<?php system("php -r \"phpinfo();\"") ?>`）。

## 原理

- PHP 的 `include`/`require` 按文件路径执行代码，与扩展名无关：应用写 `require_once 'views/'.$action;` 时可以正常执行 `views/login`（无扩展名）这类文件。
- Web 服务器（原文 Apache 2.4 + PHP）只把映射到 PHP handler 的后缀（通常是 `.php`、`.phtml`）交给 PHP 解释器；没有扩展名的文件不匹配任何 PHP handler，走默认静态文件处理，按纯文本/二进制返回原始内容。
- 因此同一文件“经 include 执行”和“经 URL 直接请求”结果完全不同：后者把 `<?php ... ?>` 源码原样交给攻击者。文件又位于 DocumentRoot 内且路径可由目录/文件名爆破猜出（`views` 目录名、常见视图名：index/login/register/profile/delete/publish 等）。
- 这不是访问控制或 PHP 解析器配置被改（区别于 `.htaccess` 的 `php_flag engine 0`），而是文件命名本身缺少 PHP 后缀；应用能运行靠的是 include 不依赖后缀。
- 泄露出视图源码后可读到页面逻辑、隐藏 action/参数、调试/管理入口（如某个 view 里调用 `system("php -r \"phpinfo();\"")`），为后续 LFI/RCE/SQL 注入等提供入口线索。

## 触发条件

- 应用视图/模板文件放在 Web 可访问目录（DocumentRoot 下）且不带 `.php` 等会被 PHP handler 处理的扩展名（如 `views/login`）。
- 应用使用 `require_once 'views/'.$_GET['action']` 之类按文件名包含的方式，文件路径可从 URL 直接映射（未统一重写到前端控制器、未 deny `/views` 目录）。
- 视图目录/文件名可被攻击者枚举（目录列举、已知视图命名规律、目录爆破字典）。

## 利用步骤

1. 观察到 `index.php?action=login` 这类按 action 包含 `views/` 下文件的模式，或目录扫描发现 `/views` 存在。
2. 直接请求去掉 `.php` 的视图路径：`/views`、`/views/index`、`/views/login`、`/views/register`、`/views/profile`、`/views/delete`、`/views/publish`、`/views/phpinfo` 等（原文列出的 8 个路径）。
3. 若返回源码（`<?php ...`），保存逐个查看：视图变量、表单 action、隐藏参数、调试调用、内联 SQL/命令等。
4. 原文从 `views/phpinfo` 源码读到 `<?php system("php -r \"phpinfo();\"") ?>`——是命令行 phpinfo（不含当前请求的 `$_FILES`），对 LFI 竞态无用；但源码本身暴露了是否存在可被包含的 phpinfo 分支。
5. 结合源码泄露（同文还发现 `index.php~`、`config.php~`、`user.php~` 备份文件）定位 LFI 等入口继续利用。

## PoC

```http
GET /views/login HTTP/1.1
Host: <target>
```

```text
# 原文枚举的可见源码路径
/views
/views/delete
/views/index
/views/login
/views/profile
/views/publish
/views/register
/views/phpinfo
```

```php
// 原文 views/phpinfo 的源码内容（被直接请求时原样返回）
<?php system("php -r \"phpinfo();\"") ?>
```

## 变体与关联

- 备份文件源码泄露：`index.php~`、`config.php~`、`user.php~` 等编辑器 `~` 备份同时存在，见 [[pentest-recon-gedit-tilde-backup-source-disclosure]]。
- 其他“源码明文返回”机制对照：[[web-php-htaccess-engine-off-source-disclosure]]（`php_flag engine 0` 让 `.php` 也不解析）、[[web-php-metinfo-config-safe-php-ts-source-leak]]（特定构建下 PHP-TS 直接返回源码）、[[web-dotnet-iis-ads-data-stream-source-disclosure]]（IIS `::$DATA`）。
- 其他未注册 PHP handler 的后缀/文件：`.inc`、`.tpl`、`.bak`、`.old`、`.swp` 等放在 Web 根同样可能被直接当文本下载。
- 关联：[[web-php-file-inclusion-session-upload-progress-lfi-shell]] 等 LFI 卡（本卡是配套的源码泄露/信息收集入口，非同一 sink）。

## 检测与防御

- 视图/模板目录放在 Web 根之外，或统一加 `.php` 后缀并由 PHP 解析；用 `RewriteRule ^views/ - [F,L]` / nginx `location /views { deny all; }` 拒绝直接访问视图目录。
- 关闭目录列举（`Options -Indexes`），不允许无后缀文件留在 DocumentRoot；发布前扫描 Web 根下的无后缀 PHP 文件。
- 检测：对 `/views/*`、无后缀路径的 200 响应且响应体含 `<?php`；目录扫描器对已知视图名（login/index/register 等）的探测；日志中 `/views/` 直接请求与正常 `index.php?action=` 访问并存。
