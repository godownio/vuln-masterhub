---
id: web-php-wordpress-mla-downloader-unauth-arbitrary-file-download
title: WordPress Media Library Assistant <2.82 mla-file-downloader.php 未授权任意文件下载：mla_download_file 只做 wp-content 前缀校验与 .. 黑名单，绝对路径直读插件源码/上传文件
type: scenario
domain: web
path: web/php
technique: wordpress-mla-file-downloader-unauth-arbitrary-file-download
tags:
- wordpress
- php
- plugin
- lfi
- arbitrary-file-download
- file-read
- unauthenticated
- source-disclosure
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: <2.82
verification:
  verified_by: V1188
  verified_at: '2026-12-13T20:30:54+08:00'
  notes: 已对照原文与全部 7 张图核对：入口要求 mla_download_file 与 mla_download_type 双参数、前缀校验取 plugins 之前绝对路径且黑名单 ..、Content-Type 可控、未授权触发、2.82 入口禁用等均与原文及补丁图一致；affected_versions <2.82 与原文影响版本一致。
url: /docs/web/php/web-php-wordpress-mla-downloader-unauth-arbitrary-file-download/
draft: false
kb_aliases:
- Media Library Assistant LFI
- mla-file-downloader.php
- mla_download_file
- mla_download_type
- WordPress 插件未授权文件下载
- Media Library Assistant 2.81
---

## 一句话结论

Media Library Assistant 插件 2.81 及更早版本的独立下载入口 `includes/mla-file-downloader.php` 不校验登录与权限，只要同时提交 `mla_download_file` 和 `mla_download_type` 两个参数，就会按路径下载服务器文件；其防护仅要求文件路径以“`plugins` 之前的目录前缀”（通常是 Web 根下的 `wp-content/`）开头并禁止路径中出现 `..`，因此攻击者只要知道站点绝对路径，就能未授权读取 `wp-content` 子树下的插件 PHP 源码、上传文件与日志等，2.82 起该入口被直接禁用。

## 原理

- **入口**：`wp-content/plugins/media-library-assistant/includes/mla-file-downloader.php` 是可直接访问的独立 PHP 文件，`require_once` 引入 `class-mla-file-downloader.php` 后，只要 `$_REQUEST['mla_download_file']` 与 `$_REQUEST['mla_download_type']` 同时存在，就调用 `MLADownloader::mla_process_download_file()`，全程没有 `is_user_logged_in`/`current_user_can` 检查，属于未授权访问。图片仅在调试参数存在时记录日志，不影响触发。
- **校验逻辑（为什么仍能读文件）**：处理函数取 `$file_name = $args['mla_download_file']`，把 `\` 归一化为 `/`；`$base_dir = pathinfo(__FILE__, PATHINFO_DIRNAME)`（插件 includes 绝对目录），`$allowed_path = substr($match_dir, 0, strpos($match_dir, 'plugins'))`，即截取到第一个 `plugins` 之前的绝对路径前缀（典型安装下就是 `.../wp-content/`）。随后：
  1. `0 !== strpos($match_name, $allowed_path)` 判错——要求攻击者给的路径必须**以该绝对前缀开头**；
  2. `false !== strpos($match_name, '..')` 判错——黑名单任何 `..`。
  由于校验的是“前缀”而不是“解析后的真实路径”，攻击者不需要目录穿越：直接给出 `.../wp-content/...` 下的任意绝对路径即可通过，包括 `wp-content/plugins/*/` 里的 PHP 源码、`wp-content/uploads/` 中的用户上传文件和 `wp-content/debug.log` 等。原文演示读取 `wp-content/plugins/rest-api/extras.php`。
- **为什么危害成立**：Web 服务器正常会执行 `plugins/` 下的 PHP 文件，源码不可直接下载；该入口把 PHP 源码当普通文件读出，泄露插件代码中的密钥/逻辑（配合上传目录还可读未公开上传物、日志中的敏感信息）。`mla_download_type` 无过滤地写进 `Content-Type` 响应头，可用于控制浏览器渲染方式（如把读到的内容按 `text/html` 渲染）。
- **前提是知道绝对路径**：校验依赖服务器文件系统的绝对前缀，攻击者需通过报错页、phpinfo、常见一键环境默认路径（如 phpstudy 的 `C:\phpstudy\PHPTutorial\WWW\`）等方式获知 Web 根位置。
- **修复**：2.82 起该文件在入口处直接报错“MLA File Downloader no longer supported because it allowed Local File Disclosure attacks”，不再处理请求。

## 触发条件

- 目标使用 Media Library Assistant < 2.82 且插件启用（`includes/mla-file-downloader.php` 可被 HTTP 直接访问）。
- 攻击者知道 WordPress 站点的文件系统绝对路径（或能猜中常见环境路径），用于构造以 `wp-content` 绝对前缀开头的 `mla_download_file`。
- 目标文件位于 `wp-content` 子树内（插件目录、uploads、日志等）；`wp-config.php` 等 `wp-content` 之外的文件因前缀校验无法读取。
- 请求无需任何 Cookie/认证。

## 利用步骤

1. 确认目标站点安装了media-library-assistant 且版本 < 2.82（插件目录可访问）。
2. 获取/猜测站点绝对路径（phpstudy、XAMPP 等默认路径或报错信息）。
3. 构造请求：`mla_download_type` 设为期望的 Content-Type（如 `text/plain`），`mla_download_file` 设为以 `.../wp-content/` 开头的目标文件绝对路径（不得含 `..`）。
4. 直接下载响应体，得到 PHP 源码/上传文件/日志内容。

## PoC

未授权读取插件源码的结构性请求（占位符替换为实际路径）：

```http
GET /wp-content/plugins/media-library-assistant/includes/mla-file-downloader.php?mla_download_type=text/plain&mla_download_file=<站点绝对路径>/wp-content/plugins/rest-api/extras.php HTTP/1.1
Host: target
```

说明：`<站点绝对路径>` 例如 `C:\phpstudy\PHPTutorial\WWW\wordpress`（Windows 下反斜杠会被归一化）或 `/var/www/html/wordpress`；把最后一段换成 `wp-content/uploads/<任意文件>` 可读上传文件。无 PoC 脚本，单请求即可。

## 变体与关联

- 变体：若站点的绝对安装路径中 `plugins` 字样出现在更靠前的位置，`allowed_path` 截断点随之前移，可读范围反而扩大到该前缀之下的更多目录。
- 变体：`mla_download_type` 可控 Content-Type，可把读到的内容按 HTML 渲染，配合上传文件可能形成 XSS/钓鱼面。
- 关联：[[web-php-pichome-textviewer-src-file-get-contents-arbitrary-read]]（PHP 任意文件读取同类）；[[web-php-file-inclusion-wordpress-advanced-video-thumb-lfi-wpconfig]]（WordPress 插件路径穿越读 wp-config.php，前缀限制不同）。

## 检测与防御

- 检测：Web 日志中出现对 `mla-file-downloader.php` 且带 `mla_download_file`/`mla_download_type` 参数的请求；参数值为含 `wp-content` 的绝对路径（Windows 盘符或 `/var/www` 等），尤其是以 `.php`/`.log`/`.sql` 结尾的文件。
- 检测：同一来源对插件 includes 目录的批量文件名探测。
- 防御：升级 Media Library Assistant 至 2.82+；无法升级时在 WAF/反向代理拦截 `mla_download_file` 参数或直接拒绝访问该文件；服务器上禁止直接访问插件 includes 下的入口文件（仅放行必要入口）。
- 防御：Web 根目录与 uploads 分离、最小化 `wp-content` 内敏感文件；避免在 uploads/日志中留存凭据。
