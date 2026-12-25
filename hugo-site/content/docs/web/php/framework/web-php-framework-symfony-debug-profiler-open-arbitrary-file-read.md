---
id: web-php-framework-symfony-debug-profiler-open-arbitrary-file-read
title: Symfony 调试模式 Profiler 暴露 /_profiler/open 任意文件读取：读 config/bootstrap.php 定位被改名的 .env
type: scenario
domain: web
path: web/php/framework
technique: symfony-debug-profiler-open-arbitrary-file-read
tags:
- php
- symfony
- framework
- arbitrary-file-read
- debug-mode
- profiler
- env
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1339
  verified_at: '2026-12-17T01:25:55+08:00'
  notes: 已对照原文与全部图片核对：Symfony 4.2.4 debug 模式 _profiler 面板与 /_profiler/open?file= 任意文件读，.env 404 后读 config/bootstrap.php 得改名后的 env 路径并读出；Configuration 面板被替换为提示文案与截图 05/08 一致；dedup 复核非同链；原文无受影响版本区间。
url: /docs/web/php/framework/web-php-framework-symfony-debug-profiler-open-arbitrary-file-read/
draft: false
kb_aliases:
- Symfony Profiler 文件读取
- _profiler/open 任意文件读
- Symfony debug .env 泄露
- Symfony 配置文件读取
- _profiler 泄露
---

## 一句话结论

Symfony 在 debug 模式下会注册 Web ProfilerBundle 的路由，其中 `/_profiler/open?file=<path>` 可用于查看服务器文件源码；配合 `/_profiler` 面板，攻击者可以先读 `config/bootstrap.php` 找到 Dotenv 实际加载的（可能被改名的）`.env` 路径，再读出其中的数据库凭据/密钥。

## 原理

- Symfony 调试页对应的 Profiler 组件提供 `/_profiler` 管理界面（Profile Search 列出最近请求）与 `/_profiler/open?file=<path>` 的源码打开/高亮功能。
- 应用处于 `kernel.debug=true`（APP_ENV=dev 或生产误开 debug）时，这些路由对公网可见，`file` 参数直接指定路径即可读取文件内容（文章实测能读项目内任意路径的配置文件）。
- 即使 `.env` 被挪到非常规位置，`.env` 的加载路径也写在 `config/bootstrap.php`（Dotenv 初始化处），所以先用 open 接口读 bootstrap.php 找到新路径，再读该 `.env`。
- `_profiler` 的 Configuration 面板也会显示环境/配置，本例中该处被替换成提示文案，但说明调试面板本身也是信息源。

## 触发条件

- Symfony 应用处于 debug 模式且 `/_profiler` 路由暴露在公网。
- `_profiler/open` 的 `file` 参数没有有效访问控制（或可绕过 IP 限制）。
- 应用用 `.env` 管理配置（Symfony 默认做法）。

## 利用步骤

1. 访问不存在路径看报错页或直接访问 `/_profiler`，确认 Symfony debug 模式与版本（如 4.2.4）。
2. 打开 `/_profiler` 浏览 Profile Search 与 Configuration 面板，找泄露的环境/配置信息。
3. 试 `/_profiler/open?file=.env`；若失败（文件被改名），读 `config/bootstrap.php` 看 Dotenv 加载的路径。
4. 读 bootstrap.php 中出现的路径（如自定义目录的 env 文件），得到 DATABASE_URL / APP_SECRET / flag。

## PoC

```text
GET /_profiler HTTP/1.1
GET /_profiler/open?file=.env HTTP/1.1
GET /_profiler/open?file=config/bootstrap.php HTTP/1.1
GET /_profiler/open?file=<bootstrap.php 中的 .env 路径> HTTP/1.1
```

## 变体与关联

- 同类调试模式泄露：ThinkPHP 调试错误页 env 凭据泄露见 `web-php-framework-thinkphp-debug-sql-error-env-credential-leak`。
- 变体：`_profiler/open` 也可读 `index.php`、路由/服务配置等源码，找下一跳密钥或未授权接口。

## 检测与防御

- 生产环境必须 `APP_ENV=prod`、`APP_DEBUG=0`，`composer install --no-dev`。
- Web 服务器层对 `/_profiler`、`/_wdt` 做 404 或 IP 白名单；不要把 `.env` 放 webroot。
- 一旦 debug 页面暴露，按凭据泄露处置（轮换 APP_SECRET、DB 密码等）。
