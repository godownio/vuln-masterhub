---
id: web-php-framework-catfish-comment-xss-csrf-admin-write-clearcache-tp5-cache-webshell
title: Catfish CMS 4.5.7 评论存储型 XSS 在后台评论管理执行 → 无 csrf_token 同源调后台 write() 写文章、clearcache() 清缓存 → 访问前台触发 Cache::set('hunhe_index1') 重建 TP5 缓存，runtime/cache/<md5>.php 可 Web 访问即 Getshell
type: scenario
domain: web
path: web/php/framework
technique: catfish-comment-xss-csrf-admin-write-clearcache-tp5-cache-webshell
tags:
- web
- php
- catfish
- cms
- xss
- stored-xss
- csrf
- thinkphp
- cache
- webshell
- getshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1507
  verified_at: '2026-12-22T05:36:59+08:00'
  notes: 已对照原文核对：pinglun() 经 filterJs 仅过滤 script 标签、注册账号即可评论存储型 XSS、站点无 csrf_token、后台 write()/clearcache() 与前台 index() 经 receive() 调 Cache::set(hunhe_+source+page, hunhe, 3600)、MD5(hunhe_index1) 及后记 runtime/cache 探测判据均与原文一致；原文图片为外链未落盘，卡内已注明 XSRF 脚本与请求截图不可复现，PoC 段仅列正文可确定要素。affected_versions 仅来自标题的利用版本、原文无受影响版本区间声明，已按规则清除。dedup 仅自身命中，余为 related（同 CMS 评论 XSS 单点卡、TP5.0 缓存 CRLF 卡等）非同链。
url: /docs/web/php/framework/web-php-framework-catfish-comment-xss-csrf-admin-write-clearcache-tp5-cache-webshell/
draft: false
kb_aliases:
- Catfish CMS XSS 组合 Getshell
- Catfish 评论 XSS CSRF
- Catfish XSRF 写文章 清缓存
- hunhe_index1 缓存
- ThinkPHP5 缓存文件 getshell
- runtime/cache 可访问探测
- admin write clearcache
- 存储型XSS XSRF 缓存写马
- Catfish CMS 4.5.7 漏洞
---

## 一句话结论

Catfish CMS 4.5.7（基于 ThinkPHP 5）前台评论 `Index::pinglun()` 经 `Common::filterJs()` 的过滤「只是简单的过滤 `<script>`」，注册普通账号即可埋存储型 XSS；这段 XSS 在后台「内容管理-评论管理」被管理员浏览时执行，而全站没有 csrf_token，XSS 中的脚本以管理员会话同源调用 `application/admin/controller/Index.php` 的 `write()`（写文章）与 `clearcache()`（清缓存），再访问前台任意页面触发 `application/index/controller/Common.php::receive()` 的 `Cache::set('hunhe_'.$source.$page, $hunhe, 3600)` 重建缓存——刚写入的文章数据被序列化进 `runtime/cache/<md5('hunhe_index1')>.php`，该 PHP 缓存文件可被 Web 访问时即 Getshell。

## 原理

- **入口是存储型 XSS**：CMS 用 ThinkPHP 5。作者先看 `application/config.php` 的 `default_filter`，再找未按它过滤的地方，最终在 `application/index/controller/Index.php::pinglun()` 的评论入口发现只经过 `application/index/controller/Common.php::filterJs()`；该函数只是简单过滤 `<script>`，换用其它标签/事件即可绕过。注册账号后在任意文章下评论，评论入库并在文章页/后台评论管理原样输出。
- **XSS 在后台触发**：管理员打开后台「内容管理-评论管理」查看评论时，评论里的 XSS 在管理员浏览器内执行。
- **为什么能操动后台接口**：站点没有添加 csrf_token（原文：经过确认此 cms 并没有添加 csrf_token），后台接口仅凭管理员会话鉴权——
  - `application/admin/controller/Index.php::write()`：从前端取数据写入数据库（新建文章）；
  - `application/admin/controller/Index.php::clearcache()`：删除缓存数据。
  XSS 脚本以管理员会话（同源）请求它们，即原文所说的「配合 XSRF」。
- **为什么先清缓存**：TP5 文件缓存带有效期（此处 `Cache::set(..., 3600)`），旧缓存不删就不会按新文章重建。
- **缓存怎么生成、文件名怎么算**：前台 `application/index/controller/Index.php::index()` 调 `receive('index')`，其中 `$source = 'index'`、`$page = 1`，执行 `Cache::set('hunhe_'.$source.$page, $hunhe, 3600)`，key 为 `hunhe_index1`；`MD5('hunhe_index1') = 9040ab6906a15768edcd9e5b1d57fcda`，缓存文件落在 `runtime/cache/`、后缀 `.php`（原文给的示例地址为 `http://www.xxxxxxx.com/runtime/cache/8d6ab84ca2af9fccd4e4048694176ebf.php`）。
- **为什么缓存文件能当 shell**：ThinkPHP 5.0 的 `Cache::set` 会把 `$hunhe`（前台混合数据，含刚经 `write()` 写入的文章数据）序列化后写进 `<?php` 头 + `//` 注释行的 `.php` 缓存文件；文章内容可控，即在序列化串的字符串里夹带换行逃出 `//` 注释，写入 `@eval(...)` 这类 PHP 代码（作者另文《Thinkphp5.0.10-3.2.3缓存函数设计缺陷可导致getshell》，机制见关联卡）。缓存文件本身就是 `.php`，只要 `runtime/cache` 可被 Web 访问，直接请求即执行。
- **可访问性验证（原文后记）**：依次访问 `http://site/runtime`、`http://site/runtime/cache`、`http://site/runtime/cache/<md5>.php`——前两个若 403（目录禁止访问），而第三个不是 403/404 而是返回正常页面，则说明缓存目录可访问、此链可用。

## 触发条件

- 目标为 Catfish CMS 4.5.7（ThinkPHP 5），前台评论功能可用、可自助注册普通账号。
- 评论经 filterJs（只挡 `<script>`）后入库，且在文章页/后台评论管理不做 HTML 输出编码（存储型 XSS 成立）。
- 管理员会登录后台查看「内容管理-评论管理」，或被诱导访问。
- 站点没有 csrf_token，后台 `write()` / `clearcache()` 只校验管理员会话。
- 使用 ThinkPHP 5 文件缓存（`Cache::set` 写 `runtime/cache/*.php`），且 `runtime/cache` 在 Web 可达路径内。
- 能触发前台 `index()` 重新生成缓存（清缓存后再访问前台即可）。

## 利用步骤

1. 注册普通账号 → 随便点开一篇文章 → 在评论处提交绕过 `filterJs()`（不用 `<script>` 的标签/事件载荷）的内容；刷新文章页或后台评论管理能看到弹窗即确认存储型 XSS。
2. 准备 XSRF 脚本（原文「准备好脚本」）：以管理员会话依次——调后台 `write()` 新建一篇内容带 PHP 载荷的文章；调后台 `clearcache()` 清缓存；访问前台任意页面触发 `index()` → `receive()` → `Cache::set('hunhe_index1', $hunhe, 3600)` 重建缓存。
3. 用第 1 步的 XSS 加载/执行该脚本（或内联同样的请求），形成「存储型 XSS + XSRF」组合。
4. 等管理员进入后台「内容管理-评论管理」触发 XSS；脚本自动完成：写文章 → 清缓存 → 访问前台重建缓存。
5. 用原文后记方法探测缓存目录是否可访问（`/runtime`、`/runtime/cache`、`/runtime/cache/<md5>.php`）。
6. 请求 `runtime/cache/9040ab6906a15768edcd9e5b1d57fcda.php`（key `hunhe_index1` 的 md5）执行载荷；若 `cache_subdir` 开启则按前 2 位拆子目录。

## PoC

无原文可复现的完整 PoC：原文的 XSRF 脚本、请求与响应过程都在未随文章下发的截图中。正文可确定的要素：

```text
缓存 key  : 'hunhe_'.$source.$page  →  hunhe_index1
MD5       : MD5('hunhe_index1') = 9040ab6906a15768edcd9e5b1d57fcda
缓存文件  : runtime/cache/9040ab6906a15768edcd9e5b1d57fcda.php
原文探测判据: /runtime 与 /runtime/cache 为 403、/runtime/cache/<md5>.php 非 403/404 而返回正常页面 → 缓存目录 Web 可访问
来源方法  : application/index/controller/Index.php::pinglun() / Common.php::filterJs()
            application/admin/controller/Index.php::write() / clearcache()
            application/index/controller/Index.php::index() / Common.php::receive()
```

## 变体与关联

- [[web-php-framework-thinkphp50-cache-set-crlf-php-file-injection]]：TP 5.0.0–5.0.10 的 `Cache::set` 缓存文件 CRLF 注入机理（本条链的最终 sink）。
- [[web-generic-xss-catfish-comment-filterjs-while-gate-unquoted-handler-stored]]：同 CMS 另一版本（V4.7.21）评论 `filterJs` 的 while 门控 / 引号正则绕过；本条 4.5.7 是「只过滤 `<script>`」的更弱实现。
- [[web-generic-xss-catfish-catfishajax-return-referer-check-reflected]]：同 CMS 的反射型 XSS（catfishajax return 参数）。
- [[web-generic-auth-cookie-catfishcms-checkuser-md5-time-user-p-password-oracle]]：同 CMS 的记住我 Cookie 校验。
- [[web-generic-csrf-zzcms-stored-xss-qqlogin-config-write-getshell]]：另一 CMS 的「存储型 XSS → 管理员会话 XHR → 写配置 getshell」同型组合链。
- [[web-generic-xss-admin-session-csrf-file-upload-edit-rce]]、[[web-generic-xss-bt-panel-login-failure-log-stored-csrf-crontab-toshell-rce]]：同类「XSS 进后台会话 → CSRF 调后台接口」组合。

## 检测与防御

- **XSS**：评论输出按 HTML 上下文编码（`htmlspecialchars(..., ENT_QUOTES)`）；`filterJs` 这类字符串黑名单改为 HTML 解析器 + 标签/属性白名单。
- **CSRF**：后台所有写操作加 CSRF token + SameSite Cookie；清缓存/写文章接口不能只凭会话。
- **缓存**：升级 ThinkPHP 到 5.0.10 之后的修复版本；把 `runtime` 移出 Web 根目录并禁止 Web 访问；不要把用户可控内容原样写入缓存值（转义控制字符）。
- **审计/排查**：grep 后台 `write()`、`clearcache()` 是否只校验 session；检查 `/runtime/cache` 是否可访问、缓存目录是否出现含 `@eval`/`eval(` 的 `.php`；Web 日志里查评论参数含事件属性或外链脚本的请求。
