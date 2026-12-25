---
title: CRLF 注入
weight: 1
---

# CRLF 注入

## 这层是什么

响应头注入、日志注入与缓存组合。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [CFITSIO EFS URL Path 换行注入 HTTP 请求头](web-generic-crlf-cfitsio-efs-http-request-header-injection/) | verified | high | 2026-11-05 |
| [Chromium iframe csp 属性 CRLF 注入：Sec-Required-CSP 请求头值带入 \r\n，跨域 iframe 请求可伪造 X-CSRF-Token / Host / Cookie / User-Agent 等任意请求头](web-generic-crlf-chromium-iframe-csp-attribute-sec-required-csp-header-injection/) | verified | high | 2026-12-21 |
| [IP 访问控制配置写入 .htaccess 时 CRLF 注入：AddType/AddHandler 把 .png 当 PHP 解析，图片马上传变 webshell](web-generic-crlf-htaccess-addtype-png-image-webshell/) | verified | high | 2026-12-17 |
| [Location 302 响应体反射 XSS：CRLF 注入正文后，用 ws/wss/空 Location 让浏览器渲染 302 页面](web-generic-crlf-location-302-body-xss-ws-scheme/) | verified | medium | 2026-11-20 |
| [Nginx error_page 302 Location 拼接 $uri 未过滤：CRLF 注入 Set-Cookie 覆盖会话](web-generic-crlf-nginx-uri-location-set-cookie/) | verified | high | 2026-11-05 |
| [Nginx location 正则命名捕获 + add_header 输出解码后的 $uri：/v1/((?<action>[^.]*)\.json)?$ 配 add_header X-Action $action，路径中 %0d%0a 解码后令 $action 含 CRLF 注入任意响应头](web-generic-crlf-nginx-add-header-regex-capture-uri-decoded-response-splitting/) | verified | high | 2026-12-20 |
| [Node.js ≤ v8 请求路径 latin1 编码截断高编号 Unicode：把多字节字符截成 \r\n 绕过 CRLF 过滤实现请求拆分](web-generic-crlf-nodejs-unicode-latin1-truncation-request-splitting/) | verified | high | 2026-11-14 |
| [PHP cURL 选项 CRLF 注入：CURLOPT_HTTPHEADER 头值含 %0d%0a 注入任意头，双 CRLF 再注入 Content-Length 与恶意 POST 数据](web-generic-crlf-php-curl-httpheader-crlf-inject-header-and-post-body/) | verified | high | 2026-12-18 |
| [PHP fsockopen 把用户输入拼进出站请求的 Host 头：CRLF 向 SSRF 目标注入任意请求头](web-generic-crlf-php-fsockopen-host-header-injection/) | verified | medium | 2026-11-17 |
| [PHP header() 拼接用户输入进 Location：302 响应拆分注入 Set-Cookie 造成会话固定](web-generic-crlf-php-header-location-response-splitting/) | verified | medium | 2026-11-17 |
| [php-memcached <2.2.0 键名 CRLF 注入：用户可控 key 拼进 Memcached 文本协议，NUL 截断 + 换行注入 set 篡改缓存](web-generic-crlf-php-memcached-key-injection/) | verified | high | 2026-11-11 |
| [Python urllib/urllib2 URL 换行未过滤（CVE-2016-5699/CVE-2019-9740/CVE-2019-9947）：在请求行注入头或完整 HTTP 请求用于 SSRF](web-generic-crlf-python-urllib-status-line-request-splitting-ssrf/) | verified | high | 2026-11-14 |
| [tiny_http 0.12.0 响应头值 CRLF 注入：Note-ID 注入头与响应体绕过 CSP，再借同源 CSRF 读取管理员内容外带](web-generic-crlf-tiny-http-header-value-csp-bypass-csrf-xss/) | verified | high | 2026-11-14 |
| [Varnish ESI include src 不转义 CR/LF：%0d%0a 注入任意 HTTP 头（伪造 X-Forwarded-For 等）造成 HTTP Response Splitting 与 SSRF](web-generic-crlf-varnish-esi-include-src-header-injection/) | verified | high | 2026-12-15 |
| [反馈接口邮件 Subject 头 CRLF 注入伪造 From: admin，配合发件人过滤与域名白名单 SSRF、SQLi 回显 SSTI 打通 RCE](web-generic-crlf-smtp-header-injection-forged-from/) | draft | high | 2026-11-08 |
| [应用把用户输入拼进 RESP 命令写 Redis，WAF 变长替换（admin→hacker）打乱 $len 长度字段：CRLF 注入整条 SET 改写 role 为 admin](web-generic-crlf-redis-resp-length-shift-waf-bypass-role-escalation/) | verified | high | 2026-11-08 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
