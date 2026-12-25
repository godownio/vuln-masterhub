---
id: ctf-web-x-client-ip-loopback-admin-url-file-scheme-ssrf
title: 'robots.txt 泄露后台脚本：伪造 x-client-ip: 127.0.0.1 过本地管理员检查后，用 admin=1&url=file:// 的 URL 抓取参数 SSRF 读本机源码与 flag'
type: scenario
domain: ctf
path: ctf/web
technique: x-client-ip-loopback-admin-url-file-scheme-ssrf
tags:
- ctf
- web
- ssrf
- file-scheme
- header-spoof
- x-client-ip
- robots-txt
- admin-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:51:32+08:00'
  notes: '已对照原文与 Burp 截图 img/04 核对：robots.txt 泄露 source.php/flag.php、x-client-ip: 127.0.0.1、admin=1&url=file://.../../../var/www/html/flag.php、响应回显文件路径与 download 资源均与原文一致。'
url: /docs/ctf/web/ctf-web-x-client-ip-loopback-admin-url-file-scheme-ssrf/
draft: false
kb_aliases:
- 'x-client-ip: 127.0.0.1'
- robots.txt 泄露后台
- url 参数 SSRF file 协议
- 本地管理员登录绕过
- admin=1&url=file://
- file:// 读 flag.php
---

## 一句话结论

`robots.txt` 泄露了隐藏的后台脚本；该脚本提示“需要管理员登录”，在请求里加一个伪造头 `x-client-ip: 127.0.0.1` 即被当作本机/管理员放行，随后响应提示要 POST `admin` 和 `url` 两个参数——`url` 被后台当 URL 抓取/回显，改成 `url=file:///…/../../var/www/html/flag.php` 利用 `file://` 协议 + `../` 穿越直接读服务器上的源码与 flag。

## 原理

- **信息泄露入口**：`robots.txt` 里 `Disallow` 条目暴露了 `source.php`、`flag.php` 等隐藏路径，访问脚本看到“you need to login as admin!”。
- **可信头伪造**：脚本用 `x-client-ip` 请求头判断来源是否 `127.0.0.1`（本机即可视为管理员），而不是用 `$_SERVER['REMOTE_ADDR']` 这类不可伪造的来源。加 `x-client-ip: 127.0.0.1` 后检查通过，页面给出提示 `<!-- post param 'admin' -->`，要求 `admin` 与 `url` 两个 POST 参数。
- **URL 抓取（SSRF）**：传 `admin=1&url=http://...` 时服务端按 URL 代取内容并回显/生成可访问路径（原文称“得到一个路径，访问应该是源码”），说明 `url` 未做协议白名单，是可控制 scheme 的抓取点。
- **file:// + 路径穿越**：把 `url` 换成 `file:///var/www/html/flag.php`（或 `file:///<站点根>/../../var/www/html/flag.php`）这类 `file://` URL，抓取函数直接读本地文件系统；`../` 穿越到 web 根读取 `flag.php` 源码及 flag。
- 原文截图（Burp）可见请求头 `x-client-ip: 127.0.0.1`、请求体 `admin=1&url=file:///…/../../var/www/html/flag.php`，响应体回显 `file:///…/flag.php` 并带 `download/…` 资源路径。

## 触发条件

- 目标 Robot 协议可访问且 `Disallow` 暴露后台脚本路径；
- 后台脚本的登录/权限检查信任客户端可控头（`x-client-ip`、`Client-IP` 等）判断 `127.0.0.1`；
- 后台提供 `url` 参数，服务端对 URL 不做 scheme 限制且底层函数/库支持 `file://`（如 `file_get_contents`、`curl`、`readfile`）；
- 目标文件位于本机且路径可经 `../` 到达。

## 利用步骤

1. `GET /robots.txt` → 发现隐藏的 `source.php` / `flag.php` 路径。
2. 访问 `source.php` → 返回 “you need to login as admin!”。
3. 在请求中加入 `x-client-ip: 127.0.0.1` → 响应提示 `post param 'admin'`，要求 POST `admin`、`url`。
4. 先试 `admin=1&url=http://...` → 返回一个可访问的路径/回显，确认服务端会代取 `url`。
5. 改 `url` 为 `file:///<站点根>/../../var/www/html/flag.php`（或直接 `file:///var/www/html/flag.php`）→ 响应里直接带回文件内容，拿到 flag。

## PoC

```http
POST /source.php HTTP/1.1
Host: target
x-client-ip: 127.0.0.1
Content-Type: application/x-www-form-urlencoded

admin=1&url=file:///var/www/html/flag.php
```

（原题请求体把站点根目录接在 `file://` 后并用 `../../` 穿越到 `/var/www/html/flag.php`；这里简化为直接写绝对路径，按目标实际路径替换。）

## 变体与关联

- **变体**：`x-client-ip` 可换成其他被信任的本地判断头（`X-Forwarded-For`、`Client-IP`、`X-Real-IP`）；`file://` 被禁时可用 `php://filter/convert.base64-encode/resource=…`、`gopher://`、`dict://` 或 `http://127.0.0.1/…` 访问内网服务；`admin=1` 也常见为弱比较/数组绕过。
- **关联**：[[ctf-web-http-header-spoof-xff-referer-ua-cookie-admin]]（同类的请求头伪造过本地/管理员检查）、[[web-generic-auth-xforwarded-for-ip-whitelist-bypass]]、[[web-generic-ssrf-image-proxy-url-param-file-scheme-arbitrary-read]]（url 参数 `file://` 任意文件读）。

## 检测与防御

- 来源判断只用 `REMOTE_ADDR`（或经可信反向代理清洗后的固定头），丢弃客户端自带 `x-client-ip`/`X-Forwarded-For`；管理员后台不要以“本机 IP”代替身份认证。
- 敏感路径不放进 `robots.txt`；后台功能需登录态会话校验。
- 对 `url` 参数做 scheme 白名单（仅 http/https）、禁止 `file://`/`gopher://`/`php://` 等伪协议、解析后校验只允许公网地址且禁止内网/回环，并禁止重定向跟随到内网；抓取器可以用禁用协议的最小范围库并只回显安全内容。
