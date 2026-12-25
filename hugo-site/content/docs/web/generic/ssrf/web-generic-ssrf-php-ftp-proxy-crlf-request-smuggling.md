---
id: web-generic-ssrf-php-ftp-proxy-crlf-request-smuggling
title: PHP ftp:// 封装器 proxy 上下文 + URL 路径 CRLF 注入：绕过 http/file 协议黑名单向本机 HTTP 服务走私请求
type: scenario
domain: web
path: web/generic/ssrf
technique: php-ftp-wrapper-proxy-crlf-request-smuggling
tags:
- php
- ssrf
- crlf
- ftp-wrapper
- stream-context
- request-smuggling
- protocol-bypass
- internal-service
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1114
  verified_at: '2026-12-13T03:53:08+08:00'
  notes: 已对照原文与图21-26核对：Flask /flag同时校验form username=admin与header password=admin；源码fopen($protocol://127.0.0.1:3000/$name)且黑名单http/file；proto=ftp+options ftp.proxy=tcp://127.0.0.1:5000+name中CRLF注入请求行/头/体，图26响应回显flag，链成立；已按规则Edit删除正文中的比赛flag格式名（INTIGRITI改为flag格式字符串，KB与staging同步）；bug 81690为同类CRLF缺陷引用；dedup除自身外均related无duplicate
url: /docs/web/generic/ssrf/web-generic-ssrf-php-ftp-proxy-crlf-request-smuggling/
draft: false
kb_aliases:
- ftp proxy SSRF
- fopen CRLF 注入请求走私
- stream_context_create ftp proxy
- PHP 协议黑名单绕过 ftp
- PHP bug 81690
- 走私请求访问内网 Flask
---

## 一句话结论

当 PHP 应用用 `fopen("$protocol://127.0.0.1:3000/$name", ...)` 抓取用户指定协议与路径、只把 `http`/`file` 协议拉黑时，可选 `ftp` 协议并把 stream context 配成 `{"ftp":{"proxy":"tcp://127.0.0.1:5000"}}`，让 ftp:// 封装器连到攻击者指定的本机 TCP 端口（内部 HTTP 服务）；再在 URL 路径 `$name` 里用 CRLF 注入额外请求头与请求体（PHP 对封装器拼接的请求行/头缺少 CRLF 过滤，bug #81690 同类），即可向内部服务走私一个完整 HTTP 请求并命中受保护路由。

## 原理

- **协议黑名单只看协议名**：应用允许用户选 `protocol` 并把 `$name` 拼进 `"$protocol://127.0.0.1:3000/$name"`，只通过正则拒绝含 `http`/`file` 的协议；`ftp` 等其它已注册封装器照常可用，SSRF 目标协议面并没有被真正封死。
- **ftp:// 的 proxy 选项是一个任意 TCP 连接原语**：stream context 的 `ftp.proxy` 指定代理地址（如 `tcp://127.0.0.1:5000`），ftp:// 封装器会连接到该地址并按 HTTP 代理方式发送请求；把 proxy 指向内网/本机任意 HTTP 服务，就绕过了应用固定拼接的 `127.0.0.1:3000` 主机限制，目标端口/服务由攻击者的 options 决定。
- **路径进入请求行 + CRLF 未过滤**：ftp:// 封装器把 URL 路径写进发往代理的请求行，而路径来自未消毒的 `$name`；PHP 在拼接封装器请求头时没有过滤连续 `\r\n`（bug #81690 描述的同类缺陷：context/封装器写入的头部字符串可注入多组 CRLF），因此在 `$name` 中放入 `\r\n` 即可提前结束请求行、追加任意请求头甚至请求体，构造出与封装器原本意图不同的完整 HTTP 请求。
- **为什么能过鉴权**：内部 Flask 的 `/flag` 同时检查 POST 表单 `username=admin` 与请求头 `password: admin`；正常经应用转发无法同时控制头与体，而 CRLF 注入可以精确写出 `password: admin`、`Content-Type`、`Content-Length` 与 `username=admin` 的请求体，满足两个条件后返回环境变量中的 FLAG。
- **本质**：这是“协议/主机限制 + 请求内容限制”双重防护被同一个原语击穿——ftp 代理提供连接目标任意性，CRLF 注入提供请求内容任意性，HTTP 请求走私只是结果表现。

## 触发条件

- 应用把用户可控的协议名与路径拼进 `fopen`/`file_get_contents`/`readfile` 等函数，并对协议做了黑名单（禁 http/file）但放行 ftp 等封装器。
- stream context 来自用户可控的 JSON（或等价可设置 `ftp.proxy` 的入口），且过滤规则只拦字面 `http`/`file` 关键字。
- `allow_url_fopen=On`；目标内网存在以 header/body 组合鉴权的 HTTP 服务。
- PHP 版本存在封装器请求头 CRLF 过滤缺陷（bug #81690 相关版本）。
- 仅用于授权测试。

## 利用步骤

1. 阅读源码确认 URL 拼接方式与黑名单：协议被拼成 `$protocol://127.0.0.1:3000/$name`，`protocol`/`options` 只拒绝 `http`/`file`。
2. 探测内部服务：从报错/端口信息确认内部 HTTP 服务端口（案例为 5000）与鉴权条件（表单 username=admin + 头 password: admin）。
3. 选 `protocol=ftp`，options 设为 `{"ftp":{"proxy":"tcp://127.0.0.1:5000"}}`，让 ftp 封装器把请求发到内部 HTTP 服务。
4. 在 `name` 中构造 CRLF：以目标路径开头（`/flag HTTP/1.1`），随后注入 `password: admin`、`Content-Type: application/x-www-form-urlencoded`、`Content-Length` 与请求体 `username=admin`。
5. 发送请求，读取响应；若内部路由要求其他方法/头，按同样方式注入 GET/POST 行、Cookie、Host 等。
6. 验证：响应中返回受保护数据（案例为 flag 格式字符串）。

## PoC

```python
import requests

url = "https://target.example/"
res = requests.post(url, data={
    "name": "/flag HTTP/1.1\r\npassword: admin\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            "Content-Length: 14\r\n\r\nusername=admin",
    "hello": "1",
    "protocol": "ftp",
    "options": '{"ftp":{"proxy":"tcp://127.0.0.1:5000"}}',
})
print(res.text)
```

## 变体与关联

- ftp:// 封装器的另一利用面（PASV 数据连接重定向打本机 FastCGI/php-fpm、加载恶意 .so 绕 disable_functions）见 [[web-php-rce-ftp-wrapper-pasv-fastcgi-extension-bypass]]；本卡用 `ftp.proxy` 指定连接目标并以 CRLF 注入伪造 HTTP 请求，目标与机制不同。
- PHP fsockopen 的同类 CRLF 头注入见 [[web-generic-crlf-php-fsockopen-host-header-injection]]；本卡发生在 stream wrapper + fopen 链路，且用于协议黑名单绕过后的内网请求走私。
- 变体：协议可换 `dict`、`gopher` 等仍注册的封装器（视 PHP 配置）；CRLF 注入点可换 context 的 header 选项（若未被过滤）；目标服务可为 Redis/HTTP 管理接口等任意以文本协议交互的内网服务。
- 边界：PHP 修复 CRLF 过滤、禁用 URL 封装器（`allow_url_fopen=Off`）、用协议白名单而非黑名单、内部服务校验来源/鉴权头不可伪造时链不成立。

## 检测与防御

- 检测：请求参数中出现 `ftp://`/`gopher://` 等非预期协议与 `\r\n`、`proxy`、`tcp://` 等关键字；应用日志中同一请求包含多行 HTTP 请求特征；内网服务收到来源为 PHP 进程、请求行与正常格式不符的 HTTP 请求。
- 防御：对协议用白名单（只允许 https）而非黑名单；禁止用户控制 stream context，尤其是 `ftp.proxy`、`http.header` 等键；升级修复 CRLF 过滤缺陷的 PHP 版本；对 `name` 等路径参数过滤控制字符；内网服务增加来源校验与鉴权，不依赖可伪造的头/表单组合。
- 响应：排查内网访问日志中的畸形 HTTP 请求与来源进程，确认是否有受保护数据被读取。
