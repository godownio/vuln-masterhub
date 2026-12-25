---
id: web-generic-open-redirect-django-append-slash-double-slash-open-redirect
title: 'Django CommonMiddleware 的 APPEND_SLASH 补斜杠 301 跳转未转义双斜线：请求 //attacker.com 得到 Location: //attacker.com/，浏览器按协议相对 URL 跳到外域（CVE-2018-14574）'
type: scenario
domain: web
path: web/generic/open-redirect
technique: django-commonmiddleware-append-slash-double-slash-open-redirect
tags:
- web
- open-redirect
- django
- python
- cve-2018-14574
- append-slash
- common-middleware
- protocol-relative-url
- 301
cve:
- CVE-2018-14574
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
affected_versions: Django 1.11.0 <= version < 1.11.15 与 2.0.0 <= version < 2.0.8（原文影响范围）
verification:
  verified_by: V1398
  verified_at: '2026-12-19T22:46:39+08:00'
  notes: 已对照原文及 8 张源码/Burp 截图核对：CommonMiddleware 60-61/66-68 行、get_full_path_with_slash 83-102 行、HttpResponseRedirectBase scheme 校验、escape_leading_slashes 438-447 行均与原文一致；CVE-2018-14574 与受影响区间 1.11.0<=v<1.11.15 / 2.0.0<=v<2.0.8 为原文明确标注，affected_versions 正确；dedup top 候选均为不同型开放重定向手法。
url: /docs/web/generic/open-redirect/web-generic-open-redirect-django-append-slash-double-slash-open-redirect/
draft: false
kb_aliases:
- CVE-2018-14574
- Django APPEND_SLASH 开放重定向
- CommonMiddleware 双斜线跳转
- //attacker.com 协议相对跳转
- 301 Location 双斜线未转义
- escape_leading_slashes 补丁
---

## 一句话结论

Django 默认启用的 `CommonMiddleware` + `APPEND_SLASH=True`，会对「末尾缺 `/` 且加上 `/` 后能匹配到路由」的请求自动做 301 补斜杠重定向；当请求路径以双斜线开头时（如 `GET //attacker.com`），`get_full_path(force_append_slash=True)` 拼出 `//attacker.com/`，`HttpResponseRedirectBase.__init__` 只校验 `parsed.scheme`——而 `urlparse('//attacker.com/')` 的 scheme 为空（协议相对 URL）、校验被 `if parsed.scheme and ...` 跳过，于是原样返回 301 `Location: //attacker.com/`，浏览器把 `//attacker.com/` 当成相对当前协议的 `attacker.com` 外部主机，形成开放重定向（CVE-2018-14574）。

## 原理

- **漏洞入口**：`django/middleware/common.py` 的 `CommonMiddleware.process_request()`：
  - 第 60–61 行：`if self.should_redirect_with_slash(request): path = self.get_full_path_with_slash(request)`；
  - `should_redirect_with_slash`：`settings.APPEND_SLASH and not request.path_info.endswith('/')`，并且 `request.path_info` 不匹配路由而 `request.path_info + '/'` 匹配路由（即在路由末尾补 `/` 后能找得到视图），就返回 True；
  - 第 66–68 行：`if redirect_url or path != request.get_full_path(): redirect_url += path; return self.response_redirect_class(redirect_url)`。`response_redirect_class` 默认是 `HttpResponsePermanentRedirect`（301）。
- **路径是怎么变成 `//attacker.com/` 的**：`get_full_path_with_slash(request)`（83–102 行）第 90 行 `new_path = request.get_full_path(force_append_slash=True)`，即直接拿原始 `PATH_INFO`（`//attacker.com`）补一个尾斜杠 → `//attacker.com/`。它只在 `settings.DEBUG and request.method in ('POST','PUT','PATCH')` 时抛 RuntimeError，GET 不会。
- **为什么 scheme 校验没拦住**：`HttpResponseRedirectBase.__init__(self, redirect_to, *args, **kwargs)` 里 `allowed_schemes = ['http', 'https', 'ftp']`，随后 `parsed = urlparse(str(redirect_to))`、`if parsed.scheme and parsed.scheme not in self.allowed_schemes: raise DisallowedRedirect(...)`。对 `//attacker.com/`，`urlparse` 解析为 netloc=`attacker.com`、path=`/`、scheme 为空（它是以 `/` 开头的相对引用/协议相对 URL），所以 `parsed.scheme` 为假，整条 `DisallowedRedirect` 判断被跳过——把 `//attacker.com/` 原样写进 `Location`。
- **浏览器如何解释**：`Location: //attacker.com/` 是「协议相对 URL」（scheme-relative URL）——浏览器取当前页面的协议（http/https）+ `//attacker.com/` 得到 `http(s)://attacker.com/`，跳去攻击者域。这也是为什么必须是双斜线：单个 `/attacker.com/` 会被浏览器当作本机路径，`//` 才是「authority 分隔符」。
- **两种请求形态**：除了文章用的 301 补斜杠（`GET /test` → `Location: /test/`、`GET //baidu.com` → `Location: //baidu.com/`），本质是「Django 把以双斜线开头的用户路径直接塞进重定向 Location 而未转义」。补丁 `escape_leading_slashes(url)` 把开头的 `//` 替换成 `/%2F`（`Location: /%2Fattacker.com/`，浏览器不再把它当外部主机）。
- **原文给出的受影响版本**：`1.11.0 <= version < 1.11.15` 与 `2.0.0 <= version < 2.0.8`（1.11.15 / 2.0.8 修复）。

## 触发条件

- 站点使用 Django 且启用 `django.middleware.common.CommonMiddleware`（Django 项目默认 MIDDLEWARE 里有），`APPEND_SLASH` 为默认 `True`（不用在 settings 里显式写）。
- 存在「末尾不带 `/` 会 301 补 `/`」的路径，且请求 `//attacker.com` 拼上斜杠后能被路由匹配到（`should_redirect_with_slash` 为真）——实际站点只要有 catch-all/宽路由（如 `r'^.*'`/`include`/通配）或 `//attacker.com/` 能解析到一个已有视图即可。原文的测试项目即满足（`GET //baidu.com` 触发）。
- 有把用户可控 URL/链接位置（登录跳转、分享链接、OAuth/支付回跳等）交到受害人浏览器访问的场景（用户点开 `http://victim.site//attacker.com` 即触发）。
- 请求用 GET 等方法（DEBUG 下 POST/PUT/PATCH 会被 RuntimeError 拦住）。

## 利用步骤

1. 确认目标为受影响版本且是 Django 默认配置（`CommonMiddleware` + `APPEND_SLASH` 默认开）：找任一「无尾斜杠 → 301 加斜杠」的路径，如 `GET /test` 返回 301 `Location: /test/`，证明逻辑生效。
2. 把请求路径换成以 `//` 开头的目标域名：`GET //attacker.com HTTP/1.1`（raw bytes，别让客户端把 `//` 规范化掉；Burp/curl `--path-as-is`）。
3. 观察响应是否为 301 且 `Location: //attacker.com/`（而不是被拦或报错）。浏览器/HTTP 客户端再跟随这个 Location，就会跳到 `http(s)://attacker.com/`。
4. 把该 URL 放入钓鱼链接、OAuth/SSO redirect 白名单绕过、回跳位置等场景，诱导受害者点击 `http://victim.site//attacker.com`。

## PoC

```http
GET //attacker.com HTTP/1.1
Host: victim.example
Connection: close
```

响应（原文复现，`/` 换为 `//baidu.com`）：

```http
HTTP/1.1 301 Moved Permanently
Date: ...
Server: WSGIServer/0.2 CPython/3.6.3
Content-Type: text/html; charset=utf-8
Location: //attacker.com/
Content-Length: 0
```

```bash
# 注意 --path-as-is 保留双斜线，避免 curl 自行合并 //
curl -i --path-as-is 'http://victim.example//attacker.com'
# 期望看到: Location: //attacker.com/
```

## 变体与关联

- 关联：[[web-generic-open-redirect-smuggled-host-header-301]]（同样是 301/Location 层面的开放重定向，但借 Host 头走私）、[[web-generic-open-redirect-url-parser-confusion-bypass]]（URL 解析歧义绕过白名单）、[[web-generic-open-redirect-php-self-path-info-double-decode]]（PHP 自路径 URL 双重解码拼跳转）、[[web-generic-open-redirect-whitelist-substring-lookalike-domain]]、[[web-generic-open-redirect-login-redirect-param-jwt-token-leak-ato]]（redirect 参数泄露 token 接管）。
- 变体：其它会把用户输入拼进 `Location` 的 301/302 逻辑（如 CommonMiddleware 的 `PREPEND_WWW` 分支、语言/地区跳转中间件）在携带用户路径时同样应检查双斜线。
- 变体：双斜线的等价形态：`/\attacker.com`（反斜杠，某些浏览器归一化）、`/%5c%5cattacker.com`、`///attacker.com`、带 `@` 的 `//evil.com@victim` 等；服务端如果对 `//` 做了编码/归一化处理可能以别的形式穿透。
- 边界：`APPEND_SLASH=False` 或 MIDDLEWARE 未启用 CommonMiddleware、或路由不满足「无斜杠不匹配、加斜杠匹配」（没有 catch-all）时不一定能触发；未修补版本的 `escape_leading_slashes` 只对 `//` 开头做 `/%2F` 替换，补丁后 `Location: /%2Fattacker.com/` 不再外跳。

## 检测与防御

- **升级补丁**：升级 Django 至 ≥ 1.11.15 或 ≥ 2.0.8；修复在 `HttpResponseRedirectBase.__init__` 中调用 `escape_leading_slashes(redirect_to)`，把以 `//` 开头的 Location 改成 `/%2F…`。自行维护的代码也应对任何 redirect URL 做「拒绝或转义以 `//` 开头的值」。
- **WAF/网关**：对请求行 PATH 以 `//` 开头（或编码后的 `/%2F`）的请求直接拒绝/归一化；日志中监测响应头 `Location` 以 `//` 开头、且 Host 与外域一致的情况。
- **代码层面**：跳转目标走 `django.utils.http.url_has_allowed_host_and_scheme()` 并只接受站内相对路径；不要把 `request.path` 原样拼进 `HttpResponseRedirect`。
- **检测特征**：Django 版本落在受影响区间；`GET //<host>` 得到 301 `Location: //<host>/`；响应 `Location` 为 `//` 开头；用户请求 URL 中出现 `//` 后接外部域。
