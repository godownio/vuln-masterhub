---
id: web-generic-open-redirect-django-static-serve-backslash-double-slash-redirect
title: CVE-2017-7234 Django views.static.serve() 反斜杠归一化开放重定向：path 中 %5C%5C 经 unquote 得两个反斜杠，再经 normpath/lstrip/split 与 os.path.join(...).replace 把反斜杠换成正斜杠得到 //host，path != newpath 触发 HttpResponseRedirect 输出协议相对 Location 跳到外域
type: scenario
domain: web
path: web/generic/open-redirect
technique: django-static-serve-backslash-double-slash-open-redirect
tags:
- web
- open-redirect
- django
- python
- cve-2017-7234
- static-serve
- path-normalization
- backslash
- protocol-relative-url
cve:
- CVE-2017-7234
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1515
  verified_at: '2026-12-22T08:14:42+08:00'
  notes: 已对照原文全文核对：django/views/static.py 的 serve 归一化代码（posixpath.normpath(unquote(path))、lstrip、逐段 splitdrive/split、os.path.join(...).replace 反斜杠换正斜杠）与「newpath 非空且 path != newpath 即 HttpResponseRedirect(newpath)」；path 传 %5C%5C 经 unquote 得两个反斜杠，split 为一段，replace 后得 //host 协议相对 Location；. / .. 与空段被跳过故须借反斜杠生成前导双斜杠；修复为删除该段改用安全 URL 函数；均与原文一致；作者/博客/示例站已替换为占位，grep 无残留；原文无版本号未设 affected_versions；dedup 仅自身且无 related(dedup 判 new)，非重复；wiki 链接可解析。
url: /docs/web/generic/open-redirect/web-generic-open-redirect-django-static-serve-backslash-double-slash-redirect/
draft: false
kb_aliases:
- CVE-2017-7234
- Django static.serve 开放重定向
- django.views.static.serve 反斜杠跳转
- '%5C%5C 双反斜杠绕过'
- 静态文件 serve 路径归一化跳转
- views.static.serve 返回 Location //host
- 协议相对 URL Location 跳转
---

## 一句话结论

Django 的 `django.views.static.serve()`（在 URLconf 里把某 URL 前缀映射到静态目录的辅助函数）会对收到的 `path` 做归一化：`posixpath.normpath(unquote(path))` 后逐段 `os.path.join(newpath, part).replace('\\', '/')`，只要 `newpath` 非空且 `path != newpath` 就返回 `HttpResponseRedirect(newpath)`；由于 `replace('\\', '/')` 把反斜杠变成正斜杠，传入 `/staticp/%5C%5Cattacker.example` 时 `path` 为 `\\attacker.example`、`newpath` 为 `//attacker.example`，两者不等，服务端 302 返回 `Location: //attacker.example` —— 以 `//` 开头的协议相对 URL 被浏览器解析为外域主机，形成开放重定向（CVE-2017-7234）。

## 原理

- 原文贴出的 `django/views/static.py` 中 `serve()` 内问题代码：
  ```python
  path = posixpath.normpath(unquote(path))
  path = path.lstrip('/')
  newpath = ''
  for part in path.split('/'):
      if not part:
          # Strip empty path components.
          continue
      drive, part = os.path.splitdrive(part)
      head, part = os.path.split(part)
      if part in (os.curdir, os.pardir):
          # Strip '.' and '..' in path.
          continue
      newpath = os.path.join(newpath, part).replace('\\', '/')
  if newpath and path != newpath:
      return HttpResponseRedirect(newpath)
  ```
- 典型挂载方式（原文示例）：`url(r'^staticp/(?P<path>.*)$', serve, {'document_root': os.path.join(settings.BASE_DIR, 'staticpath')})`，请求 `/staticp/test.css` 即访问静态文件；传入的 `?P<path>` 捕获段是 `%5C%5Cattacker.example`。
- 逐步跟踪 `GET /staticp/%5C%5Cattacker.example`：
  1. `unquote(path)` 把 `%5C%5C` 解码成两个反斜杠：`path = '\\\\attacker.example'`；
  2. `posixpath.normpath('\\\\attacker.example')` → 不变（POSIX 的 normpath 只把 `/` 当分隔符，反斜杠是普通字符）；
  3. `lstrip('/')` 无变化；`path.split('/')` 只有一段 `\\\\attacker.example`；
  4. `os.path.splitdrive`/`os.path.split`（POSIX）不切反斜杠，也不是 `.`/`..`；
  5. `os.path.join('', '\\\\attacker.example')` 得 `\\\\attacker.example`，`.replace('\\', '/')` 后变成 `//attacker.example`，赋给 `newpath`；
  6. 循环结束：`newpath='//attacker.example'` 非空，且 `path('\\\\attacker.example') != newpath('//attacker.example')` → `HttpResponseRedirect('//attacker.example')`。
- 为什么是开放重定向：`Location: //attacker.example` 是以 `//` 开头的 scheme-relative（协议相对）URL，浏览器用当前页面协议补全为 `http(s)://attacker.example/` 访问外域。要点是「让归一化把 path 里的 `\\` 替换成 `/` 生成前导 `//`」并「`path != newpath` 成立」。
- 为什么 `..`/空段/普通双斜线不行：`.`/`..` 被 `part in (os.curdir, os.pardir)` 跳过，空段（`//`）被 `if not part: continue` 跳过，拼不出前导 `//`；必须借 path 内的反斜杠经 `replace('\\', '/')` 制造出 `newpath` 开头的 `//`，同时保留原始 `path` 的反斜杠使两者不等。
- 修复：Django 删除了这段归一化 + 重定向代码，改用安全的 URL 函数处理（原文转述官方表示不清楚为何写这串代码）；修复随 2017-04-04 安全更新发布。原文也提示 `serve()` 不适合生产环境（安全性与性能均有影响）。

## 触发条件

- 应用 URLconf 使用 `django.views.static.serve` 处理带 path 捕获的路由（如 `url(r'^staticp/(?P<path>.*)$', serve, {'document_root': ...})`），且 Django 未含 2017-04-04 安全更新修复。
- 攻击者能让请求命中该路由，且 path 段带经过 `unquote` 后成为 `\\` 开头的编码反斜杠（`%5C%5C` 或 `%5c%5c`）。
- 需要一个浏览器/客户端跟随 302 的受害者场景（钓鱼外跳）。

## 利用步骤

1. 找到用 `serve()` 挂载的路径前缀（如 `/staticp/`），`GET /staticp/test.css` 正常 200 即命中。
2. 构造 path 段：`%5C%5Cattacker.example`（`\\attacker.example` 的 URL 编码）。
3. 请求 `GET /staticp/%5C%5Cattacker.example`。
4. 服务端 `unquote` → `\\\\attacker.example`，经 `replace('\\','/')` 得 `//attacker.example`，`path != newpath` 成立，返回 302 `Location: //attacker.example`。
5. 浏览器把 `//attacker.example` 按协议相对 URL 解析为 `http(s)://attacker.example/`，完成跳到外域；把 `http://victim.example/staticp/%5C%5Cattacker.example` 作钓鱼链接投放。

## PoC

```http
GET /staticp/%5C%5Cattacker.example HTTP/1.1
Host: victim.example
Connection: close
```

响应：

```http
HTTP/1.1 302 Found
Location: //attacker.example
```

等价解读：

```text
unquote('%5C%5Cattacker.example')            = '\\\\attacker.example'   （两个反斜杠）
posixpath.normpath(...)                      = '\\\\attacker.example'
split('/') → 一段 → join('', part).replace('\\','/') = '//attacker.example'
newpath 非空且 path != newpath → HttpResponseRedirect('//attacker.example')
```

## 变体与关联

- 变体：`%5c%5c` 小写编码等价；编码大小写混写同样。反斜杠必须在 path 开头才能生成前导 `//host`；放在中间只会得到 `a//host` 之类不构成协议相对 URL 的结果。
- 关联：[[web-generic-open-redirect-python-httpserver-simplehttprequesthandler-double-slash]]（Python `http.server` 静态目录补斜杠 301 同样把 `//host` 写进 `Location`，同族但机制不同）、[[web-generic-open-redirect-django-append-slash-double-slash-open-redirect]]（Django CommonMiddleware 补斜杠 301 的双斜线开放重定向，CVE-2018-14574）、[[web-generic-cache-poisoning-drupal-destination-open-redirect-backslash-url-parser-bypass]]（反斜杠造成 URL 解析差异的开放重定向）、[[web-generic-open-redirect-django-is-safe-url-urlparse-numeric-ip-bypass]]（同文另一枚 Django 漏洞 CVE-2017-7233，`is_safe_url()` 被整数 IP 绕过）。
- 边界：`serve()` 被移除/未挂载就无此 sink；命中 `newpath` 为空或 `path == newpath` 时不跳转；补丁删除该段逻辑后用安全 URL 函数处理。

## 检测与防御

- 升级 Django 至包含 2017-04-04 安全更新的版本（该段 `replace('\\', '/')` 归一化 + 条件重定向被删除并改用安全 URL 函数）。
- 不在生产环境用 `django.views.static.serve()` 暴露静态目录（原文明确不推荐），交给前端 Web 服务器或默认静态文件处理；如必须自定义目录映射，避免「归一化后再比较并 302」的写法。
- 自定义跳转/归一化逻辑：生成 `Location` 前做白名单校验（只允许站内相对路径、必须以单个 `/` 开头且拒绝以 `//` 或 `\` 开头），输出前对反斜杠做拒绝或转义。
- 检测：请求 path 中出现 `%5c`/`%5C`（尤其连续 `%5C%5C`）、裸反斜杠或 `\\`；响应 `Location` 以 `//` 开头或含反斜杠；WAF 对 path 中编码反斜杠直接拒绝并记录。
