---
id: web-generic-open-redirect-python-httpserver-simplehttprequesthandler-double-slash
title: Python http.server SimpleHTTPRequestHandler 目录补斜杠 301 未转义双斜线：请求 //attacker.com/%2f.. 经 translate_path 落到现有目录，Location 以 //attacker.com/ 开头被浏览器按协议相对 URL 跳到外域；web.py 静态文件处理同样受影响
type: scenario
domain: web
path: web/generic/open-redirect
technique: python-httpserver-simplehttprequesthandler-append-slash-open-redirect
tags:
- web
- open-redirect
- python
- http-server
- simplehttprequesthandler
- webpy
- protocol-relative-url
- 301
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1484
  verified_at: '2026-12-21T18:07:33+08:00'
  notes: 已对照原文与 01.png 截图核对：SimpleHTTPRequestHandler.send_head 对已存在目录且末尾无斜杠的请求用 urlsplit 组件补斜杠后 urlunsplit 写 301 Location、请求 //example.com/%2f%2e%2e 经 translate_path 规范化落到现有目录并跳到 http://example.com/%2f../、web.py 静态文件继承该类需带 /static/ 前缀的写法与原文一致。已修正一句话结论中关于 Location 值的表述（以 //attacker.com/ 开头而非全等）及 PoC 注释为 301；原文正文未写受影响版本号，不设 affected_versions。dedup 仅自匹配；related 之 Django APPEND_SLASH 双斜线开放重定向为不同组件与中间件实现，其余非同链。
url: /docs/web/generic/open-redirect/web-generic-open-redirect-python-httpserver-simplehttprequesthandler-double-slash/
draft: false
kb_aliases:
- python http.server 开放重定向
- SimpleHTTPRequestHandler 任意 URL 跳转
- python3 -m http.server 漏洞
- web.py 任意 URL 跳转
- send_head 301 Location 双斜线
- translate_path isdir 绕过
- 协议相对 URL 跳转 python
---

## 一句话结论

Python 标准库 `http.server` 的 `SimpleHTTPRequestHandler.send_head()` 在请求路径指向已存在目录、但路径末尾没有 `/` 时，用 `urlsplit(self.path)` 拆出的 path 直接补 `/` 回 301 `Location`——若请求路径形如 `//attacker.com/%2f..`，`urlsplit` 会把 `attacker.com` 拆成 netloc，path 补 `/` 后 `urlunsplit` 拼出的 `Location` 仍以 `//attacker.com/` 开头，浏览器会把它当「协议相对 URL」跳到 `http(s)://attacker.com/...`。由于 `if os.path.isdir(path)` 要求目录确实存在，在路径后追加 `/%2f..`（经 `translate_path` 规范化回到上一层现有目录）即可绕过检查。`python3 -m http.server` 起的静态服务器与继承该类的 web.py 静态文件处理都受影响。

## 原理

- **关键代码**（`http.server.SimpleHTTPRequestHandler.send_head`）：
  ```python
  path = self.translate_path(self.path)
  f = None
  if os.path.isdir(path):
      parts = urllib.parse.urlsplit(self.path)
      if not parts.path.endswith('/'):
          # redirect browser - doing basically what apache does
          self.send_response(HTTPStatus.MOVED_PERMANENTLY)
          new_parts = (parts[0], parts[1], parts[2] + '/',
                       parts[3], parts[4])
          new_url = urllib.parse.urlunsplit(new_parts)
          self.send_header("Location", new_url)
          self.end_headers()
          return None
  ```
  `urlsplit('//attacker.com/%2f..')` 得到 `netloc='attacker.com'`、`path='/%2f..'`；补 `/` 后 `urlunsplit(('', 'attacker.com', '/%2f../', '', ''))` → `//attacker.com/%2f../`，被原样写进 `Location`。
- **浏览器按协议相对 URL 解析**：在 Chrome/Firefox 等主流浏览器中，URL 以 `//domain` 开头时默认沿用当前页面的协议——从 `http://example.com` 跳 `//baidu.com/` 会去 `http://baidu.com`，而不是当前站点下的 `.//baidu.com/` 目录，于是形成任意 URL 跳转。
- **绕过 `os.path.isdir(path)`**：路径 `//baidu.com` 的目录不存在就不进 if；在末尾追加 `%2f..`（`translate_path` 会 URL 解码 + 规范化，`/..` 回到上一层现有目录），最终 `path` 落在一个已存在目录上，isdir 为真，而 `urlsplit` 的 path 仍以 `/` 开头且不以 `/` 结尾，触发 301 分支并带上 `//baidu.com` 的 authority。
- **本地验证**：`python3 -m http.server` 启动静态服务器，浏览器访问 `http://127.0.0.1:8000//example.com/%2f%2e%2e` → 跳到 `http://example.com/%2f../`（原文截图浏览器地址栏 example.com 并显示其页面）。
- **web.py 同样中招**：web.py 处理静态文件的代码继承并使用了 `SimpleHTTPRequestHandler`；由于 web.py 的静态文件请求必须带 `/static/` 前缀，利用 URL 变成 `http://127.0.0.1:8080////static%2fcss%2f@www.example.com/..%2f` 一类（原文测试成功跳转），核心原理无差别。
- **背景**：该问题出现在 Python 核心库 `http` 中，原文称已发给官方团队、被告知撞洞，官方认为需要更多人研究怎么修复（2018 年初，无 CVE）。
- **边界**：需要命中 `isdir(path) 为真且 path 不以 / 结尾` 的 301 分支；若部署层/网关对 `Location` 做规范化或拒绝以 `//` 开头的响应、或改写了路径，则失效。

## 触发条件

- 目标使用 Python 标准库 `http.server` 的 `SimpleHTTPRequestHandler`（`python3 -m http.server` 或自建子类）提供静态文件服务；或使用继承它的 web.py 静态文件处理等框架。
- 请求的 path 经 `translate_path` 规范化后是已存在目录（可用 `%2f..` 调整层级），且原始 path 以 `//` 开头、不以 `/` 结尾。
- 受害人使用把 `//host/...` 按协议相对 URL 解析的浏览器（主流浏览器默认行为）。

## 利用步骤

1. 确认目标静态服务由 Python `SimpleHTTPRequestHandler`/继承类提供（`python3 -m http.server` 或 web.py static）。
2. 发送 `GET //<外部域>/%2f.. HTTP/1.0`（URL 编码写法 `//example.com/%2f%2e%2e`）。
3. 服务端 `translate_path` 规范化后落到现有目录 → 返回 301，`Location: //<外部域>/%2f../`。
4. 浏览器按协议相对 URL 跳到 `http(s)://<外部域>/...`（钓鱼/诱导跳转）。
5. web.py：请求必须带 `/static/` 前缀，用 `////static%2fcss%2f@www.example.com/..%2f` 这类路径。

## PoC

```http
GET //example.com/%2f.. HTTP/1.0
Host: 127.0.0.1:8000

HTTP/1.1 301 Moved Permanently
Location: //example.com/%2f../
```

```bash
python3 -m http.server 8000
# 浏览器访问：
# http://127.0.0.1:8000//example.com/%2f%2e%2e
# → 301 跳转到 http://example.com/%2f../
```

web.py（static 下有 css/、js/ 子目录时）：

```text
http://127.0.0.1:8080////static%2fcss%2f@www.example.com/..%2f
```

## 变体与关联

- [[web-generic-open-redirect-django-append-slash-double-slash-open-redirect]]：Django `CommonMiddleware` APPEND_SLASH 同样「补斜杠 301 + `//` 未转义」的开放重定向（CVE-2018-14574）。
- [[web-python-framework-webpy-reparam-eval-expression-injection-rce]]：web.py 的另一类漏洞（reparam eval）。
- 变体：任何「目录补尾斜杠 301 时把原始 path 直接拼进 Location」的静态服务器实现都可能复现；路径编码可用 `%2f`/`%2e%2e` 多种写法，`/` 前缀数量按目标路由前缀调整（web.py 需 `/static/`）。
- 边界：isdir 必须为真（用 `/%2f..` 回到现有目录）；服务端/网关对 Location 双斜线做了转义或拦截时失效；非目录请求不会进 301 分支。

## 检测与防御

- 检测：访问日志/网关出现以 `//` 开头且含 `%2f..`、`%2e%2e` 的路径；响应 `Location` 以 `//` 开头（协议相对）。
- 防御：生成 `Location` 前转义开头双斜线（把 `//` 换成 `/%2F`）或基于固定 base 用 `urljoin` 拼相对路径；网关/WAF 拦截 `Location` 以 `//` 开头的响应；不要在公网暴露 `python3 -m http.server`；关注 Python 上游修复并在应用层自行修补继承的 handler。
