---
id: web-generic-xss-cms-controller-file-error-route-param-reflect
title: PHP MVC 控制器加载失败错误页拼接路由参数：c/m 传入 HTML 标签在前后台错误回显中反射执行
type: scenario
domain: web
path: web/generic/xss
technique: controller-file-not-exist-error-route-param-xss
tags:
- xss
- reflected-xss
- php
- cms
- mvc
- error-page
- route
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1206
  verified_at: '2026-12-14T02:35:30+08:00'
  notes: 已对照原文与15张截图核对：load_controller 拼接 ROUTE_C/ROUTE_M 路径并在 file_exists 失败后 exit 原样输出，前后台错误页反射与截图01-05一致；PoC 已同时列出 c 与 m 两种位置。
url: /docs/web/generic/xss/web-generic-xss-cms-controller-file-error-route-param-reflect/
draft: false
kb_aliases:
- 控制器不存在错误页 XSS
- Controller file does not exist XSS
- 路由参数错误回显反射型 XSS
- ROUTE_C ROUTE_M 拼接 XSS
---

## 一句话结论

PHP MVC 架构的 CMS 在控制器文件不存在时，把 URL 路由段（`c`/`m` 参数对应的 `ROUTE_C`/`ROUTE_M`）直接拼进文件路径，再用 `echo`/`exit('Controller file '.$filepath.' does not exist.')` 原样输出到 `text/html` 错误页；请求 `?c=<img src=1 onerror=alert(1)>`（或把 payload 放在 `m`）即可在前台 `index.php` 与后台 `admin.php` 触发反射型 XSS。

## 原理

- **路由参数到全局常量**：路由解析函数把 URL 的分组/模块/操作写入 `$var["m"] = ROUTE_M; $var["c"] = ROUTE_C; $var["a"] = ROUTE_A`，全站控制器加载都引用这些常量。
- **路径拼接与直接输出**：`load_controller` 中 `$filename` 缺省取 `ROUTE_C`、`$m` 取 `ROUTE_M`，构造 `$filepath = CORE . 'app' . DS . $m . DS . $filename . '.php'`；先 `echo $m; echo $filename;`，`file_exists` 失败后 `exit('Controller file '.$filepath.' does not exist.')`。整个错误信息没有任何 HTML 编码，payload 随路径进入页面。
- **前后台同根因**：后台的控制器加载逻辑同样 `$filepath = CORE . 'admin' . DS . ROUTE_C . '.php'`，失败后同样 `exit('Controller file '.$filepath.' does not exist.')`，只是调用点不同——所以同一类 payload 在 `index.php` 与 `admin.php` 都能触发。
- **成立条件**：错误页响应为 HTML 且浏览器按 HTML 解析；路由参数未做字符白名单（仅允许字母数字下划线即可防住）。

## 触发条件

- 目标 CMS 使用"路由段拼接控制器文件路径 + 文件不存在时回显路径"的加载逻辑；
- 攻击者能让 `c` 或 `m` 参数包含 `<`、`>`、空格、事件属性等字符且未被过滤；
- 受害者点击构造链接（反射型），浏览器渲染错误页。

## 利用步骤

1. 访问一个不存在的控制器（如 `?c=xxx`）观察错误页是否回显完整路径。
2. 在 `c` 或 `m` 参数中放入 `<img src=1 onerror=alert(1)>`，观察标签是否原样输出并执行。
3. 分别验证前台 `index.php` 与后台 `admin.php` 两个入口（后台入口通常需已登录或对登录页也可触发）。
4. 需要时用 `document.cookie`、跳转或键盘记录类载荷替换 `alert(1)` 完成会话窃取/钓鱼。

## PoC

```
前台：
http://target/index.php?a=login&c=member&m=%3Cimg%20src=1%20onerror=alert(1)%3E
http://target/index.php?a=login&c=%3Cimg%20src=1%20onerror=alert(1)%3E&m=member

后台：
http://target/admin.php?c=%3Cimg%20src=1%20onerror=alert(1)%3E
```

错误页输出形如 `Controller file .../core/app/member\<img src=1 onerror=alert(1)>.php does not exist.`，浏览器解析并弹窗。

## 变体与关联

- 与 `web-generic-xss-error-page-method-parameter-name-reflect`（Spring 异常回显方法名）、`web-generic-xss-jizhicms-error-msg-reflect`（ErrorController 直接 echo msg）同属"错误页原样回显用户输入"家族；本卡特征是 MVC 控制器文件路径拼接 `ROUTE_C/ROUTE_M`，且前后台共用同一缺陷。
- 变体：同思路可换 `a` 参数（若其它拼接点回显）、模块名/分组名等任何进入错误文案的路由段；payload 可换成 `<svg onload=...>`、`<marquee onstart=...>` 等。

## 检测与防御

- 错误页使用固定文案，不回显文件路径或任何用户输入；
- 对路由参数做白名单校验（如 `^[a-zA-Z0-9_]+$`），不匹配直接 404；
- 模板层统一 HTML 编码；对 `exit()`/`die()` 拼接的字符串同样做 `htmlspecialchars`；
- 部署 CSP 与 HttpOnly Cookie，降低反射 XSS 成功后的会话窃取风险。
