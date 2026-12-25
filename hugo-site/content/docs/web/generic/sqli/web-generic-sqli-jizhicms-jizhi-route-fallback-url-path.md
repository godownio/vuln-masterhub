---
id: web-generic-sqli-jizhicms-jizhi-route-fallback-url-path
title: 极致CMS 路由回退 + jizhi URL 路径拼接 SQL 注入：任意首段仍落到 HomeController
type: scenario
domain: web
path: web/generic/sqli
technique: jizhicms-frphp-route-fallback-jizhi-url-sqli
tags:
- php
- jizhicms
- frphp
- sqli
- route
- url-path
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V922
  verified_at: '2026-11-17T19:51:46+08:00'
  notes: 已对照原文与19张图核对：FrPHP route 的 REQUEST_URI/去掉?与入口文件/trim/explode/ucfirst 与回退 Home 逻辑（图03-07）与卡片一致；HomeController::jizhi 的 substr/strpos/islevelurl/explode、$urls[0] 进 classstype.find、$urls[1] 强转 int（图09）均一致；图13 general log 的 URL 'Home asd'or sleep(2)-- hh' 与 jz_classstype 查询和卡片 PoC 完全吻合。图12 与图07 重复。未实测。
url: /docs/web/generic/sqli/web-generic-sqli-jizhicms-jizhi-route-fallback-url-path/
draft: false
kb_aliases:
- 极致CMS jizhi 注入
- FrPHP 路由回退注入
- URL 路径 SQL 注入
- jizhi classstype htmlurl 注入
---

## 一句话结论

FrPHP 的路由把 URL 路径第一段当作控制器名、其余作为动作与参数；当控制器类不存在时会回退到 HomeController。极致CMS 的 HomeController::jizhi 又会把 REQUEST_URI 去掉入口文件后按 `/` 切分，把第一段未过滤地作为 htmlurl 拼进 `M('classstype')->find(...)`，因此可以在 URL 路径第一段直接注入 SQL，同时靠路由回退保证仍然执行到 jizhi。

## 原理

- `FrPHP::route()` 取 `$_SERVER['REQUEST_URI']`（或 argv）并 urldecode，去掉 `?` 后的内容，删除入口文件（如 `index.php`）前的部分；随后 `trim($url,'/')`、`explode('/',$url)`，`$controllerName = ucfirst($urlArray[0])`，`$actionName` 为第二段，剩余作为 `$param`。
- 路由先拼接插件控制器 `APP_HOME.'\plugins\'.$controllerName.'Controller'`；类或方法不存在时进入默认控制器路径 `APP_HOME.'\'.HOME_CONTROLLER.'\'.$controllerName.'Controller'`，若该类也不存在，则强制 `$controllerName='Home'`、使用 HomeController。因此 URL 第一段可以是任意字符串，最终仍会调用 HomeController 的指定方法。
- `HomeController::jizhi()` 重新从 REQUEST_URI 计算 `$url`（去掉 APP_URL、查询串，`substr($url,1,-1)`），在未开启 URL 分级且含 `/` 时 `explode('/')`，取 `$urls[0]` 作为 `htmlurl`，调用 `M('classstype')->find(['htmlurl'=>$htmlurl])`；`$urls[1]` 被 `(int)` 强转，只有第一段可注入。
- 最终 SQL 形如 `SELECT * FROM jz_classstype WHERE htmlurl = '<第一段>' LIMIT 1`，单引号未过滤，可用布尔/时间盲注；文章用 `' or sleep(2)--` 在 MySQL general log 中确认。
- 路由回退是该链的关键：正常路由下第一段必须对应存在的控制器，回退机制让“垃圾控制器名”也能进入 HomeController::jizhi，从而把注入内容放进 URL 路径而非普通参数。

## 触发条件

- 目标为极致CMS/FrPHP 结构（Home/c/HomeController.php，FrPHP 路由）。
- `jizhi` 作为默认动作可访问；未开启 URL 分级（islevelurl 为空/假），URL 含 `/`。
- 数据库为 MySQL/MariaDB，错误或时间差异可观测。

## 利用步骤

1. 确认站点入口与默认路由，例如 `index.php/Home/jizhi` 可正常返回。
2. 构造 URL：控制器段写入注入 payload，动作保持 `jizhi`，例如 `/index.php/Home asd'or sleep(2)-- hh/jizhi`（空格与引号需 URL 编码）。
3. 观察响应时间或数据库 general log，确认 `WHERE htmlurl='...'` 中的 payload 被执行。
4. 用布尔/时间盲注取库名、表名、管理员哈希；或结合文件写/模板功能进一步利用。
5. 若第一段中的 `/` 被路由拆开，可用注释或多段拼接调整，保证 `jizhi` 仍作为动作段。

## PoC

```http
GET /index.php/Home%20asd%27or%20sleep(2)--%20hh/jizhi HTTP/1.1
Host: target
```

```text
MySQL general log 中可见：
SELECT * FROM jz_classstype WHERE htmlurl = 'Home asd'or sleep(2)-- hh' LIMIT 1
（另有 jz_customurl 等同类拼接查询）
```

## 变体与关联

- 与 [[web-generic-sqli-jizhicms-frphp-route-raw-param-murl]] 同属 FrPHP 路由注入，但该卡是 `$dispatch->$actionName($param)` 把原始参数数组直接作为方法实参；本卡是 jizhi 内部重新解析 REQUEST_URI 得到的 URL 路径段，触发入口与 sink 不同。
- 同一套 jizhi 代码中 `jizhi_details` 还有一处按传值拼接的 SQL 注入（原文提及，未展开）。
- 控制器回退机制也可用于隐藏真实路由、绕过按控制器名做的访问控制。

## 检测与防御

- 修复：jizhi 中对 `$urls[0]` 做白名单/转义，SQL 参数化；路由回退时不要保留攻击者传入的原始段。
- 检测：WAF 对 URL 路径段中的引号、sleep/benchmark/布尔表达式告警；审计时关注 `REQUEST_URI` 直接参与 SQL 拼接。
- 加固：开启 URL 分级模式或自定义路由，避免任意首段进入默认控制器；数据库账号最小权限。
