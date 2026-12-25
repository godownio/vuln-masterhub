---
id: web-generic-cache-poisoning-x-original-url-x-rewrite-url-path-override-waf-bypass-content-swap
title: X-Original-URL / X-Rewrite-URL 路径覆盖：Symfony/Zend 系 PHP 框架与 Drupal 支持的未键头，可绕过 WAF 直达 /admin，也让缓存键 URL 与内容路径错位（education 缓存里塞进 gambling 页面）
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: cache-poisoning-x-original-url-path-override-waf-bypass-content-swap
tags:
- web
- cache-poisoning
- x-original-url
- x-rewrite-url
- path-override
- path-routing
- waf-bypass
- drupal
- symfony
- php
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1444
  verified_at: '2026-12-21T00:02:03+08:00'
  notes: 已对照原文与图09/10核对：X-Original-URL/X-Rewrite-URL 经 Symfony/Zend 支持进而在 Drupal 等 PHP 应用可用、/admin 403 vs /anything+X-Original-URL:/admin 200、/education?x=y 缓存键装入 /gambling?x=y 页面（图09/10）均与原文一致；站点域占位。未实测。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-x-original-url-x-rewrite-url-path-override-waf-bypass-content-swap/
draft: false
kb_aliases:
- X-Original-URL 路径覆盖
- X-Rewrite-URL
- 本地路由投毒
- local route poisoning
- 覆盖请求路径的 PHP 头
- WAF 绕过 X-Original-URL
- 路径路由缓存投毒
---

## 一句话结论

`X-Original-URL` 与 `X-Rewrite-URL` 是覆盖请求路径的标准头：流行 PHP 框架（Symfony 从 Zend 继承的代码，进而 Drupal 等大量 PHP 应用）无意中支持它们。它们一可绕过 WAF/访问控制——`GET /anything` + `X-Original-URL: /admin` 得到 200“请登录”，而直接 `GET /admin` 是 403；二可做缓存投毒——缓存键按真实 URL `/education?x=y` 计算，内容却取自 `X-Original-URL` 指定的 `/gambling?x=y`，于是任何访问教育页的人看到的是赌博页。原文的发现方法是从 GitHub 下载并搜索前 20,000 个 PHP 项目来找新的协议头名。

## 原理

- **头的作用**：`X-Original-URL` / `X-Rewrite-URL` 让应用层按头里的路径重写/路由请求，常用于反代后的路径恢复，但未限制来源时任何客户端都能加。
- **生态来源**：这个支持来自 Symfony 框架（它又从 Zend 获取的代码），Drupal 等 PHP 应用因此普遍“无意中”支持；原文把发现归功于协议头词表扩展：下载 GitHub 上排名前 20,000 的 PHP 项目、搜索其中的头名。
- **WAF/ACL 绕过**：WAF 与访问控制常按**真实请求行**的路径判断（`/admin` → 403 Access is denied），而后端按 `X-Original-URL: /admin` 路由；把真实路径换成 `/anything` 头给 `/admin`，就得到 200 与登录页。
- **缓存投毒（路径错位）**：缓存键 = 真实 URL `/education?x=y`（used and keyed），内容 = `X-Original-URL: /gambling?x=y` 的页面（used and unkeyed）；一次请求后，所有访问 `/education?x=y` 的人都被缓存投毒为 gambling 页面。
- **为什么算可复用**：影响往往是“内容替换”（改变页面）而不是 XSS，但在更大利用链中可配合数据投毒、钓鱼或绕过限制；任何由这三类头参与路由且前置缓存的 PHP 站点都可能有类似错位。

## 触发条件

- 应用（Drupal 或使用 Symfony/Zend URL 重写支持的 PHP 应用）信任客户端可发的 `X-Original-URL`/`X-Rewrite-URL`。
- 前置步骤中 WAF/访问控制基于原始请求路径；或存在共享缓存按真实 URL 缓存而内容取自头部路径。

## 利用步骤

1. 用扩展过的协议头词表（搜 GitHub 热门 PHP 项目/框架代码）或 Param Miner 发现 `X-Original-URL`、`X-Rewrite-URL`。
2. WAF 绕过验证：直接 `GET /admin` 得 403；`GET /anything` + `X-Original-URL: /admin` 得 200（例如登录页）。
3. 缓存投毒验证：`GET /education?x=y` + `X-Original-URL: /gambling?x=y`，看响应是否变成 gambling 页；再用带 buster 的 URL 试一次，确认不是本机偶发。
4. 去掉 buster 对真实路径投毒，随后访问 `/education?x=y` 的访客都会看到被替换的内容。
5. 按需与其它未键头（如 Host 类）组合扩大影响（见 Drupal 内部缓存/嵌套投毒相关卡）。

## PoC

```http
# WAF 绕过
GET /admin HTTP/1.1
Host: store.target.example

HTTP/1.1 403 Forbidden
...
Access is denied
```

```http
GET /anything HTTP/1.1
Host: store.target.example
X-Original-URL: /admin

HTTP/1.1 200 OK
...
Please log in
```

```http
# 路径错位的缓存投毒：缓存键为 /education?x=y，内容来自 /gambling?x=y
GET /education?x=y HTTP/1.1
Host: store.target.example
X-Original-URL: /gambling?x=y
```

## 变体与关联

- 同目录既有组合卡：[[web-generic-cache-poisoning-original-url-backslash-combined-json-lang-xss]]（X-Original-URL 反斜杠绕过 Set-Cookie + XFH JSON 翻译，两级投毒）。
- Drupal 内部缓存版本：[[web-generic-cache-poisoning-drupal-internal-cache-x-original-url-query-string-poison]]。
- 持久重定向与嵌套缓存：[[web-generic-cache-poisoning-drupal-destination-x-original-url-persistent-redirect-nested-cache]]。
- 方法论：[[web-generic-cache-poisoning-methodology-param-miner-unkeyed-input-cache-buster-inject-verify]]。
- 变体：`X-Rewrite-URL`、`X-Original-URL` 带 query、双重编码、与其他路径头混用；具体行为依框架版本差别较大。

## 检测与防御

- 应用/框架：不要信任客户端传入的 `X-Original-URL`/`X-Rewrite-URL`（只接受受信代理设置，或用服务器内部变量传递重写路径）。
- WAF：对携带这类头的请求解码后按头路径检查，或直接拒绝携带它们的客户端请求。
- 检测：日志中出现 `X-Original-URL`/`X-Rewrite-URL` 且与请求路径不一致；同一 URL 的缓存内容与路径不匹配。
