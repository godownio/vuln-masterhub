---
id: web-generic-xss-catfish-catfishajax-return-referer-check-reflected
title: Catfish CMS (鲇鱼CMS) catfishajax/index 的 return 参数未过滤直接 echo，仅用 substr(referer) 比对 Host 作限制：伪造 Referer 即反射型 XSS
type: scenario
domain: web
path: web/generic/xss
technique: catfish-catfishajax-return-referer-check-reflected-xss
tags:
- php
- catfish
- cms
- xss
- reflected
- referer
- thinkphp
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1289
  verified_at: '2026-12-15T05:18:40+08:00'
  notes: 已对照原文与 img/07 核对：catfishajax/index 以 substr($referer,$len,strlen($host))==$host 校验后 echo $params['return'] 未过滤，伪造 Referer 的 URL 与截图一致；原文仅称最新版，未设版本；未本地复现。
url: /docs/web/generic/xss/web-generic-xss-catfish-catfishajax-return-referer-check-reflected/
draft: false
kb_aliases:
- 鲇鱼CMS 反射型 XSS
- Catfish CMS XSS
- catfishajax return XSS
- Referer host 校验绕过
- substr($referer,$len,strlen($host))===$host
---

## 一句话结论

Catfish CMS（鲇鱼CMS，ThinkPHP）的 `app\catfishajax\controller\Index::index` 从 `$_SERVER['HTTP_REFERER']` 截取一段与 `$_SERVER['HTTP_HOST']` 比较，相等才执行 `echo $this->params['return']`（`$request->param('return')` 未过滤）。该 Referer 校验可用任意相符的 Referer 头（同源页面/抓包伪造）满足，`/index.php/catfishajax/index/index?return=<script>alert(/xss/)</script>` 即反射型 XSS。

## 原理

- **源码（app/catfishajax/controller/Index.php）**：
  ```php
  $referer = isset($_SERVER['HTTP_REFERER']) ? $_SERVER['HTTP_REFERER'] : '';
  $host = $_SERVER['HTTP_HOST'];
  $len = Request::instance()->isSsl() ? 8 : 7;                 // http:// 7 / https:// 8
  if(substr($referer,$len,strlen($host)) == $host){
      $this->params = $request->param();
      ...
      if(isset($this->params['return'])){ echo $this->params['return']; }
  } else { $this->redirect(Url::build('/')); exit(); }
  ```
- **校验的弱点**：用 `substr($referer, $len, strlen($host)) == $host` 比较的是 Referer 中第 8（https 第 9）个字符起、长度等于 Host 的片段；只要 Referer 头由攻击者控制（浏览器/抓包可任意设置，`Referer` 头可伪造，同站页面也天然满足），该条件即可满足。它不构成 CSRF token 级别的防护。
- **输出点**：`echo $this->params['return']` 直接输出请求参数，无 `htmlspecialchars`，且不在 JSON/token 语义下（XSS）。
- **原文复现**：HackBar 设 `Referer: http://nianyu/index.ph...`，URL `http://nianyu/index.php/catfishajax/index/index?return=<script>alert(/xss/)</script>` → 弹窗 /xss/。作者自称“有点鸡肋”，但它演示了“只校验 Referer”的不足。

## 触发条件

- Catfish CMS 部署、`catfishajax/index` 路由可达。
- 攻击者能控制请求的 `Referer` 头（浏览器抓包工具/同源诱导）。
- 响应为 HTML 且 `return` 参数无过滤输出到页面。

## 利用步骤

1. 构造 `?return=<script>alert(/xss/)</script>`。
2. 请求时带上满足条件的 `Referer` 头（如目标自身域名开头的 URL）。
3. 响应把 `return` 原样输出 → 脚本执行。

## PoC

```http
GET /index.php/catfishajax/index/index?return=<script>alert(/xss/)</script> HTTP/1.1
Host: target
Referer: http://target/index.php/article/2.html
```

## 变体与关联

- 同文其它反射 XSS：[[web-generic-xss-phpwcms-image-zoom-show-base64-attr-xss]]、[[web-generic-xss-jsonp-callback-html-content-type-reflected-xss]]。
- 同类“Referer 校验当防护”误区：其他框架里基于 `HTTP_REFERER` substring/contains 的检查同样可伪造。
- 边界：需控制 Referer；若 Referer 由浏览器自动带固定值且无法诱导同源页面请求则利用受限（因此原文称鸡肋）。

## 检测与防御

- 修复：`echo htmlspecialchars($params['return'])` 或不回显；Referer 校验只适合作为弱辅助，不能当访问控制。
- 检测：`return` 参数含 `<script`、`<img`、`onerror` 等；异常 Referer。
- 防御：CSP；输出编码。
