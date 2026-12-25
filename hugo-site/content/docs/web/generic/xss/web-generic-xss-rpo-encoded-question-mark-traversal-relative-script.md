---
id: web-generic-xss-rpo-encoded-question-mark-traversal-relative-script
title: RPO 编码问号 + 编码斜杠穿越：nginx 解码 %3f/%2f 并归一化 .. 返回含相对 ../x.js 的页面，浏览器不解码使 ../x.js 命中带 val=alert(1) 的查询回显页，输出被当 JS 执行
type: scenario
domain: web
path: web/generic/xss
technique: rpo-encoded-question-mark-path-traversal-relative-script
tags:
- web
- xss
- rpo
- relative-path-overwrite
- url-encoding
- path-traversal
- nginx
- css-injection
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1521
  verified_at: '2026-12-22T10:08:06+08:00'
  notes: 已对照原文文字核对：nginx 解码 %2f/%3f 并归一化 ..、Apache 解码但不服务 %2f 路径、浏览器不解码并以最后一个字面 / 为目录；利用 URL /content/yyy/x.php%3fval=alert(1)/..%2f..%2fxxx/index.php 使相对 ../x.js 命中 htmlentities 回显页并当 JS 执行，与原文一致；CSS/IE 与 @import、SWF 变体与原文一致；10 张外链图未下载，卡内结论均取自原文文字；研究者名未入卡；dedup_review 成立：与既有 RPO 编码斜杠穿越卡同 sink 但触发路径与 PoC 不同（本卡为 %3f 编码问号注入 query），KB 已有 RPO 变体分卡先例，保留并列互链。
url: /docs/web/generic/xss/web-generic-xss-rpo-encoded-question-mark-traversal-relative-script/
draft: false
kb_aliases:
- RPO 编码问号
- '%3f RPO'
- nginx %2f 解码 RPO
- x.php%3fval=alert(1) RPO
- 相对路径覆盖 初探
- RPO CSS @import
---

## 一句话结论

RPO（Relative Path Overwrite）：服务器（原文 nginx + php-fpm）会解码 URL 路径里的 `%2f` 和 `%3f` 并对 `..` 做归一化，而浏览器既不解码 `%2f`/`%3f`，又以最后一个字面 `/` 作为目录边界。把 URL 构造为 `/content/yyy/x.php%3fval=alert(1)/..%2f..%2fxxx/index.php`：服务端解码后归一化到 `/content/xxx/index.php`（页面里有相对引用 `<script src='../x.js'>`），浏览器却把 `../x.js` 解析为 `/content/yyy/x.php%3fval=alert(1)/x.js`——服务端把它解码为 `x.php?val=alert(1)/x.js`，回显 `alert(1)/x.js` 被当 JS 执行，XSS 成立；相对资源是 CSS 时，IE 下 `background:url(javascript:alert('1'))` 同样执行，还能用 `@import` 外带或劫持 SWF 做 flash-xss。

## 原理

- **服务端 URL 解码（原文实测）**：nginx 会解码 URL 中的编码字符并按正常逻辑处理——`/content%2findex.php` 在 nginx 下能成功解码并访问到 `/content/index.php`；Apache 下同样解码但不访问该文件（原文：并没有访问到我们的文件）。
- **浏览器不解码**：浏览器认为 `%2f` 不是路径分隔符，以最后一个字面 `/` 作为当前目录结束标志。页面 `/content/x/index.php` 中 `<script src='../x.js'>`，请求 `/content%2fx/index.php` 时，浏览器当前目录是 `/content%2fx/`，`../x.js` 解析到 `/content/x.js`。
- **差异利用（2.3）**：`/content/fake/..%2fx/index.php` 服务端解码并归一化为 `/content/x/index.php`（同一个文件）；浏览器当前目录是 `/content/fake/..%2fx/`，`../x.js` 上跳一层落到 `/content/fake/x.js`——加载什么文件取决于服务端解码后的路径与浏览器字面路径的差异。
- **编码问号（3.1）**：部分 URL rewrite 框架（如 CodeIgniter：`/index.php/x/some buffer` 把 `some buffer` 当第一个参数，访问 `/index.php/x/some buffer` 与 `/index.php/x/` 结果相同）或对 `?` 编码（`%3f`）时，`%3f` 之后的内容在服务端被当作 query string 处理，从而让相对资源请求带上可控参数。
- **完整利用（3.2）**：`/content/xxx/index.php` 相对引用 `../x.js`；`/content/yyy/x.php` 把 `$_GET['val']` 经 `htmlentities` 输出（正常无法 XSS）。构造
  `127.0.0.1/content/yyy/x.php%3fval=alert(1)/..%2f..%2fxxx/index.php`
  服务端解码 `%3f`→`?`、`%2f`→`/` 并归一化 `..` → 实际执行 `/content/xxx/index.php`（含 `<script src='../x.js'>`）；浏览器把 `../x.js` 解析为 `/content/yyy/x.php%3fval=alert(1)/x.js`；服务端解码为 `x.php?val=alert(1)/x.js`，输出 `alert(1)/x.js`，被当作 JS 执行（`alert(1)` 先执行，后面 `/x.js` 产生运行时报错不影响）。Firefox 同样成立（原文实测 Chrome/Firefox 最新版）。
- **CSS 方向（3.3）**：相对加载的是 CSS 时，IE 下可注入 `#header { background:url(javascript:alert('1')); }` 执行 JS；也可用 `@import` 加载远程地址做信息泄露或其它攻击，或劫持加载某个 SWF 引发 flash-xss。
- 结语：避免用相对路径加载静态文件。

## 触发条件

- Web 服务器对 URL 路径中的 `%2f`/`%3f` 解码并按解码后路径服务文件（原文 nginx 可行；Apache 解码后不服务该路径）。
- 页面用相对路径引用静态资源（`../x.js`、相对 CSS）。
- 存在把查询参数回显到页面输出的端点（如 `x.php?val=`，`htmlentities` 不转义括号/斜杠/分号等 JS 所需字符）。
- 响应可被当 JS 执行（原文 Chrome/Firefox 最新版直接执行）。

## 利用步骤

1. 找相对资源引用：页面含 `<script src='../x.js'>` 之类的相对路径。
2. 找可控回显点：如 `x.php?val=`，`htmlentities($_GET['val'])`。
3. 确认服务端解码：访问 `/content%2findex.php`，nginx 返回目标文件（Apache 不返回）。
4. 构造 URL：`/content/yyy/x.php%3fval=alert(1)/..%2f..%2fxxx/index.php`。
5. 访问该 URL：服务端返回 xxx/index.php 的 HTML，浏览器请求相对 `../x.js` → x.php?val=alert(1)/x.js → 执行 `alert(1)`。

## PoC

```text
# 页面：/content/xxx/index.php
<script src='../x.js'></script>

# 回显页：/content/yyy/x.php
<?php $j=$_GET['val']; echo htmlentities($j); ?>

# RPO URL（服务端解码 %3f/%2f 归一化到 /content/xxx/index.php；
# 浏览器不解码，../x.js -> /content/yyy/x.php%3fval=alert(1)/x.js）
http://127.0.0.1/content/yyy/x.php%3fval=alert(1)/..%2f..%2fxxx/index.php
```

```css
# 相对资源为 CSS 时（IE）
#header { background:url(javascript:alert('1')); }
```

## 变体与关联

- 关联：[[web-generic-xss-rpo-relative-path-overwrite]]（基础 RPO：URL 重写 `/index.php/任意后缀`，整页 HTML 当 JS）。
- 关联：[[web-generic-xss-rpo-encoded-slash-traversal-relative-script]]（`%2f` 穿越变体：PATH_INFO 框架、服务端回溯模板页、相对脚本命中可控内容端点）。
- 关联：[[web-generic-xss-rpo-php-self-relative-css-behavior-htc-scriptlet]]（CSS/IE behavior HTC 方向）。
- 变体：`%3f` 之后写任意 query；`..%2f` 层数按目录深度调整；CSS 方向用 `@import` 外带或 SWF 劫持。
- 边界：Apache 下 `%2f` 路径不被服务；资源用绝对路径/`<base>` 时不成立。

## 检测与防御

- 检测：访问日志出现 `%3f`、`%2f` 与 `..` 组合；`<script src>` 请求响应为 `text/html`。
- 防御：静态资源用绝对路径或 `<base>`；服务器拒绝解码后含 `..`/编码斜杠的路径；响应加 `X-Content-Type-Options: nosniff`；回显点做上下文编码。
