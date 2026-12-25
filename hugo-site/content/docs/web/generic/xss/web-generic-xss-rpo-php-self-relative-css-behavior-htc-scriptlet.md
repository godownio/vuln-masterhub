---
id: web-generic-xss-rpo-php-self-relative-css-behavior-htc-scriptlet
title: PHP_SELF 回显 + 相对路径 CSS 的 RPO：PATH_INFO 段 {}*{background-color:red}*{} 被当 CSS 生效；再注 {}*{behavior:url(xss.png)}*{} 让 IE 的 HTC scriptlet <scriptlet><implements type=behavior/><script> 执行 JS
type: scenario
domain: web
path: web/generic/xss
technique: rpo-php-self-relative-css-behavior-htc-scriptlet-xss
tags:
- xss
- rpo
- php-self
- css-injection
- ie
- behavior
- htc
- scriptlet
- relative-path
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1510
  verified_at: '2026-12-22T07:01:08+08:00'
  notes: 已对照原文核对：PHP_SELF 输出、相对路径 styles.css 的 RPO 路径、CSS 注入变红规则、同源 xss.png scriptlet 与 behavior:url 的 IE payload 均与原文一致；原文渲染稿中尖括号实体已注明
url: /docs/web/generic/xss/web-generic-xss-rpo-php-self-relative-css-behavior-htc-scriptlet/
draft: false
kb_aliases:
- RPO CSS XSS
- PHP_SELF RPO
- behavior:url xss
- HTC scriptlet XSS
- relative path overwrite CSS
- IE behavior scriptlet
---

## 一句话结论

页面把 `$_SERVER['PHP_SELF']` 输出到 HTML（`<h1>` 中）且用相对路径 `<link href="styles.css" rel="stylesheet">` 引 CSS 时，可用 PATH_INFO 形式 URL `xss16.php/{}*{...}*{}/` 触发 RPO：浏览器把 `/xss16.php/{}*{...}*/` 当目录，相对 `styles.css` 的请求仍由 `xss16.php` 处理，回显的 PATH_INFO 文本被 CSS 解析器当规则执行（`{}*{background-color:red}*{}` 生效）；再注入 `{}*{behavior:url(xss.png)}*{}` 让 IE 的 `behavior:url` 加载同源上传的 HTC scriptlet（`<scriptlet><implements type="behavior"/><script>alert(1)</script></scriptlet>`）执行 JS。

## 原理

- **回显点**：`$output = str_replace("<", "<", $_SERVER['PHP_SELF']); $output = str_replace(">", ">", $output); echo $output;` 输出在 `<h1>` 内（原文渲染稿里的 `<`/`>` 实为实体在转换中被解码，替换的实际效果以原站代码为准；下面的 payload 不使用 `<`/`>`，不受影响）。页面还有 `<link href="styles.css" rel="stylesheet" type="text/css" />`（相对路径）、隐藏的 `<img src="xss.png">` 和 `<meta http-equiv="X-UA-Compatible" content="IE=10">`。
- **RPO（相对路径覆盖）**：访问 `http://target/xss16.php/<PATH_INFO>` 时 PHP 仍执行 xss16.php，`PHP_SELF` 就是 `/xss16.php/<PATH_INFO>` 这段文本。浏览器按 URL 目录规则把相对 `styles.css` 解析成 `http://target/xss16.php/<PATH_INFO>/styles.css`，请求再次命中 xss16.php，返回的 HTML（含 PATH_INFO 文本）被当 CSS 解析。
- **CSS 注入**：PATH_INFO 里直接带 `{}*{...}*{}`，如 `/{}*{background-color: red}*{}/`——CSS 解析器对 HTML 噪音容错（原文：“css 的解析并没有像 html 那么严格”），只取其中的 `{}*{...}*{}` 规则，页面变红。
- **CSS → JS（IE behavior / HTC）**：`behavior: url(...)` 是 IE 的 HTC 行为绑定，可加载 scriptlet 文件并执行其中脚本。目标站同源的 `xss.png` 内容为：
  ```html
  <scriptlet>
      <implements type="behavior"/>
      <script>alert(1)</script>
  </scriptlet>
  ```
  用 `/{}*{behavior:url(http://target/xss16.php/xss.png)}*{}/` 访问时 IE 加载它并执行 `alert(1)`。
- **原文备注**：触发 CSS XSS 还可用 `expression()`；sct 文件必须在同源下。

## 触发条件

- 页面把 `PHP_SELF`（或其它来自 URL path 的文本）回显进 HTML，且用相对路径引用 CSS。
- 服务器对 `/入口.php/<PATH_INFO>` 仍执行该 PHP 并回显 path（PATH_INFO 生效）。
- 浏览器为 IE（支持 CSS `behavior:url` 的 HTC/scriptlet）。
- 目标源下存在内容为 `<scriptlet>...` 的可控/既有文件（原文为 xss.png）。

## 利用步骤

1. 确认 `/xss16.php/任意/` 仍返回同一页面，且页面文本里含该 path。
2. 访问 `http://target/xss16.php/{}*{background-color:red}*{}/` 看页面是否变红（CSS 注入成立）。
3. 用 `/{}*{behavior:url(http://target/xss16.php/xss.png)}*{}/` 拼进 PATH_INFO，并在同源准备 scriptlet 内容文件。
4. 在 IE 下访问该 URL，看是否弹 `alert(1)`。
5. 把 scriptlet 里的脚本换成外带 cookie 等实际载荷。

## PoC

```text
# 1) 验证 CSS 注入（页面变红）
http://target.example/xss16.php/{}*{background-color:red}*{}/

# 2) IE 下加载同源 HTC scriptlet 执行脚本
http://target.example/xss16.php/{}*{behavior:url(http://target.example/xss16.php/xss.png)}*{}/
```

同源 `xss.png`（scriptlet 内容）：

```html
<scriptlet>
  <implements type="behavior"/>
  <script>alert(1)</script>
</scriptlet>
```

## 变体与关联

- 变体：旧 IE 的 CSS `expression()` 亦可执行脚本；CSS 侧还可叠 `@import` 等。
- 相关：`[[web-generic-xss-rpo-relative-path-overwrite]]`（RPO 的正常 JS/CSS 上下文）、`[[web-generic-xss-rpo-encoded-slash-traversal-relative-script]]`、`[[web-generic-csrf-rpo-css-selector-side-channel]]`（RPO+CSS 属性选择器侧信道）。
- 边界：CSS 引用改成绝对路径时不成立；`X-Content-Type-Options: nosniff` 对 CSS 容错解析影响有限；现代浏览器不支持 `behavior`。

## 检测与防御

- 修复：`PHP_SELF` 是用户可控的（PATH_INFO），输出必须 HTML 编码；CSS 引用改绝对路径或加 `<base href="/">`；禁止 `/入口.php/任意` 路径。
- 响应加 `X-Content-Type-Options: nosniff`；不要在可写目录放可被当 HTC/scriptlet 解析的文件。
- 检测：访问日志出现 `/入口.php/{}*{...}*{}` 形式路径；`PHP_SELF` 回显中含 `{`。
