---
id: web-generic-xss-dom-clobbering-self-location-frame-buster-ie8
title: 'DOM Clobbering 劫持 frame-buster 的 self.location：注入 <form ... name=self location=''javascript:alert(...)''> 让 location=self.location 赋值成 javascript: URI 执行（IE8 文档模式）'
type: scenario
domain: web
path: web/generic/xss
technique: dom-clobbering-self-location-frame-buster-javascript-uri-xss
tags:
- xss
- dom-clobbering
- ie
- frame-buster
- self-location
- javascript-uri
- form
- attribute-injection
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1510
  verified_at: '2026-12-22T07:00:14+08:00'
  notes: 已对照原文核对：frame-buster 代码（regex on([a-zA-Z])+、style 替换、htmlspecialchars、self.location 赋值）与 DOM Clobbering payload、父页 x-ua-compatible IE=8 均与原文一致；9 张外链图未本地化，卡片不依赖图内细节
url: /docs/web/generic/xss/web-generic-xss-dom-clobbering-self-location-frame-buster-ie8/
draft: false
kb_aliases:
- DOM Clobbering self.location
- Frame Buster 绕过 XSS
- self.location 劫持
- form name=self location
- 'javascript: URI 赋值 location'
- IE8 DOM clobbering
---

## 一句话结论

页面里有 frame-buster 逻辑 `if(top!=self){ location=self.location }`，注入点 `page` 参数又进入 `<form action='xss15.php?page=<htmlspecialchars($page)>'>` 的单引号属性（过滤只挡 `on*` 与 `style`）时：在 iframe 里加载目标，payload `page=1'name=self location='javascript:alert(document.domain)` 把注入变成 `<form action='xss15.php?page=1' name=self location='javascript:...'>`；IE8 的 DOM Clobbering 下，表单的 `name=self` 与 `location` 属性让 `self.location` 变成攻击者的 `javascript:` 串，frame-buster 的 `location=self.location` 就成为跳到 javascript: URI → 在 iframe 的目标源执行 JS（父页 `<meta http-equiv=x-ua-compatible content=IE=8>` 让 iframe 继承 IE8 文档模式）。

## 原理

- **防护代码**：
  ```php
  $page = strtolower($_GET["page"]);
  $regex = "/on([a-zA-Z])+/i";
  $page = str_replace("style", "_", $page);
  // 命中 $regex 则 "XSS Detected!"，否则 htmlspecialchars($page) 后输出
  <form action='xss15.php?page=<?php echo htmlspecialchars($page); ?>'></form>
  <script> if(top!=self){ location=self.location } </script>
  ```
  这是用 JS frame-busting 防被 iframe 嵌入（被嵌时跳回顶层）。
- **注入**：`htmlspecialchars` 默认不转义单引号 + 属性用单引号 → `page=1'name=self location='javascript:alert(document.domain)` 闭合 `action` 属性，再在 `<form>` 上追加 `name=self` 与 `location=javascript:...` 两个属性（不是 `on*` 属性，过滤 `on([a-zA-Z])+` 不命中；也不含 `style`）。
- **DOM Clobbering**：在 IE8（文档模式）里，带 `name` 的表单元素会成为 window 的命名属性（`name=self` 盖住 `window.self`）；表单上的 `location` 属性又可通过元素属性访问读成 `self.location`。于是 `self.location` 被“污染”为字符串 `javascript:alert(document.domain)`。
- **执行**：iframe 内 `top!=self` 为真（`self` 此时指向 form 元素，且不等于 top），进入 `location=self.location`：把 `javascript:` 字符串赋给 `location`，触发 javascript: 伪协议导航 → 在 iframe 的当前源（目标站源）执行 JS。
- **兼容模式**：新 IE 默认文档模式下该老行为不生效；父页加 `<meta http-equiv=x-ua-compatible content=IE=8>`（原文前文技巧：iframe 内页面继承父窗口兼容模式，跨域也成立）。

## 触发条件

- 页面有基于 `self.location`/`top!=self` 的 frame-busting 代码，或其它读取 `self.location` 的逻辑。
- 注入点能进入 `<form>` 的属性位置（单引号属性闭合，且过滤不拦 `name=`/`location=`/不含 `on*`）。
- 浏览器/文档模式为 IE8（或由父页 `x-ua-compatible` 指定）。
- 页面被嵌入 iframe（`top!=self` 成立）以触发 frame-buster 分支。

## 利用步骤

1. 找 frame-buster 脚本（关键字 `top!=self`、`self.location`），并用 `'` 试注入点能否闭合属性。
2. 构造 `page=1'name=self location='javascript:alert(document.domain)`（URL 编码）。
3. 攻击者页加 `<meta http-equiv=x-ua-compatible content=IE=8>`，用 `<iframe src="http://target/xss15.php?page=...">` 加载目标（`top!=self` 成立、iframe 继承 IE8 模式）。
4. 观察 `javascript:` URI 执行弹窗；替换为读 frame 内 cookie 或在目标源发请求。

## PoC

```html
<!-- attacker.html -->
<meta http-equiv=x-ua-compatible content=IE=8>
<iframe src="http://target.example/xss15.php?page=1%27name=self%20location=%27javascript%3Aalert(document.domain)"></iframe>
```

注入后目标页 HTML（示意）：

```html
<form action='xss15.php?page=1'name=self location='javascript:alert(document.domain)'></form>
<script>if(top!=self){ location=self.location }</script>
```

## 变体与关联

- 变体：frame-buster 写成 `top.location = self.location` 等形式时同样把 `self.location` 变成可控 javascript: URI；没有 frame-buster 也可找其他用 `self.location` 的脚本。
- 相关：`[[web-generic-clickjacking-js-frame-busting-bypass-methods]]`（点击劫持下绕过 frame-busting 的其他方法）；`[[web-generic-xss-dom-clobbering-window-name-collision]]` 及同族 DOM Clobbering 卡；`[[web-generic-xss-tag-regex-letter-filter-bypass-ie-contenteditable-onresize]]`（同用父页 x-ua-compatible 让 iframe 继承旧文档模式）。
- 边界：现代浏览器不允许 `name`/属性覆盖内建 `self`；`htmlspecialchars(ENT_QUOTES)` 后无法闭合；过滤 `javascript:` 或 `=` 则不成立。

## 检测与防御

- 修复：输出用 `htmlspecialchars(ENT_QUOTES)`；不要让用户输入进入表单属性名；frame-busting 用 `X-Frame-Options: DENY` / CSP `frame-ancestors` 等浏览器层机制而不是 JS。
- 不要依赖 `self.location` 这类内建属性读取。
- 检测：参数含 `name=self`、`location=`、`javascript:`；父页声明 `x-ua-compatible IE=8` 并嵌跨站 iframe。
