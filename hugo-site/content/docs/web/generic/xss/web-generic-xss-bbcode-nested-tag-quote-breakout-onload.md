---
id: web-generic-xss-bbcode-nested-tag-quote-breakout-onload
title: 富文本 BBCode 嵌套标签属性逃逸 XSS：用户双引号被转义时用 [video][url=onload=alert(1);//]xixi[/url][/video]，借内层标签模板自带未转义引号闭合外层属性并注入 onload
type: scenario
domain: web
path: web/generic/xss
technique: bbcode-nested-tag-template-quote-breakout-xss
tags:
- xss
- stored-xss
- bbcode
- nested-tag
- attribute-breakout
- quote-breakout
- onload
- regex-replace
- rich-text
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T10:49:13+08:00'
  notes: 已对照原文核对；原文模板与 payload、图 02/03 DOM 一致（<iframe url="<a href=" onload=alert(1);//">），图 03 可见 onload 属性成为 iframe 属性；dedup 最高候选为自身，短标签 [img|URL|alt] 卡为不同触发点判 new 成立；非组件类无版本字段。
url: /docs/web/generic/xss/web-generic-xss-bbcode-nested-tag-quote-breakout-onload/
draft: false
kb_aliases:
- BBCode 嵌套标签 XSS
- 富文本嵌套标签属性逃逸
- '[video][url=...] XSS'
- 标签模板引号逃逸
- 双引号被转义时嵌套标签绕过
- onload 属性注入
---

## 一句话结论

富文本编辑器把 BBCode 按「正则替换成 HTML 标签模板」渲染时（如 `[video]`→`<iframe url="\1"></iframe>`、`[url=...]`→`<a href="\1">\2</a>`），即使对用户输入的双引号做了转义，只要输入里能**嵌套标签**：外层 `[video]` 先把内层 `[url=...]` 原文塞进 `url="..."` 属性值，随后内层 `[url=...]` 又被替换成带未转义双引号的 `<a href="` 模板，这个引号会闭合并逃逸出外层 `iframe` 的 `url` 属性，`onload=alert(1);//` 成为 `iframe` 的事件属性从而执行 JS，末尾 `//` 注释掉剩余模板带出的引号。

## 原理

- 典型的 BBCode 渲染代码：
  ```php
  $video_tag = '<iframe url="\1"></iframe>';
  $url_tag = '<a href="\1">\2</a>';
  $content = preg_replace("/\[video\](.*?)\[\/video\]/", $video_tag, $content);
  $content = preg_replace("/\[url=(.*?)\](.*?)\[\/url\]/", $url_tag, $content);
  echo $content;
  ```
  正常输入 `[video]https://youku.com[/video][url=https://baidu.com]百度[/url]` 输出 `<iframe url="https://youku.com"></iframe><a href="https://baidu.com">百度</a>`，浏览器 DOM 正常。
- **两条替换的串联顺序是关键**：`[video]` 先替换。若其捕获内容里含 `[url=...]...[/url]`，正则 `(.*?)` 会把整段 BBCode 原样放进 `url="..."` 的属性值；随后 `[url=...]` 的替换再作用于整段输出，把这段 BBCode 换成 `<a href="...">`。
- **模板自带未转义引号**：用户输入里的引号即使被转义/过滤，内层 `[url=onload=alert(1);//]xixi[/url]` 展开得到的模板字符串 `<a href="onload=alert(1);//">xixi</a>` 中的双引号来自渲染器自己的模板，最终落在 iframe 属性值内部，直接闭合 `url="`。
- 结果（原文 DOM 实测）：`<iframe url="<a href=" onload=alert(1);//">xixi</a>"></iframe>`——`url` 属性值变成 `<a href=`，`onload=alert(1);//"` 成为新的属性；`//` 把属性值尾部由剩余模板带出的引号注释掉，`onload` 触发执行 `alert(1)`。
- 因此「引号被转义」不等于安全：只要替换后的 HTML 是由多层模板拼出来的，嵌套结构能让后一层模板的语法字符穿透前一层的属性上下文。

## 触发条件

- 富文本/论坛/评论使用 BBCode 或 UBB 风格的正则替换渲染，替换模板把捕获内容直接拼进 HTML 属性（`<iframe url="\1">`、`<a href="\1">` 等），无 HTML 属性转义。
- 过滤/转义只针对用户输入中的引号等字符，而不是在最终 HTML 上下文做编码。
- 存在可嵌套的两条以上标签替换规则（外层标签的捕获能包住内层标签）；替换顺序外层先于内层。
- 内容可持久化并在他人页面渲染（存储型）或直接反射。

## 利用步骤

1. 确认渲染规则：提交 `[video]https://youku.com[/video]`、`[url=https://baidu.com]百度[/url]`，观察被替换成什么 HTML 模板（是否把参数原样放进属性）。
2. 直接放引号（如 `[video]x" onload=alert(1)[/video]`）若被转义/过滤失败，改为嵌套结构。
3. 构造 `[video][url=onload=alert(1);//]xixi[/url][/video]`：
   - 第一步 `[video]` 替换：`<iframe url="[url=onload=alert(1);//]xixi[/url]"></iframe>`；
   - 第二步 `[url=]` 替换：`<iframe url="<a href="onload=alert(1);//">xixi</a>"></iframe>`；
   - 浏览器解析：`url="<a href="` 闭合，`onload=alert(1);//` 成为 iframe 属性，`//` 注释剩余引号 → 弹窗。
4. 替换 `alert(1)` 为窃取 Cookie/加载外部脚本等载荷，等待受害者（含管理员）浏览触发。

## PoC

后端的 BBCode 渲染片段：

```php
<?php
$video_tag = '<iframe url="\1"></iframe>';
$url_tag = '<a href="\1">\2</a>';
$content = "[video]https://youku.com[/video][url=https://baidu.com]百度[/url]";
$content = preg_replace("/\[video\](.*?)\[\/video\]/", $video_tag, $content);
$content = preg_replace("/\[url=(.*?)\](.*?)\[\/url\]/", $url_tag, $content);
echo $content;
```

绕过载荷：

```text
[video][url=onload=alert(1);//]xixi[/url][/video]
```

渲染结果（浏览器解析后的 DOM）：

```html
<iframe url="<a href=" onload=alert(1);//">xixi</a>"></iframe>
```

## 变体与关联

- 变体：外层标签换成任何把参数拼进属性/JS 上下文的 BBCode（`[media]`、`[flash]`、`[img]`、`<embed src>` 等），内层换成任何模板自带引号/尖括号的标签即可；替换顺序决定哪层在外。
- 变体：若单层 `[url=...]` 的 href 上下文未过滤，也可直接在 href 里注入 `" onmouseover=...` 或 `javascript:`。
- 关联：[[web-generic-xss-img-shorttag-url-attribute-injection]]（短标签 `[img|URL|alt]` URL 位属性逃逸，过滤只拦 `<` 不拦引号）；[[web-generic-xss-blacklist-attr-breakout-onmouseover-dom-exfil]]（引号闭合属性注入事件处理器的一般形态）。
- 审计提示：审查所有「正则替换把捕获组拼进 HTML 属性」的 BBCode/UBB/短标签渲染，不仅要看对输入引号的转义，还要看多层替换是否能让模板语法字符互相穿透。

## 检测与防御

- 修复：不要用字符串替换拼 HTML。先把 BBCode 解析成结构，再对每个属性值做 `htmlspecialchars($v, ENT_QUOTES)` 等上下文编码后输出；属性值始终加引号并编码。
- 过滤：在最终 HTML 输出层做 sanitizer（按上下文白名单），而非只对输入引号做转义/黑名单。
- 运行时：部署 CSP 禁止内联事件处理器（`script-src` 无 `unsafe-inline`），降低 onload/onmouseover 类注入的利用价值。
- 检测：评论/富文本内容中出现嵌套标签组合（如 `[video]...[url=...]...[/url]...[/video]`）、`onload=`、`onerror=`、`//` 结尾等模式；对渲染模板中未编码的 `"` 做代码审计。
