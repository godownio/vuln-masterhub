---
id: web-php-magento-escapehtmlwithlinks-vsprintf-placeholder-xss
title: Magento escapeHtmlWithLinks 的 %1s 占位回填 XSS：escapeHtml 清理后 vsprintf 重新插入自带双引号的 <a href="...">，闭合外层属性造成存储型 XSS
type: scenario
domain: web
path: web/php
technique: magento-escapehtmlwithlinks-vsprintf-placeholder-attribute-breakout-xss
tags:
- php
- magento
- xss
- stored-xss
- vsprintf
- attribute-breakout
- escape-bypass
affected_versions: Magento 2.3 <= 2.3.1、2.2 <= 2.2.8、2.1 <= 2.1.17（启用 Authorize.Net 模块；修复 2.3.2 / 2.2.9 / 2.1.18）
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T11:08:20+08:00'
  notes: 已对照原文核对；escapeHtmlWithLinks 代码（vendor/magento/module-sales/Helper/Admin.php）、%1s 占位+escapeHtml+vsprintf 回填、原文四步表格与 PoC 字符串一致；affected_versions 与原文影响表完全一致（2.3<=2.3.1/2.2<=2.2.8/2.1<=2.1.17，修复 2.3.2/2.2.9/2.1.18，另需 Authorize.Net 模块才走该备注流程）；本篇无图片文件；dedup 除自身外全 new，理由成立；无 sources 字段、无 CTF/比赛名。
url: /docs/web/php/web-php-magento-escapehtmlwithlinks-vsprintf-placeholder-xss/
draft: false
kb_aliases:
- Magento 存储型 XSS
- escapeHtmlWithLinks 绕过
- Magento escapeHTML vsprintf
- Magento 取消订单备注 XSS
- '''%1s'' 占位符回填 XSS'
---

## 一句话结论

Magento 的 `escapeHtmlWithLinks()` 先把用户输入里的 `<a>` 标签解析成最小化安全链接存进 `$links`、原位置换成 `%1s` 占位符，再用 `escapeHtml()` 清理剩余文本（`%1s` 是安全字符原样保留），最后 `vsprintf($data, $links)` 把链接模板重新填回；填回的 `<a href="...">` 自带双引号，如果占位符原本位于某个属性值内部（如 `id=" <a ...>...</a> "`），回填后双引号闭合外层属性，可注入 `onmouseover`/`style` 等属性形成存储型 XSS——触发点在（Authorize.Net 处理的）订单取消备注，管理员查看即执行。

## 原理

- **escapeHtml 的局限**：`escapeHtml($data, $allowedTags = null)` 不传 `$allowedTags` 时移除/转义所有标签，本身无明显问题。
- **escapeHtmlWithLinks 的流程**（`vendor/magento/module-sales/Helper/Admin.php`）：
  1. 用正则把输入里的 `<a ...>text</a>` 逐个解析进 `$matches`；
  2. 对捕获的 `text` 用 `escapeHtml`、对 `href` 用 `filterUrl` + `htmlspecialchars(..., ENT_QUOTES)`，重建一个最小链接 `sprintf('<a href="%s">%s</a>', ...)` 存入 `$links[]`；
  3. 把 `$data` 里原 `<a>` 匹配段替换为占位符 `'%' . $i . '$s'`（即 `%1s`）；
  4. 对替换后的 `$data` 调 `escapeHtml($data, $allowedTags)` 清理其余内容——`%1s` 不含危险字符，被当安全文本保留；
  5. `return vsprintf($data, $links);` —— 把所有最小链接按占位符重新插回。
- **为什么破**：占位符位于被转义清洗的上下文里，而重新插回的字符串是 `$links[$i]` 的**原始 HTML 模板**（含双引号 `<a href="` / `">`）。如果攻击者让 `<a>` 出现在某个属性值的中间（如 `<i id=" <a href='...'>a link</a> ">`），原本会被转义的引号就不存在——它们由 vsprintf 回填的模板引入，闭合外层 `id="..."` 属性，后面跟随的文本成为新属性；清洗阶段 `%1s` 通过，最终模板的引号完成逃逸。
- 原文示例（四个步骤表格）：
  | 步骤 | 字符串 |
  |---|---|
  | 输入 | `<i id=" <a href='http://onmouseover=alert(/XSS/)'>a link</a> ">     a malicious link </i>` |
  | `<a>` 换 `%1s` | `<i id=" %1s ">     a malicious link </i>` |
  | escapeHtml | `<i id=" %1s ">     a malicious link </i>` |
  | vsprintf 回填 | `<i id=" <a href="http://onmouseover=alert(/XSS/)>">a link</a> "> ... </i>` |
- **利用面**：订单取消备注被 `escapeHtmlWithLinks()` 处理后回显给商家/管理员（经 Authorize.Net 模块的订单流程）；结合不可见的 `style` 属性，受害者移动鼠标即触发 JS（劫持管理员会话等）。
- **影响**：存储型 XSS 可使管理员会话被劫持，进一步串后台其他漏洞（如 WYSIWYG 图片控制的 phar 反序列化）拿 RCE；攻击者无需高超技巧或社工。

## 触发条件

- 受影响版本：Magento 2.3 ≤ 2.3.1、2.2 ≤ 2.2.8、2.1 ≤ 2.1.17（修复版本 2.3.2 / 2.2.9 / 2.1.18）；需启用 Authorize.Net 支付模块（走该模块的订单取消流程才会调用 escapeHtmlWithLinks）。
- 攻击者能向会被该函数处理的文本字段写入内容（订单取消备注）。
- 受害者（管理员/商家）查看该备注的页面。

## 利用步骤

1. 找可写入的备注字段（取消订单时的备注，经 Authorize.Net 处理）。
2. 构造包含 `<a>` 且把占位符包在属性里的输入（如上表 PoC），`escapeHtmlWithLinks` 处理后输出发生属性逃逸。
3. 用 `onmouseover` 等事件 + `style` 隐藏链接，等待管理员查看取消订单页面触发。
4. 触发后窃取会话/劫持管理员，再结合后台功能进行下一步（示例链：WYSIWYG 图片处理 phar 反序列化）。

## PoC

```html
<i id=" <a href='http://onmouseover=alert(/XSS/)'>a link</a> ">     a malicious link </i>
```

经 `escapeHtmlWithLinks()` 后（示意）：

```html
<i id=" <a href="http://onmouseover=alert(/XSS/)>">a link</a> ">     a malicious link </i>
```

（规范化的 href 经 htmlspecialchars 会转义 `"` 等——原文要点是回填的 `<a href="` 模板自带双引号闭合了外层 `id="` 属性，之后文本里的 onmouseover/style 成为 `<i>` 的属性。）

## 变体与关联

- 关联（同一组合链的下一环）：[[web-php-deserialization-magento-wysiwyg-directive-phar-getimagesize]]（管理员会话被劫持后，WYSIWYG 图片处理 ___directive 触发 phar 反序列化 RCE）。
- 同类「占位后回填」绕过：[[web-generic-xss-bbcode-nested-tag-quote-breakout-onload]]（BBCode 模板回填引号逃逸）。
- 边界：escapeHtmlWithLinks 若改为对回填结果再转义、或不用 vsprintf 拼 HTML 即失效；需触发流路（Authorize.Net 取消订单备注）走该 helper。

## 检测与防御

- 升级到 2.3.2 / 2.2.9 / 2.1.18；确认 escapeHtmlWithLinks 已修。
- 修复思路：占位与回填时保证每个片段都在正确上下文中编码（属性值内不做 HTML 片段拼接）；统一用 DOM/sanitizer 构造输出，而不是 vsprintf 插回 HTML。
- 检测：备注类字段中出现 `<a` 且外层嵌在属性值中的结构；后台输出中 `<a href="` 夹在另一标签属性中的异常。
