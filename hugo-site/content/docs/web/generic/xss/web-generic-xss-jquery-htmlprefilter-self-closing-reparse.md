---
id: web-generic-xss-jquery-htmlprefilter-self-closing-reparse
title: jQuery html()/htmlPrefilter 自闭合标签重解析 XSS（CVE-2020-11022/11023）：style/option 嵌套载荷经改写后逃逸出 rawtext 执行
type: scenario
domain: web
path: web/generic/xss
technique: jquery-htmlprefilter-self-closing-tag-reparse-xss
tags:
- xss
- dom-xss
- jquery
- htmlprefilter
- mxss
- reparse
- cve-2020-11022
- cve-2020-11023
cve:
- CVE-2020-11022
- CVE-2020-11023
severity: medium
confidence: medium
affected_versions: jQuery 1.2 - 3.5.0（原文标注）
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1053
  verified_at: '2026-12-10T21:36:31+08:00'
  notes: 已对照原文全文及13张图片核对：三个PoC载荷、jQuery 1.6.1测试页弹alert(2)、仅jQuery 3.x生效标注、CVE-2020-11022/11023与影响版本1.2-3.5.0均与原文一致；htmlPrefilter机制为原文未展开的准确背景补充，卡已标注confidence=medium及未真实应用复现边界
url: /docs/web/generic/xss/web-generic-xss-jquery-htmlprefilter-self-closing-reparse/
draft: false
kb_aliases:
- jQuery html XSS
- htmlPrefilter 重解析
- CVE-2020-11022
- CVE-2020-11023
- jQuery 3.5.0 XSS
- style/option 自闭合载荷
---

## 一句话结论

jQuery 1.2–3.5.0 的 `html()`/`append()` 等 DOM 操作在写入前会经 `htmlPrefilter` 用正则把 `<tag />` 形式自闭合标签改写成 `<tag></tag>`；`<style><style /><img src=x onerror=...>`、`<option><style></option></select><img ...>` 这类载荷被改写后，外层 `style` 被提前闭合，原本处于 rawtext 中惰性的 `<img onerror>` 在二次解析时成为真实元素并执行脚本——因此「能通过过滤/消毒」的 HTML 交给 `html()` 仍可能 XSS。

## 原理

- **htmlPrefilter 的改写**：jQuery 的 `.html()`、`.append()`、`.before()` 等插入 HTML 字符串的方法，在赋值 `innerHTML` 前先调用 `htmlPrefilter`，用正则把非 void 元素的自闭合写法 `<tag />` 扩展成 `<tag></tag>`（历史兼容目的）。CVE-2020-11022/11023 即该改写与浏览器解析器共同作用导致的重解析问题，影响 jQuery 1.2–3.5.0。
- **rawtext 惰性对照**：浏览器把 `<style>` 内容按 rawtext 解析，内部标签不产生元素。载荷 `<style><style /><img src=x onerror=alert(2)>` 若直接 `innerHTML` 赋值，`<style />` 只是 style 文本的一部分，`<img>` 仍处于 style 内部，onerror 不触发；而经 jQuery `html()` 插入时，`htmlPrefilter` 先把它改写成 `<style><style></style><img src=x onerror=alert(2)>`，注入的 `</style>` 关闭了外层 style，`<img>` 逃逸成真实元素，onerror 执行。
- **同类重解析向量**：`<img alt="<x" title="/><img src=x onerror=alert("1st")>">`（属性引号内伪造标签，原文标注仅 jQuery 3.x 受影响）与 `<option><style></option></select><img src=x onerror=alert("1st")></style>`（option/style 的选择器与 rawtext 上下文切换），均依赖改写后 HTML 串在浏览器中按与「直接 innerHTML」不同的树结构解析。
- **为什么是独立风险点**：`html(untrusted)` 本身即 DOM XSS，但该 CVE 的特殊性在于——应用侧按标签/属性做的过滤或消毒如果放行了 style/option 这类组合，jQuery 的预处理会替攻击者「修复」标签闭合，把看似惰性的载荷变成可执行；只按「直接 innerHTML 的解析结果」评估安全性会误判。
- **边界**：原文仅在本地 jQuery 1.6.1 测试页对比「Assign to innerHTML（不弹）」与「Append via html()（弹 alert 2）」验证 PoC1，未在真实应用或消毒器链路上复现；严格 CSP 可阻止内联事件处理器。

## 触发条件

- 页面加载受影响版本 jQuery（1.2–3.5.0，`$.fn.jquery` 或静态文件版本可确认），且存在把用户可控或可注入 HTML 交给 `.html()`/`.append()` 等方法的 sink。
- 输入侧的过滤/消毒放行 `style`、`option`、`select` 等标签及其嵌套组合（或根本未过滤，直接把 HTML 传给 `html()`）。
- 无严格 CSP（未禁止内联事件处理器）或页面存在可执行的 `onerror` 等事件路径。

## 利用步骤

1. 确认 jQuery 版本：控制台 `$.fn.jquery` 或查看引入的 jquery 静态文件，落在 1.2–3.5.0 区间。
2. 定位 sink：搜索 `$().html(`、`.append(`、`.before(` 等，确认参数是否用户可控（URL 参数、存储内容、第三方数据）。
3. 用对照载荷验证重解析：向 sink 传入 `<style><style /><img src=x onerror=alert(2)>`，观察是否弹窗（直接 innerHTML 赋同样串不弹，可作负向对照）。
4. jQuery 3.x 目标再试 `<img alt="<x" title="/><img src=x onerror=alert("1st")>">`。
5. 验证危害：替换为读取非 HttpOnly Cookie/以当前身份发起请求的脚本（授权环境内），并清理测试数据。

## PoC

```html
<!-- PoC1：jQuery 1.x 验证生效；直接 innerHTML 不弹，经 html()/append() 弹 alert(2) -->
<style><style /><img src=x onerror=alert(2)>

<!-- PoC2：原文标注仅 jQuery 3.x 受影响 -->
<img alt="<x" title="/><img src=x onerror=alert("1st")>">

<!-- PoC3：option/style 嵌套重解析 -->
<option><style></option></select><img src=x onerror=alert("1st")></style>
```

```js
// 触发点（受影响版本上执行）
$("#content").html(userInput);
```

## 变体与关联

- 与 mXSS/消毒器绕过的关联：DOMPurify 的 MathML 命名空间混淆（[[web-generic-xss-dompurify-mathml-mglyph-namespace-confusion-mxss]]）、style 解析器混淆（[[web-generic-xss-dompurify-mathml-style-parser-confusion-mxss]]）、sanitize-html 重解析（[[web-generic-xss-sanitize-html-prototype-pollution-innertext-mxss]]）——同为「按一次解析结果判断安全、浏览器二次解析时结构改变」。
- 与 jQuery sink 类卡片：hash 路由参数进入 jQuery html sink（[[web-generic-xss-hash-route-param-jquery-html-sink]]）、动态方法名 text/html 重解析（[[web-generic-xss-jquery-dynamic-method-name-text-html-reparse]]）——sink 定位思路可复用，但本卡核心是 htmlPrefilter 改写造成的解析差异。
- 解析器差异同类：BeautifulSoup 检测绕过（[[web-generic-xss-beautifulsoup-findall-parser-differential-bypass]]）。
- 变体：其他自闭合/畸形标签（`<textarea>`、`<title>`、`<xmp>` 等 rawtext/RCDATA 上下文）与属性引号伪造的组合；若过滤只拦 `script`，img/onerror 事件向量仍可用。
- 边界：升级到 jQuery ≥3.5.1 后 htmlPrefilter 已修复；若输入侧完全不经过过滤、直接进入 html()，则不需要本 CVE，普通 XSS 载荷即可。

## 检测与防御

- **检测**：请求/存储内容中出现 `<style><style`、`<option><style`、`</select>`、`<img alt="<`、`title="/>` 等重解析特征组合；前端报错/日志中出现经 html() 渲染的畸形 HTML；同一输入在服务端消毒结果与浏览器最终 DOM 不一致（可用无头浏览器比对）。
- **修复**：升级 jQuery 至 3.5.1+；避免把不可信 HTML 交给 `.html()`/`.append()`，优先 `.text()`；必须渲染富文本时使用维护中的消毒器（DOMPurify 等）并保持更新，且以「浏览器最终解析结果」而非输入串做校验。
- **加固**：严格 CSP 禁止内联事件处理器与 `unsafe-inline`；Cookie 加 HttpOnly；对富文本输出做二次服务端清洗与白名单标签集（禁用 style/option 等易重解析组合）。
