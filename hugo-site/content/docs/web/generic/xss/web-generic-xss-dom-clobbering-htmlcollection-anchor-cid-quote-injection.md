---
id: web-generic-xss-dom-clobbering-htmlcollection-anchor-cid-quote-injection
title: 'DOM Clobbering 同名 id 构造 HTMLCollection 篡改 a.b 引用：锚 href 经 cid: 保留双引号注入 innerHTML 触发 XSS'
type: scenario
domain: web
path: web/generic/xss
technique: dom-clobbering-htmlcollection-anchor-href
tags:
- web
- xss
- dom-clobbering
- htmlcollection
- named-property
- innerhtml
- cid-protocol
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1211
  verified_at: '2026-12-14T03:42:30+08:00'
  notes: '已对照原文全文核对：同名 id HTMLCollection 二层引用、锚 href 字符串化、cid: 保留双引号注入 innerHTML 均与原文及 PoC 一致；原文为通用技术详解，无版本信息。'
url: /docs/web/generic/xss/web-generic-xss-dom-clobbering-htmlcollection-anchor-cid-quote-injection/
draft: false
kb_aliases:
- 同名 id HTMLCollection
- DOM Clobbering 二层引用
- a.b 引用劫持
- 锚标签 href 注入
- cid 协议保留双引号
- DOM Clobbering innerHTML 注入
---

## 一句话结论

当页面脚本把 `a.b` 形式的二层全局引用（如 `name1.name2`）拼进 HTML 字符串再经 `innerHTML` 渲染时，攻击者注入两个相同 `id` 的标签（第二个是带 `name` 的锚标签），即可让该引用解析到攻击者控制的锚元素，并在字符串拼接时取到其 `href`；配合不会对双引号做 URL 编码的 `cid:` 协议，把 `" onerror=alert(1)//` 原样带出 `src` 属性边界，闭合属性后触发 XSS。

## 原理

- 文档中多个元素使用相同 `id` 时，浏览器把它们聚合成 HTMLCollection，以该 `id` 为名的全局访问得到这个集合；集合既可用数字索引（`idValue[1]`）也可用成员的 `name` 值（`idValue.name2`）取到对应元素。
- 取到的是锚元素本身，但 HTMLAnchorElement 的 `toString()` 返回其 `href`。因此当脚本做字符串拼接（`'...' + name1.name2 + '...'`）或 `alert()` 时，锚元素被字符串化为 `href` 的值——这正是二层引用被篡改后能携带任意字符串的原因。
- 若目标脚本把该值不加转义地拼进 HTML 属性（如 `'<img src="' + name1.name2 + '">'`），值中的双引号会闭合 `src` 属性。浏览器对 `http:` 等常见协议 URL 会把 `"` 编码成 `%22`，无法闭合；`cid:` 协议不做这种编码，双引号原样保留，因而能注入 `onerror=alert(1)`。
- 前提是目标脚本使用的 `name1` 是未声明全局（命名属性只在名字没有自有属性时生效；`let`/`const`/`var` 声明会遮住注入元素），且 `a.b` 的结果确实进入 innerHTML/字符串拼接 sink。

## 触发条件

- 存在 HTML 注入点，允许 `id`、`name`、`href` 属性（只拦 `<script>` 和事件属性的过滤器、或放行 `a` 的 id/name 的净化配置下均成立）。
- 页面脚本读取未声明的二层全局引用 `X.Y`，并把结果拼进 HTML 字符串（innerHTML、document.write、jQuery html 等）。
- 注入元素在目标脚本执行前进入 DOM。

## 利用步骤

1. 审计脚本，找形如 `name1.name2`、`obj.prop` 的未声明全局二层引用，确认其结果进入 HTML 拼接 sink。
2. 注入两个同 `id` 元素：第一个任意（占位形成集合），第二个用 `<a>`，`name` 设为目标引用的第二段，`href` 设为 payload。
3. `href` 以 `cid:` 开头，使双引号不被 URL 编码，例如 `cid:"onerror=alert(1)//`。
4. 脚本执行后拼接出 `<img src="cid:"onerror=alert(1)//">`：`src` 为非法协议触发 `onerror`，尾部 `//` 注释掉残余引号。

## PoC

页面脚本（模拟应用把二层引用拼进 HTML）：

```javascript
let outdiv = document.createElement("div");
let image = '<img src="' + (name1.name2 ? name1.name2 : "http://www.baidu.com") + '">';
outdiv.innerHTML = image;
document.body.appendChild(outdiv);
```

攻击者注入：

```html
<a id=name1></a><a href='cid:"onerror=alert(1)//' id=name1 name=name2>
```

验证（控制台）：

```javascript
alert(name1);       // [object HTMLCollection]
alert(name1.name2); // cid:"onerror=alert(1)//（锚元素字符串化为 href）
```

## 变体与关联

- 集合取值变体：`idValue[1]` 数字索引同样能取到第二个锚元素；`name` 值需与目标引用第二段一致。
- 属性型二层引用：不用锚时，`idValue.attributeName` 也能读到元素已定义的属性值（如 `<div id=idValue align=clobbering>` 使 `idValue.align === "clobbering"`），但只能命中 HTML 规范定义的属性名，不能自定义。
- 表单型集合：表单与其控件、表单与图像标签天然形成集合，`idValue1.idValue2.value` 可读到 input 的 `value`，不要求 id 相同。
- 关联：[[web-generic-xss-dom-clobbering-window-name-collision]]（单层命名属性覆盖基础）；[[web-generic-xss-dom-clobbering-iframe-srcdoc-nested-deep-reference]]（三层以上引用构造）；[[web-generic-xss-dom-clobbering-element-attributes-sanitizer-bypass]]（同一篇文章的另一处 sanitizer 绕过）。

## 检测与防御

- 检测：HTML 中出现重复 `id` 或 `id`+`name` 组合；全局变量在运行期变成 HTMLCollection/HTMLAnchorElement；拼接 HTML 前对引用值做类型断言。
- 防御：变量一律 `const`/`let` 声明并放模块作用域，禁止隐式全局；拼接 HTML 前做 `typeof === 'string'` 类型检查与 HTML 转义；用 `textContent`/`setAttribute` 替代字符串拼接 innerHTML；HTML 净化时禁止 `id`/`name` 属性；启用 CSP 与 Trusted Types 降低执行影响。
