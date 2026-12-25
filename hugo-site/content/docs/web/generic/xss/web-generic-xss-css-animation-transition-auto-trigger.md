---
id: web-generic-xss-css-animation-transition-auto-trigger
title: CSS 动画与 :target 过渡驱动的无交互 XSS：onanimationstart 与 ontransitionend/ontransitioncancel 自动触发
type: scenario
domain: web
path: web/generic/xss
technique: css-animation-transition-event-auto-trigger
tags:
- xss
- filter-bypass
- css-animation
- css-transition
- event-handler
- no-interaction
- waf-bypass
- chrome
- firefox
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1262
  verified_at: '2026-12-14T17:17:44+08:00'
  notes: 已对照原文与图01核对：onanimationstart（@keyframes + animation-name）、:target 过渡 ontransitionend（Chrome）、ontransitionrun/ontransitioncancel（Firefox，需改 hash）三条向量及 PoC 与原文一致；原文 transition transform 10s 缺冒号已按正确语法写作 transition:transform 10s；跨域改 fragment 触发与浏览器差异描述一致。未验证点：未在目标浏览器复测，浏览器支持差异照原文标注。
url: /docs/web/generic/xss/web-generic-xss-css-animation-transition-auto-trigger/
draft: false
kb_aliases:
- onanimationstart XSS
- CSS 动画 XSS
- :target 过渡 XSS
- ontransitionend XSS
- ontransitioncancel XSS
- 无交互事件触发 XSS
---

## 一句话结论

当注入点可写 HTML 但常用的自动事件（`onload`/`onerror`/`onfocus`+`autofocus`）被黑名单过滤时，可用 CSS 触发冷门事件：`<style>@keyframes x{}</style><b style="animation-name:x" onanimationstart="alert(1)">` 让任意标签在动画开始时自动执行；或用 `:target` 选择器 + `transition` 在 URL fragment 变化时触发 `ontransitionend`（Chrome）/`ontransitionrun`/`ontransitioncancel`（Firefox），全程无 `<script>`、无用户点击。

## 原理

- **动画开始事件**：元素通过 `animation-name` 引用一个 `@keyframes` 后即开始动画，浏览器派发 `animationstart` 事件；把 `onanimationstart` 挂在同一个（任意）标签上，动画开始即执行 JS。该事件不在多数 WAF/过滤器的常见事件黑名单中，也不需要用户交互。
- **`:target` + 过渡事件**：`:target` 匹配 id 等于 URL fragment 的元素。给元素设置 `transition`（如 `color`、`transform`）并在样式规则中用 `:target` 改变属性，当 fragment 命中时元素属性发生变化、触发过渡；过渡结束/取消时派发 `transitionend`/`transitioncancel`，挂在元素上的对应处理器随即执行。因为 `:target` 由 URL 控制，任何标签都能借此获得"自动事件"。
- **跨域也能改 hash**：同源策略阻止读取跨域 URL，但允许修改其 `location` 的 fragment；攻击者可用 iframe/新窗口把目标页面依次导航到 `page.html#`、`page.html#x`、`page.html#`，触发 `ontransitioncancel` 等事件。
- **浏览器差异**：原文实测 `ontransitionend` 在 Chrome 可用；Firefox 支持更多自动事件——`ontransitionrun` 在任意标签上可自动触发，`ontransitioncancel` 也可自动触发但需要再次修改 URL。
- **为什么成立**：过滤器按"常见标签/事件字符串"黑名单拦截，而 CSS 机制能在运行时制造事件；数据（CSS 属性）与行为（事件处理器）的边界被绕过。

## 触发条件

- 用户输入进入 HTML 上下文，尖括号/引号可逃逸或被保留（黑名单式过滤）；
- 过滤器未覆盖 `style`、`animation-name`、`@keyframes`、`:target`、`transition` 与 `onanimationstart`/`ontransition*` 事件；
- 无严格 CSP（允许内联样式与内联事件处理器）；
- 过渡法需要能控制/改变 URL fragment（反射型可直接带 `#x`；存储型可用 iframe/窗口改 hash 或诱导访问带 fragment 的链接）。

## 利用步骤

1. 确认注入点与过滤：`<script>`、`<img onerror>`、`<svg onload>`、`onfocus+autofocus` 是否被拦截，`style`/事件属性是否存活。
2. 动画法：注入 `<style>@keyframes x{}</style><b style="animation-name:x" onanimationstart="alert(1)"></b>`，页面渲染即弹窗。
3. 过渡法：注入 `<style>:target{color:red;}</style><x id=x style="transition:color 1s" ontransitionend=alert(1)>`，让页面以 `#x` 访问（如 `page.html#x`）。
4. 需要 `ontransitioncancel` 时，先访问 `page.html#`，再 `#x`，再 `#`（可用 iframe/新窗口修改跨域 location 的 hash）。
5. 实战把 `alert(1)` 换成窃取 cookie/token 的外带代码；若 `onanimationstart` 被过滤，尝试其它动画事件或过渡事件组合。

## PoC

```html
<!-- 动画开始自动触发 -->
<style>@keyframes x{}</style>
<b style="animation-name:x" onanimationstart="alert(1)"></b>

<!-- :target 过渡结束（Chrome），访问 page.html#x -->
<style>:target{color:red;}</style>
<x id=x style="transition:color 1s" ontransitionend=alert(1)>

<!-- :target 过渡取消（Firefox），依次访问 page.html# / #x / # -->
<style>:target{transform:rotate(180deg);}</style>
<x id=x style="transition:transform 10s" ontransitioncancel=alert(1)>
```

说明：payload 与触发顺序按原文整理；浏览器支持差异（Chrome/Firefox）已在原理中注明，未在目标环境复测。

## 变体与关联

- 变体：fragment 命中 id 时，`input`、`img usemap+area`、`iframe`、`embed`、`object` 等元素会直接触发 `focus`，无需 `autofocus`；再用另一个 `autofocus` 元素制造 `blur`，见 [[web-generic-xss-custom-tag-autofocus-onfocus-auto-trigger]] 与 [[web-generic-xss-custom-tag-tabindex-anchor-onfocus-bypass]]（自定义标签 + tabIndex + 锚点聚焦）。
- 变体：IE 的 `onactivate`/`onbeforeactivate`/`ondeactivate`/`onbeforedeactivate` 与 focus 事件类似，`ondeactivate` 需要两次修改 hash；属遗留浏览器变体。
- 变体：SVG 内的 SMIL 动画 `onbegin`（含 `<svg><discard onbegin=alert(1)>`）见 [[web-generic-xss-svg-animation-blacklist-bypass]]。
- 关联：[[web-generic-xss-scriptless-execution-vectors]]（无 script 标签的事件载体总览）、[[web-generic-xss-waf-cold-event-comma-operator-truncation]]（冷门事件 fuzz 方法）。
- 边界：白名单 sanitizer（剥离未知标签/style/事件属性）、严格 CSP（禁止内联样式与事件处理器）、过滤器覆盖 CSS 事件名时失效。

## 检测与防御

- 检测：响应中出现 `@keyframes`、`animation-name`、`:target`、`transition` 与 `onanimationstart`/`ontransitionend`/`ontransitionrun`/`ontransitioncancel` 同现；URL fragment 与页面 id 配合的可疑访问序列。
- 防御：使用标签/属性白名单 sanitizer（默认剥离 `style` 与未知事件属性，或对 CSS 做严格解析）；CSP 禁止 `unsafe-inline`（script 与 style）；对事件属性做完整白名单而非黑名单。
