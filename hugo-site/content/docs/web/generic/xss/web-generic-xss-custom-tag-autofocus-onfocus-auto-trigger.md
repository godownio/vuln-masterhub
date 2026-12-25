---
id: web-generic-xss-custom-tag-autofocus-onfocus-auto-trigger
title: 自定义标签 onfocus XSS 的 autofocus 自动触发变体：Chrome 对任意可聚焦元素支持 autofocus，配合 tabindex/contenteditable/-webkit-user-modify 无需锚点与交互即触发
type: scenario
domain: web
path: web/generic/xss
technique: custom-tag-autofocus-onfocus-auto-trigger
tags:
- xss
- filter-bypass
- autofocus
- onfocus
- custom-tag
- contenteditable
- chromium
- dom
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1188
  verified_at: '2026-12-13T20:32:44+08:00'
  notes: 已对照原文与全部 4 张图核对：autofocus 对任意可聚焦元素生效的 Chromium issue 995679 引用、tabindex 取值、contenteditable 枚举属性、-webkit-user-modify read-write 说明与卡片一致，三类 payload 与原文逐字一致；与锚点版卡为不同触发条件，原子性成立。原文未标注浏览器版本区间，affected_versions 省略正确。
url: /docs/web/generic/xss/web-generic-xss-custom-tag-autofocus-onfocus-auto-trigger/
draft: false
kb_aliases:
- autofocus onfocus XSS
- autofocus 全标签 XSS
- 自创标签 autofocus
- contenteditable 自动聚焦
- -webkit-user-modify XSS
- 无交互 onfocus 触发
---

## 一句话结论

Chrome 中 `autofocus` 不限于表单控件，而是对所有元素生效（Chromium issue 995679 / 规范 PR）：把 `onfocus` 事件挂在自定义或任意标签上，再让该元素可聚焦（`tabindex`、`contenteditable`、`-webkit-user-modify:read-write`）并加上 `autofocus`，页面加载后浏览器自动聚焦该元素、触发 `onfocus`，无需用户点击也不需要 URL 锚点，即可在仅做标签/属性黑名单过滤的场景完成 XSS。

## 原理

- **autofocus 触发焦点**：`autofocus` 属性让元素在文档加载后自动获得焦点；元素获得焦点时浏览器派发 `focus` 事件，挂在元素上的 `onfocus` 事件处理器随之执行。
- **Chrome 对所有元素支持 autofocus**：历史上 `autofocus` 只对表单控件有意义；Chromium 的 issue 995679 记录其行为为“任何 HTML 元素只要可聚焦就应支持 autofocus”（规范 PR whatwg/html#4830），因此 `<iframe autofocus onfocus=...>`、`<a autofocus onfocus=...>` 甚至未知标签都能获得焦点。
- **可聚焦性可以由属性制造**：普通元素默认不可聚焦，但三种方式能让任意元素变得可聚焦：
  1. `tabindex`（任意值，正值可参与 tab 序）——元素变为可聚焦；
  2. `contenteditable`（可编辑元素天然可聚焦）；
  3. 样式 `-webkit-user-modify: read-write`（非标准但 Chrome 可用，使元素可编辑从而可聚焦）。
- **为什么能绕过过滤**：过滤器通常黑名单已知标签与常见事件属性，自定义标签名（如 `<xss>`）不在名单内；`autofocus` 与 `tabindex`/`contenteditable` 属于少见属性，容易漏杀。解析层与过滤层对标签/属性理解不一致，未被拉黑的组合即可自动执行。
- **与锚点法的区别**：`tabindex`+URL `#id` 触发需要受害者访问带锚点的 URL；`autofocus` 在页面加载时自动聚焦，存储型场景或无法控制 URL 片段的反射场景同样可用（多元素同时 autofocus 时按文档顺序聚焦第一个）。

## 触发条件

- 用户输入进入 HTML 上下文且仅经过标签/属性黑名单（未用白名单 sanitizer），自定义标签与事件属性可存活。
- 目标浏览器为 Chrome/Chromium 系（该 autofocus 全元素行为在 Chrome 生效；其它内核需实测）。
- 没有 CSP 禁止内联事件处理器（或 CSP 允许 `unsafe-inline`）。
- 过滤规则未删除 `autofocus`、`onfocus` 与可聚焦性属性；若 `onfocus` 被删可换其它聚焦/自动事件。

## 利用步骤

1. 确认注入点上下文与过滤规则：`<script>`、`<img onerror>`、`<svg onload>` 是否被拦截，`autofocus`/`tabindex` 是否存活。
2. 优先用自带可聚焦性的标签：`<iframe autofocus onfocus=alert(1)>`、`<a autofocus onfocus=alert(23) href=#>x</a>`。
3. 用自定义标签绕过标签黑名单，并补一个可聚焦性来源：`<xss tabindex=1 onfocus=alert(1) autofocus>`、`<xss onfocus=alert(23) autofocus contenteditable>` 或 `<xss style="-webkit-user-modify:read-write" onfocus=alert(1) autofocus>`。
4. 页面加载即自动弹出/执行；存储型场景把 payload 存入页面即可，反射型把 payload 放进回显参数即可，无需控制 URL 片段。
5. 若自定义标签名被过滤，换随机标签名或带连字符的 `<x-a>`；若 `onfocus` 被过滤，尝试其它可自动触发的组合（`onanimationstart` 配合动画、`onpointerover` 等，按浏览器实测）。

## PoC

```html
<!-- 已有标签 + autofocus -->
<iframe autofocus onfocus=alert(1)>
<a autofocus onfocus=alert(23) href=#>x</a>

<!-- 自定义标签：tabindex 使其可聚焦 -->
<xss tabindex=1 onfocus=alert(1) autofocus>

<!-- 自定义标签：contenteditable 使其可聚焦（枚举属性，建议显式 contenteditable="true"） -->
<xss onfocus=alert(23) autofocus contenteditable>

<!-- 自定义标签：-webkit-user-modify 使其可编辑/可聚焦 -->
<xss style="-webkit-user-modify:read-write" onfocus=alert(1) autofocus>
```

说明：原文给出上述 payload 与在线测试环境，未附执行截图；`autofocus` 全元素行为引用 Chromium issue 995679，浏览器版本相关，卡内标 confidence: medium，未在目标环境执行。

## 变体与关联

- 变体：`tabindex=0`/负值同样可使元素可聚焦，按过滤规则选择；`contenteditable` 是枚举属性，显式写 `"true"` 或空值语义更稳。
- 变体：把 `onfocus` 换成其它“聚焦后必然触发”或可自动触发的事件（`onanimationstart` + CSS 动画等）。
- 关联：[[web-generic-xss-custom-tag-tabindex-anchor-onfocus-bypass]]——同一“自定义标签 + onfocus”思想的锚点触发版本（`tabIndex` + URL `#id` 聚焦，需要控制 fragment）；本卡是 autofocus 自动聚焦变体，无需锚点，适合存储型/无法控制 URL 的场景。
- 关联：[[web-generic-xss-scriptless-execution-vectors]]——无 `<script>` 标签的事件处理器与伪协议载体总览。
- 边界：白名单 sanitizer（如 DOMPurify 默认策略）会剥离未知标签与事件属性；严格 CSP 禁止内联处理器时失效；非 Chrome 内核浏览器对 autofocus 全元素的支持需实测。

## 检测与防御

- 检测：请求/响应中出现 `autofocus` 与 `onfocus=` 同现，或自定义标签搭配 `tabindex`/`contenteditable`/`-webkit-user-modify` 与事件属性。
- 检测：存储内容中出现未知标签名 + 聚焦类属性组合；CSP 报告中出现内联事件处理器拦截事件。
- 防御：使用白名单 sanitizer（按标签/属性/协议白名单，未知标签直接剥离，`autofocus`、`tabindex`、`contenteditable`、`style` 等按需放行并校验）。
- 防御：部署严格 CSP（nonce/hash，禁止 `unsafe-inline`）；富文本输入做 HTML 净化并在服务端二次校验。
