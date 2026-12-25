---
id: web-generic-xss-dom-clobbering-iframe-srcdoc-import-delay-no-timeout
title: DOM Clobbering iframe srcdoc 深层引用免 setTimeout：style @import 外部样式表延迟让 iframe 先渲染
type: scenario
domain: web
path: web/generic/xss
technique: dom-clobbering-iframe-render-timing-import-delay
tags:
- web
- xss
- dom-clobbering
- iframe
- srcdoc
- css-import
- timing
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1211
  verified_at: '2026-12-14T03:44:06+08:00'
  notes: 已对照原文全文核对：iframe srcdoc 嵌套加 style @import 外部样式表阻塞脚本执行、免 setTimeout 读取 a.b.c.d 与原文 PoC 一致；与既有 iframe srcdoc 构造原语卡差异为时序技巧，独立保留成立。
url: /docs/web/generic/xss/web-generic-xss-dom-clobbering-iframe-srcdoc-import-delay-no-timeout/
draft: false
kb_aliases:
- '@import 延迟 iframe 渲染'
- 免 setTimeout DOM Clobbering
- 样式表阻塞脚本制造时序
- iframe srcdoc 四层 clobber
- a.b.c.d 即时解析
---

## 一句话结论

用 iframe + srcdoc 构造三层以上深层引用时，iframe 文档是异步渲染的，紧跟其后的脚本往往来不及看到就绪的 contentWindow 链（通常要 `setTimeout` 延时）；在 iframe 之后插入 `<style>@import '//外部地址';</style>`，外部样式表加载会阻塞后续内联脚本执行，等于一次不依赖 setTimeout 的同步延迟，脚本执行时 `a.b.c.d` 已可正常解析到注入的锚值。

## 原理

- `<iframe name=a>` 使全局 `a` 指向其 contentWindow，srcdoc 内再嵌套 `<iframe name=b>` 可拼出 `a.b` 链；但 srcdoc 文档的解析/渲染是异步的，脚本若在 iframe 元素插入后立即执行，内层命名属性可能尚未建立，读取得到 undefined。
- 浏览器在解析到内联脚本时，如果文档前面还有未加载完成的外部样式表（`<link rel=stylesheet>` 或 `<style>` 里的 `@import`），会先等待样式表加载/解析完成再执行脚本——这是渲染阻塞语义带来的副作用。
- `@import '//portswigger.net';` 指向一个真实外部样式表，跨域加载耗时足够让前面的 srcdoc iframe 完成渲染，于是后续脚本无需 setTimeout 即可读到 `a.b.c.d`。
- 末层仍用锚承载值：`<a id=c name=d href=cid:Clobbered>test</a><a id=c>` 形成同名 id 集合，`a.b.c` 是集合，`a.b.c.d` 经命名访问取到带 href 的锚，字符串化为 `cid:Clobbered`；`cid:` 非特殊协议保证值不被编码。

## 触发条件

- HTML 注入点允许 `iframe`（`name`、`srcdoc`）、`style`（`@import`）与内联脚本按原顺序执行；目标页面允许外部样式表请求。
- 目标脚本紧跟注入点同步执行、且没有自己的异步等待；clobbered 值需在脚本执行时已就绪。
- 需要深层引用（三层以上）且单靠元素集合无法构造，必须用 iframe 嵌套。

## 利用步骤

1. 按目标引用深度布置 `<iframe name=... srcdoc="...">` 嵌套，末层放同名 id 锚集合与 `href` payload。
2. 紧跟 iframe 后插入 `<style>@import '//attacker.example/x.css';</style>`（或任意可访问的外部样式表地址）。
3. 再放读取 `a.b.c.d` 的脚本（注入内容或目标页面原有脚本），样式表加载阻塞使 iframe 完成渲染。
4. 验证脚本执行时取值已解析为 payload；若目标页面自身脚本更靠后，可省去内联脚本直接利用其读取点。

## PoC

```html
<iframe name=a srcdoc="
<iframe srcdoc='<a id=c name=d href=cid:Clobbered>test</a><a id=c>' name=b>"></iframe>
<style>@import '//portswigger.net';</style>
<script>
alert(a.b.c.d)  // cid:Clobbered
</script>
```

对照（需要 setTimeout 的经典写法）：

```html
<iframe name=a srcdoc="
<iframe srcdoc='<a id=c name=d href=cid:Clobbered>test</a><a id=c>' name=b>"></iframe>
<script>setTimeout(()=>alert(a.b.c.d),500)</script>
```

## 变体与关联

- 阻塞资源变体：`<link rel=stylesheet href=...>` 与 `<style>@import ...</style>` 都能制造等待，后者不占标签名限制更少。
- 深度变体：四层结构用同名 id 锚集合（`a.b.c` 为集合、`.d` 取锚）；三层结构可直接放单个锚。
- 关联：[[web-generic-xss-dom-clobbering-iframe-srcdoc-nested-deep-reference]]（iframe 深层引用的构造原语与 setTimeout 版本；本卡专述免 setTimeout 的时序技巧）。
- 边界：效果依赖外部样式表网络延迟与浏览器渲染时序，不是确定性同步；原文仅演示取值解析，未给端到端 XSS，confidence 定为 medium。

## 检测与防御

- 检测：注入内容出现 `@import`/外部样式表与 iframe srcdoc 组合；全局变量在脚本早期解析为 WindowProxy/HTMLCollection。
- 防御：净化移除 `iframe`/`style`/`link` 及 `id`/`name` 属性；CSP `style-src`/`frame-src` 限制可降低可用性但不能替代变量声明与类型检查。
