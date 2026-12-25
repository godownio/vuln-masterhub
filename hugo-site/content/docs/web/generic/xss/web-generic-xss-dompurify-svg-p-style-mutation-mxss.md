---
id: web-generic-xss-dompurify-svg-p-style-mutation-mxss
title: DOMPurify 2.0.0 `<svg></p>` 突变 mXSS：SVG style 里 `</style><img onerror>` 藏在 id 属性中，重解析后落入 HTML 命名空间执行
type: scenario
domain: web
path: web/generic/xss
technique: dompurify-svg-p-style-mutation-mxss
tags:
- xss
- mxss
- dompurify
- svg
- html-sanitizer
- namespace-confusion
- mutation
- chrome
- safari
- dom-parsing
cve: []
severity: high
confidence: high
affected_versions: DOMPurify 2.0.0（2.0.1 修复）
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1264
  verified_at: '2026-12-14T18:18:13+08:00'
  notes: 已对照原文核对：payload、svg/p 突变（svg><p></svg 到 svg></svg><p></p）、Chrome 77 与 Safari、2.0.1 修复、math/br 变体与 FORBID_TAGS 缓解均一致；img 目录 14 个 html 为同一份 securitum 首页非图片，成卡不依赖图片
url: /docs/web/generic/xss/web-generic-xss-dompurify-svg-p-style-mutation-mxss/
draft: false
kb_aliases:
- DOMPurify 2.0.0 bypass
- DOMPurify mXSS
- 突变XSS
- svg p 突变
- style 属性闭合 mXSS
- DOMPurify SVG mXSS
---

## 一句话结论

DOMPurify 2.0.0 按默认配置净化 `<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">` 时，会把危险的 `<img onerror>` 当作 `<a>` 的 `id` 属性值放行；当净化结果字符串被赋给 `innerHTML` 二次解析时，浏览器对 `<svg></p>` 的突变使 `<svg>` 提前闭合，`<style>` 回到 HTML 命名空间被其中的 `</style>` 截断，`<img onerror>` 变成真实元素并执行，形成 mXSS。

## 原理

- **DOMPurify 的往返**：DOMPurify 先把输入解析为 DOM 树，按允许列表遍历删除危险节点/属性，再序列化成字符串返回；调用方通常执行 `element.innerHTML = DOMPurify.sanitize(input)`，浏览器会对返回字符串**再解析一次**。HTML 规范不保证"解析-序列化-再解析"得到同一棵树，这是 mXSS 的根源。
- **`<svg></p>` 的解析突变**：`<p>` 不是 `<svg>` 内的合法元素，第一次解析时浏览器会把 `<p>` 挪到 `<svg>` 之外；但对 `<svg></p>` 这种只有结束标签的写法，Chromium 会把 `<p>` 补成 `<svg>` 的子元素（即重写为 `<svg><p></svg>` 形态），序列化后再解析时又变成 `<svg></svg><p></p>`——原本被假定在 `<svg>` 内部的内容，第二次解析时落到了 `<svg>` 外面。
- **第一次解析为什么安全**：payload 为 `<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">`。在 SVG 外来内容里，`<style>` 不是 HTML 的 raw-text 元素，可以拥有子元素；于是 `<a>` 是 `<style>` 的子元素，`</style><img src=1 onerror=alert(1)>` 整段只是 `<a>` 的 `id` 属性值，`<img>` 不是节点。DOMPurify 默认允许 `svg/p/style/a` 全部标签与 `id` 属性，不删除任何内容，净化结果"看起来"无害。
- **第二次解析为什么执行**：净化后的字符串写回 `innerHTML` 时，`<svg>` 因 `<p>` 突变立即闭合，后续 `<style>` 被当作 **HTML 命名空间**的 style（内容模型为纯文本）。style 的文本以 `<a id="` 开始，遇到属性值里的 `</style>` 即结束 style 元素；随后 `<img src=1 onerror=alert(1)>` 被当作普通 HTML 标签创建并触发 `onerror`，结尾的 `">` 变为文本。
- **为什么过滤通过**：DOMPurify 看到的树里所有节点都在白名单内，危险语义只在浏览器第二次解析、命名空间切换后才出现——过滤时刻的 DOM 与执行时刻的 DOM 不一致。该问题在 Chromium（Chrome 77 实测）与 Safari 均存在，DOMPurify 2.0.1 修复。

## 触发条件

- 使用 DOMPurify 2.0.0（该绕过在 2.0.1 修复；原文测试于 Chrome 77，Safari 同样受影响）。
- 应用把 `DOMPurify.sanitize(userInput)` 的返回字符串赋给 `innerHTML` 或其它会重新解析 HTML 的 sink（常见用法）。
- DOMPurify 未禁用 `svg`/`math` 与 `style`，默认允许列表即可（`FORBID_TAGS: ['svg','math']` 可临时阻断）。
- 页面 CSP 未阻止内联事件处理器执行。

## 利用步骤

1. 确认目标使用 DOMPurify 且版本为 2.0.0，净化结果会被写入 innerHTML（评论、富文本、个人资料等注入点）。
2. 提交 payload：`<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">`。
3. 观察净化输出：`<img onerror>` 仍在 `id` 属性值内，DOMPurify 未做修改。
4. 页面把净化结果赋给 innerHTML，浏览器二次解析触发 `<img>` 的 `onerror`；将 `alert(1)` 换成读取 Cookie/发起请求即可外带。
5. 若目标为 Safari 或不同内核版本，可按实际解析行为微调 payload（见变体）。

## PoC

```html
<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">
```

```javascript
const dirty = '<svg></p><style><a id="</style><img src=1 onerror=alert(1)>">';
// 第一次解析在 sanitize 内部：img 藏在 a 的 id 属性值里，默认配置放行
// 赋值给 innerHTML 时浏览器二次解析：<svg> 提前闭合，HTML style 被 </style> 截断，img onerror 执行
document.getElementById('sink').innerHTML = DOMPurify.sanitize(dirty);
```

说明：原文在 Chrome 77 上验证弹窗，并提供了 jsbin 复现页；未在本机复跑。

## 变体与关联

- 变体：用 `<math>` 代替 `<svg>`、用 `</br>` 代替 `</p>`，同样能制造解析突变（原文后记）。
- 变体：把 `alert(1)` 换成任意事件处理器或 `fetch`/`Image` 外带；`src=1` 可换成必然失败的地址以确保触发 `onerror`。
- 关联：[[web-generic-xss-dompurify-mathml-mglyph-namespace-confusion-mxss]]（DOMPurify < 2.0.17 的嵌套 form + mglyph 命名空间混淆 mXSS）、[[web-generic-xss-dompurify-mxss-caption-flattening]]（3.1.0 深度扁平化 + caption 突变）、[[web-generic-xss-dompurify-textcontent-innerhtml-reparse]]、[[web-generic-xss-dompurify-mathml-style-parser-confusion-mxss]]（3.2.x MathML/style 解析混淆）；同为"净化后二次解析"家族但版本、载荷与根因不同。
- 边界：升级到 DOMPurify 2.0.1+ 后失效；禁用 `svg` 与 `math` 标签（`FORBID_TAGS: ['svg','math']`）可阻断该向量；使用 `RETURN_DOM`/`RETURN_DOM_FRAGMENT` 避免序列化-重解析往返也能消除此类 mXSS 前提。

## 检测与防御

- 检测：输入中出现 `<svg></p>`、`<math>` 与 `style`、`id` 属性值内含 `</style><img` 的组合；对净化输出做"二次解析一致性"检查（把 DOMPurify 输出再交给同一解析器比较 DOM 树）。
- 防御：立即升级 DOMPurify 至 2.0.1 或更高版本；无法升级时配置 `FORBID_TAGS: ['svg', 'math']`；按业务收紧 `ALLOWED_TAGS`/`ALLOWED_ATTR`，禁止 `style` 标签与 `id` 等高风险属性。
- 加固：净化结果用 `RETURN_DOM`/`RETURN_DOM_FRAGMENT` 直接在 DOM 层使用，避免字符串序列化后再 `innerHTML`；配合 CSP 与 Trusted Types 限制内联事件处理器。
