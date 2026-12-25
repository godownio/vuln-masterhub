---
id: web-generic-xss-dom-clobbering-html-janitor-sanitized-flag-bypass
title: DOM Clobbering 覆盖 html-janitor 的 _sanitized 标志位：form 内 object name=_sanitized 让清理器跳过整棵子树
type: scenario
domain: web
path: web/generic/xss
technique: dom-clobbering-html-janitor-sanitized-flag
tags:
- web
- xss
- dom-clobbering
- sanitizer-bypass
- html-janitor
- form
- named-property
cve:
- CVE-2017-0928
affected_versions: 2.0.2
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1211
  verified_at: '2026-12-14T03:46:08+08:00'
  notes: 已对照原文全文与 12 张图片核对：html-janitor v2.0.2 的 node._sanitized 循环判断被 form 内 object name=_sanitized 命名访问遮蔽为 truthy、整棵子树跳过、onmouseover 保留，PoC 与原文一致；affected_versions 2.0.2 为原文明确版本，CVE-2017-0928 与原文标注一致。
url: /docs/web/generic/xss/web-generic-xss-dom-clobbering-html-janitor-sanitized-flag-bypass/
draft: false
kb_aliases:
- html-janitor 绕过
- CVE-2017-0928
- _sanitized 标志位覆盖
- janitor DOM clobbering
- form object name _sanitized
---

## 一句话结论

html-janitor v2.0.2 在清理循环里用 `if (node._sanitized) continue;` 跳过已处理节点，而 form 的命名属性访问可以被其后代控件遮蔽：注入 `<form><object name=_sanitized onmouseover=alert(document.domain)></object></form>` 后，`form._sanitized` 解析为内部 object 元素（truthy），清理器把 form 当作"已清理"直接跳过，整棵子树（含 object 的事件属性）不经过白名单过滤，鼠标悬停即触发 XSS（CVE-2017-0928）。

## 原理

- html-janitor v2.0.2 的 `_sanitize` 用 TreeWalker 遍历节点，循环开头检查 `node._sanitized` 标志：为真则 `continue`，不再对该节点做标签/属性白名单检查，也不会进入其子树。
- HTMLFormElement 带命名属性 getter（[LegacyOverrideBuiltIns]），按后代 listed element 的 `id`/`name` 返回元素；object 属于 form 的 listed element，因此 form 内 `<object name=_sanitized>` 会让 `form._sanitized` 返回该 object 元素——任意元素对象都是 truthy。
- 于是清理器遇到 form 时判定"已清理"，continue 跳过；object 上的 `onmouseover` 等事件属性从未进入 `node.attributes` 白名单检查，随 DOM 一起挂到页面后触发。
- 修复方案（2.0.3）删除了 `_sanitized` 标志位判断，改为对子树递归清理，使标志位无法被命名属性遮蔽。
- 该手法是"清洗器把可控对象上的属性/标志位当作可信状态"的典型：任何在可容纳表单控件的节点上读取、且能被命名属性遮蔽的布尔标志，都可被同类 payload 欺骗。

## 触发条件

- 目标使用 html-janitor v2.0.2（或含相同 `_sanitized` 循环判断的版本）在浏览器端清理用户 HTML。
- 注入点允许 `form`、`object`（或其它 listed element）及 `name`/`id` 与事件属性，且清理结果被挂回页面。
- 存在触发事件所需的用户交互（onmouseover 悬停、onfocus 聚焦等）。

## 利用步骤

1. 确认前端使用 html-janitor 且版本为 v2.0.2（查看 htmlJanitor.js 中是否存在 `node._sanitized` 循环判断）。
2. 构造 form 包裹 object，object 的 `name` 设为 `_sanitized`，并挂上触发型事件属性。
3. 提交后清理器跳过整棵 form 子树，事件属性保留；受害者悬停 object 触发脚本。

## PoC

```html
<form><object onmouseover=alert(document.domain) name=_sanitized></object></form>
```

清理器逻辑（v2.0.2 示意）：

```javascript
do {
  if (node._sanitized) {   // form._sanitized 被内部 object 遮蔽为 truthy
    continue;              // 整棵子树被跳过
  }
  // ...白名单检查...
  this._sanitize(node);
  node._sanitized = true;
} while ((node = treeWalker.nextSibling()));
```

## 变体与关联

- 标志位变体：除 `_sanitized` 外，清理器中任何在 form 上读取且可被后代控件同名遮蔽的状态位/属性都可替换。
- 元素变体：object 可换成 input/button/select/textarea 等 listed element；`name` 与 `id` 等效。
- 关联：[[web-generic-xss-dom-clobbering-element-attributes-sanitizer-bypass]]（同一类"清洗器读取的属性被命名属性遮蔽"手法，目标属性为 element.attributes）；[[web-generic-xss-dom-clobbering-document-getelementbyid-bypass]]（遮蔽原型方法/属性导致逻辑绕过）。
- 边界：原文未标注除 v2.0.2 外的版本区间；升级到修复版后不成立。

## 检测与防御

- 检测：清理逻辑中出现 `node._sanitized` 之类的实例标志位判断；注入内容含 `form`/`object` 且 `name`/`id` 与清理器内部属性同名。
- 防御：升级 html-janitor 至 2.0.3+ 或改用 DOMPurify 等经对抗性测试的净化库；清理器不要依赖可被 DOM 命名属性遮蔽的实例属性/标志位，改用 WeakSet/Map 记录已处理节点；净化时禁止 `form`/控件标签或 `id`/`name` 属性。
