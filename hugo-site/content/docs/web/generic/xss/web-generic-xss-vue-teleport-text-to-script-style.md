---
id: web-generic-xss-vue-teleport-text-to-script-style
title: Vue 3 teleport 传送注入：<teleport to=script:nth-child(2)> 把文本节点移入既有空白 script 标签执行，to=style 可注入 CSS
type: scenario
domain: web
path: web/generic/xss
technique: vue3-teleport-target-script-style-content-injection
tags:
- vue
- vue3
- xss
- script-gadget
- teleport
- csp
- css-injection
- javascript
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V977
  verified_at: '2026-11-20T22:16:57+08:00'
  notes: 已对照原文核对；<teleport to=script:nth-child(2)>alert(1)</teleport></div><script></script> 与需既有空白 script 元素、to=style 的 CSS 注入、传送前 HTML 实体解码可用于 WAF 绕过、teleport 向量在 CSP 下被拦截（取决于策略）均与原文一致；执行机制原文未展开故 confidence=medium 合理；原文未声明 Vue 受影响版本区间故未设 affected_versions；在线 POC 外链未验证。
url: /docs/web/generic/xss/web-generic-xss-vue-teleport-text-to-script-style/
draft: false
kb_aliases:
- Vue teleport XSS
- <teleport to=script>
- teleport to=style
- script:nth-child(2)
- Vue 3 传送
- teleport gadget
---

## 一句话结论

Vue 3 的 `<teleport to=选择器>` 会把自身内容（包括文本节点）移动到文档中匹配选择器的元素内；攻击者注入 `<teleport to=script:nth-child(2)>alert(1)</teleport></div><script></script>` 时，页面上已存在的空白 `<script>` 成为传送目标，代码文本被送进脚本标签执行；把 `to` 指向 `<style>` 则可注入任意 CSS，文本中的 HTML 实体编码会在传送前解码，可用于 WAF 绕过。

## 原理

- teleport 是 Vue 3 的内建标签，`to` 属性接受 CSS 选择器，Vue 在挂载时用它在文档中选择目标元素，并把 teleport 的子节点移动过去；即使是纯文本节点也会被传送。
- 当目标元素是 `<script>` 时，攻击者可控的文本内容进入脚本元素，从而被浏览器作为脚本执行；原文测试发现需要页面存在一个可匹配的既有空白 `<script>` 元素（示例用 `script:nth-child(2)` 选中它）。
- 当目标是 `<style>` 时，文本内容成为样式表的一部分，可修改页面样式（如把 h1 改成红色），也可用于 UI 伪造/数据外泄类攻击。
- 由于 teleport 内容会在传送前做 HTML 实体解码，攻击者可以把关键字写成实体形式绕过 WAF 的字符串检测，再与 JavaScript unicode 转义组合出更多变形。
- 与表达式 gadget 的区别：teleport 向量不依赖 `Function` 构造器，但依赖 CSP 允许脚本节点/内联脚本；文章指出 teleport 类向量在 CSP 下会被阻止（取决于策略）。

## 触发条件

- 目标为 Vue 3 应用，用户输入可进入模板标签上下文（模板注入），站点使用 runtime compiler。
- 页面存在可被 `to` 选择器命中的目标元素：执行代码需要既有空白 `<script>`；注入 CSS 需要既有 `<style>` 或可匹配元素。
- CSP 未阻止内联脚本执行/样式注入（严格 CSP 下该向量被拦截）。

## 利用步骤

1. 探测页面中的 script/style 元素顺序，确定 `to` 选择器（如 `script:nth-child(2)`）。
2. 在模板注入点提交 `<teleport to=script:nth-child(2)>alert(1)</teleport></div><script></script>`，用 `</div>` 提前结束应用容器并补一个空白 script 作为目标。
3. Vue 挂载后 text 节点被传送进该 script 元素，代码执行。
4. CSS 注入：`<teleport to="style">/* 可用实体编码 */ h1 { color: red; }</teleport></div><h1>aaaa</h1><style>h1 { color: blue; }</style>`，传送后样式被覆盖。
5. 需要绕过 WAF 时，把载荷关键字写成 HTML 实体，并可与 JavaScript unicode 转义组合。

## PoC

```html
<!-- 代码执行（依赖已有空白 script） -->
<teleport to=script:nth-child(2)>alert(1)</teleport></div><script></script>

<!-- CSS 注入 -->
<teleport to="style">
    /* Can be Entity Encoded */
    h1 {
      color: red;
    }
  </teleport>
</div>
 <h1>aaaa</h1>
<style>
  h1 {
    color: blue;
  }
</style>
```

说明：原文提供在线 POC 验证；payload 中 `</div>` 用于闭合应用容器，目标 script/style 的选择器需按实际 DOM 调整。confidence 标 medium：文本进入既有 script 元素后的执行行为依赖具体 DOM 插入方式与浏览器，原文以 POC 证明可用但未展开机制。

## 变体与关联

- 反向传送（表达式以 `#` 开头时 Vue 对全文档 querySelector，执行应用边界外元素内容）见 [[web-generic-xss-vue-reverse-teleport-expression-queryselector]]。
- 动态组件 `is=script` 也能生成脚本标签，见 [[web-generic-xss-vue-dynamic-component-is-script-src]]；表达式 gadget 见 [[web-generic-xss-vue-template-expression-scope-function-constructor]]。
- CSS 注入类攻击可参考 [[web-generic-xss-dom-clobbering-window-globals-config-exfil]] 等页面样式/布局滥用场景。

## 检测与防御

- 不把用户输入作为模板编译；使用 runtime-only Vue 构建；严格控制模板中允许的标签，禁用/过滤 `<teleport>` 与动态组件。
- 严格 CSP（禁止内联脚本与未知样式源）可阻止传送类执行的代码路径，但不能阻止模板表达式 gadget，需框架层修复。
- 检测：模板/请求内容中出现 `<teleport`、`to=script`、`script:nth-child`、`</div><script>`、`to="style"` 等模式；监控 DOM 中脚本/样式元素被框架移动或内容被改写的异常行为。
