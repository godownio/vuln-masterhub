---
id: web-generic-xss-vue-reverse-teleport-expression-queryselector
title: Vue 3 反向传送：模板表达式以
type: scenario
domain: web
path: web/generic/xss
technique: vue3-expression-hash-queryselector-reverse-teleport-outside-app
tags:
- vue
- vue3
- xss
- script-gadget
- queryselector
- teleport
- javascript
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V977
  verified_at: '2026-11-20T22:16:59+08:00'
  notes: '已对照原文核对；表达式以 # 开头时 Vue 对整个表达式内容运行 querySelector、命中元素（可位于应用挂载容器之外）的内容被当作表达式执行、示例 PoC（#x,.haha + 应用外 .haha div + Vue3 createApp/mount）均与原文一致；原文未声明 Vue 受影响版本区间故未设 affected_versions；在线 POC 外链未验证。'
url: /docs/web/generic/xss/web-generic-xss-vue-reverse-teleport-expression-queryselector/
draft: false
kb_aliases:
- Vue 3 反向传送
- reverse teleport
- 表达式 querySelector
- '# 开头表达式'
- Vue 表达式 CSS 选择器
- 应用边界外执行
---

## 一句话结论

Vue 3 会在模板表达式以 `#` 开头时把整个表达式内容当作 CSS 选择器在文档上运行 `querySelector`，并把命中元素的内容作为表达式执行；攻击者只要能让应用内出现一段以 `#` 开头的表达式（如 `#x,.haha`），就能把攻击目标指向应用挂载边界之外的元素（如 `<div class=haha>{{_Vue.h.constructor\`alert(1)\`()}}</div>`），使其内容被当作 Vue 表达式执行。

## 原理

- 原文在分析 Vue 3 表达式处理时发现：当表达式内容以 `#` 开头，Vue 会对整个表达式内容运行 `querySelector`（原实现见 vue 包入口源码），把命中的 DOM 元素作为目标。
- 目标是任意 HTML 元素时，该元素的内容会被当作表达式执行。这等于「反向传送」：不是把模板内容传送到目标，而是从表达式反向选中页面任意位置（包括 Vue 应用挂载容器之外）的元素，并把其内容纳入执行范围。
- 由于选择器匹配的是整个文档而不是应用根节点，应用边界不再是执行边界；只要目标元素存在且内容可控，就能执行代码。示例中应用容器内容为 `#x,.haha`，选择器命中应用外的 `.haha` 元素，第二个表达式（Vue 表达式 gadget）被执行。
- 该行为放大了模板注入的影响面：通常模板注入要求攻击者能让输入进入 Vue 模板，而反向传送让攻击者只需要控制页面上任意位置（甚至应用外）的元素内容即可完成执行。

## 触发条件

- 目标为 Vue 3 应用（原文针对 Vue 3 的行为），且存在模板表达式注入/可控表达式内容。
- 页面中存在与 `#` 开头表达式内选择器匹配的元素，且该元素内容可控（例如反射点位于应用容器外）。
- 应用 CSP 允许 Vue 表达式编译执行（含 unsafe-eval），或页面未启用 CSP。

## 利用步骤

1. 在 Vue 应用内找到可控表达式位置，注入以 `#` 开头的选择器表达式（如 `#x,.haha`），并用逗号列出多个候选选择器提高命中率。
2. 在应用挂载边界外构造可控元素，内容为可执行的 Vue 表达式（如 `{{_Vue.h.constructor\`alert(1)\`()}}`）。
3. 页面加载后 Vue 对全文档 querySelector，命中 `.haha`，把该元素内容作为表达式执行。
4. 验证执行（原文 POC 中即使目标 div 位于应用容器之外也会执行）。

## PoC

```html
<div id="app">#x,.haha</div><div class=haha>{ {_Vue.h.constructor`alert(1)`()} }</div>
<!-- 上面第二个 div 在应用容器之外 -->
<script src="vue3.js"></script>
<script nonce="sometoken">
const app = Vue.createApp({
  data() {
    return {
      input: '# hello'
    }
  }
})
app.mount('#app')
</script>
```

说明：`{ { } }` 在正文中按原文排版为带空格的 mustache；实际载荷需连续书写。示例用 `_Vue.h.constructor` 取宿主 Function 执行 alert。

## 变体与关联

- 正向 `<teleport>` 传送（把内容移到 script/style）见 [[web-generic-xss-vue-teleport-text-to-script-style]]；动态组件 `is=script` 见 [[web-generic-xss-vue-dynamic-component-is-script-src]]。
- 表达式 gadget 本体（`_openBlock`/`_Vue.h`/`$emit` 的 constructor）见 [[web-generic-xss-vue-template-expression-scope-function-constructor]]。
- 与 DOM clobbering/选择器类攻击思路相关：[[web-generic-xss-dom-clobbering-window-globals-config-exfil]]。

## 检测与防御

- 不把用户输入作为模板表达式编译；使用 runtime-only 构建；对模板表达式中以 `#` 开头的内容做白名单校验，禁止其被解释为全文档选择器。
- 严格 CSP（不放开 unsafe-eval）可让表达式无法编译执行，但需同时消除模板注入入口。
- 检测：模板/请求中出现以 `#` 开头且含 CSS 选择器语法的表达式内容（如 `#x,`、`.class`），以及应用容器外元素包含 mustache 表达式的情况；监控 Vue 对应用根节点外元素的异常查询/执行。
