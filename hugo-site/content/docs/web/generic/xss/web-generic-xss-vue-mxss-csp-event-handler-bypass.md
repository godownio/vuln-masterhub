---
id: web-generic-xss-vue-mxss-csp-event-handler-bypass
title: Vue mXSS 结合 CSP 绕过：突变载荷改用 Vue @error 表达式，由框架事件系统执行，绕过只拦截原生事件处理器的 CSP
type: scenario
domain: web
path: web/generic/xss
technique: vue-mxss-csp-vue-event-handler-expression-bypass
tags:
- vue
- xss
- mxss
- csp
- bypass
- event-handler
- javascript
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V977
  verified_at: '2026-11-20T22:16:54+08:00'
  notes: 已对照原文核对；<svg><svg><b><noscript></noscript><img/src/ @error=$event.path.pop().alert(1)></noscript></b></svg> 载荷与突变后 DOM（@error 不在序列化结果但仍执行）、CSP 拦截原生内联事件处理器而 Vue @error 表达式由框架执行的机制、$event.path 仅 Chrome/composedPath 跨浏览器、原文称本节向量 v3 同样有效均一致；依赖 unsafe-eval 的前提合理；原文未声明 Vue 受影响版本区间故未设 affected_versions；在线 CSP POC 外链未验证。
url: /docs/web/generic/xss/web-generic-xss-vue-mxss-csp-event-handler-bypass/
draft: false
kb_aliases:
- Vue CSP 绕过
- Vue @error 事件
- $event.path.pop()
- 突变和CSP
- mXSS CSP bypass
- Vue 事件表达式
---

## 一句话结论

页面对普通 mXSS 的原生 onload/onerror 处理器有 CSP 拦截时，把突变载荷中的处理器换成 Vue 专属的事件表达式（如 `<svg><svg><b><noscript></noscript><img/src/	@error=$event.path.pop().alert(1)></noscript></b></svg>`），Vue 会在突变后的 DOM 上识别并绑定 `@error`，表达式经 Vue 的编译/求值机制执行；最终 DOM 里看起来 `@error` 已消失，代码仍然触发，因此绕过只限制原生内联事件属性的 CSP。

## 原理

- 原生 mXSS 载荷依赖 `onload`/`onerror` 等 DOM 属性，CSP 的 script-src 会阻止这类内联事件处理器执行。
- Vue 模板中的 `@error`/`v-on:error` 是框架语法，不是浏览器原生事件属性。Vue 在挂载/编译元素时会识别这类属性，把表达式编译进自己的事件系统，并在事件触发时执行；这段执行发生在已加载的 Vue 脚本上下文内，不受「禁止内联事件处理器」的 CSP 指令直接约束（前提是 CSP 为 Vue runtime compiler 放开了 unsafe-eval，否则 Vue 自身的表达式编译也无法工作）。
- 突变让攻击者能把 `@error` 属性塞进最终 DOM：多层 svg/noscript 结构在 Vue 重建后让 `<img>` 被渲染，`@error` 虽然从序列化结果里消失（Vue 已把它转成事件绑定），但绑定仍然存在；图片加载失败触发 error 事件即执行表达式。
- `$event` 是 Vue 提供的事件对象快捷方式；`$event.path`（Chrome）或 `$event.composedPath()` 返回的事件路径数组中最后一个元素是 window，因此 `$event.path.pop().alert(1)` 取到窗口对象执行代码，无需直接访问全局 `alert`。
- 原文称该节突变向量在 Vue 3 中同样有效（POC 验证）。

## 触发条件

- 目标为 Vue 应用，且 CSP 允许 Vue 运行所需的 `unsafe-eval`（否则 Vue 表达式无法编译，整条路线失效）。
- 用户输入经 HTML 过滤器放行后进入 Vue 模板并在浏览器端被 Vue 重建（mXSS 条件成立，见关联卡）。
- CSP 只针对原生内联事件处理器/外部脚本做限制，未阻止 Vue 事件表达式的执行；若 CSP 严格到不允许框架 eval，则需先把攻击面转到动态组件/teleport 之外，或回退到 script 标签类 gadget（彼类又会被 script-src 拦截）。

## 利用步骤

1. 确认页面启用 CSP 且站点为 Vue 应用（页面正常工作通常意味着 CSP 含 unsafe-eval）。
2. 构造同时具备「Vue 突变」与「Vue 事件」的载荷：`<svg><svg><b><noscript></noscript><img/src/	@error=$event.path.pop().alert(1)></noscript></b></svg>`。
3. 反射/存储该输入，Vue 解析模板时执行突变：源码中 img 出现在 noscript 内，经 Vue 重建后 noscript 内联结构失效、img 被实际渲染。
4. img 的 src 为空/无效导致加载失败，触发 error 事件；Vue 已绑定的 `@error` 表达式执行，`$event.path.pop()` 取 window 调用 `alert(1)`。
5. 验证：查看最终 DOM（`@error` 不在序列化结果中但代码执行），或用 `composedPath()` 版本适配其它浏览器。

## PoC

```html
<svg><svg><b><noscript></noscript><img/src/	@error=$event.path.pop().alert(1)></noscript></b></svg>
```

原文突变后输出的 DOM（`@error` 不在属性中，但事件绑定已由 Vue 建立）：

```html
<p><svg><svg></svg></svg><b><noscript></noscript><img src=""></b></p>
```

说明：原文以启用 CSP 的在线 POC 验证执行成功；`$event.path` 是 Chrome 特有，跨浏览器用 `$event.composedPath().pop().alert(1)`。

## 变体与关联

- mXSS 基础载荷（属性引号突变、多层 svg/noscript 突变、WAF 实体绕过）见 [[web-generic-xss-vue-attribute-quote-svg-noscript-mxss]]；本卡是其在 CSP 启用时的执行变体。
- 事件表达式本身属于 Vue 模板表达式 gadget，更多指令/事件形式见 [[web-generic-xss-vue-template-expression-scope-function-constructor]]。
- 其它框架/sanitizer 的 mXSS 与 CSP 组合可参考 [[web-generic-xss-dompurify-textcontent-innerhtml-reparse]]、[[web-generic-xss-justhtml-rawtext-style-serialization-mxss]]。

## 检测与防御

- 修复根本的模板注入：不把用户输入当模板；生产使用 runtime-only Vue 构建。
- CSP 不应放开 unsafe-eval；同时通过 Trusted Types / 严格的 innerHTML 策略限制框架外插入。仅靠「禁止内联事件处理器」不足以阻止 Vue 事件表达式。
- 检测：请求中出现 `<svg><svg>`、`<noscript></noscript>`、`@error=`、`$event.path`、`composedPath` 等组合特征；前端监控 Vue 组件上出现的非开发预期事件绑定与 `$event` 属性访问。
