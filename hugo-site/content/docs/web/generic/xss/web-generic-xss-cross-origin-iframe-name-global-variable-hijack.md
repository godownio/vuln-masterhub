---
id: web-generic-xss-cross-origin-iframe-name-global-variable-hijack
title: 跨域 iframe 链把孙帧导航到攻击者同源再改其 name：向中间页面 window 注入命名属性全局变量实现未定义变量劫持
type: scenario
domain: web
path: web/generic/xss
technique: cross-origin-iframe-name-window-named-property-hijack
tags:
- web
- xss
- dom-clobbering
- iframe
- named-property
- window
- cross-origin
- name
- global-variable
- frontend
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1303
  verified_at: '2026-12-15T12:02:19+08:00'
  notes: 已对照原文核对：原理、跨域 frames 可读/location 可写规则、id/name 命名属性优先级与 PoC 均与原文一致；原文未标组件/版本，无 CVE；文中用旧版 Chrome XSS Auditor filter 制造未定义变量属历史场景，变量劫持为 window 对象的原语本身仍成立，最终危害需结合业务中该未定义变量的用途。
url: /docs/web/generic/xss/web-generic-xss-cross-origin-iframe-name-global-variable-hijack/
draft: false
kb_aliases:
- iframe name 全局变量劫持
- 跨域 iframe name clobbering
- window 命名属性变量劫持
- 孙帧 name 注入全局变量
- 未定义全局变量劫持为 window
- cross-origin iframe name DOM clobbering
---

## 一句话结论

在 攻击者可控页面 A → 目标页面 B → B 内嵌孙帧 C 的跨域 iframe 嵌套链中，利用 window 的「跨域 location 可写、frames 可读」特性，A 先把孙帧导航到 A 同源页面（使写入其 name 不再被同源策略拦截），再设 `x.contentWindow.frames[0].name = "VUL"`；iframe 的 name 会成为 B 页面 window 的命名属性（全局变量），于是 B 脚本中原本未定义的全局变量 `VUL` 被劫持为攻击者同源页面的 Window 对象。

## 原理

- **window 命名属性（named property）**：HTML 规范把文档中带 `id` 的元素、带 `name` 的 iframe 等暴露为 `window` 的命名属性——`<iframe name="x">` 使 `window.x` 解析为该 iframe 的 contentWindow（WindowProxy），`<h1 id="test">` 使 `window.test` 解析为该元素。`window.test` 与裸写的全局变量 `test` 是同一个东西。
- **命名属性不能覆盖已有全局变量**：先 `test = "ddd"` 再给 h1 设 `id="test"`，`test` 仍是 `"ddd"`；命名属性只在 window 上不存在同名属性时生效。所以能劫持的是「未定义的全局变量」。原文用 Chrome 74 起 XSS Auditor 默认从 block 改为 filter 模式来制造这种变量：B 页面反射 URL 中的 `?xss=<script>VUL = "Hijack me";</script>`，Auditor filter 把这段反射脚本从响应里删掉，页面里就只剩对 `VUL` 的引用（未定义）。
- **优先级与重复规则**：同名 id 重复时 `window.<id>` 是包含多个元素的 HTMLCollection（`document.getElementById` 不再可用，但全局变量仍在）；同名 iframe name 重复时只暴露第一个 frame 的 window；name 与 id 同名时 iframe name 优先（无论 name 在 id 之前还是之后，全局取到的都是 iframe 的 window，对应规范里 child navigable target 优先于元素的命名访问顺序）。
- **跨域可写 location / 可读 frames**：跨域时 iframe 的 window 多数属性被同源策略屏蔽，但 `frames` 可读不可写、`location` 可写不可读。因此外层页面可以沿 `contentWindow.frames[0]` 逐级拿到孙帧的 window，并给它赋新 location（爷可以改孙的 location）。
- **为什么要先导航再改 name**：修改一个 frame 的 `name` 受同源策略限制，A 不能直接写跨域孙帧的 name。把孙帧的 location 改成 A 同源的页面后，该 frame 当前 document 与 A 同源，`frame.name = "VUL"` 合法；而 iframe 元素本身仍在 B 的 DOM 里，name 变更会把 `VUL` 注册进 B 的 window 命名属性，指向该 frame 的 WindowProxy（即攻击者同源页面的 window）。
- **跨域观察限制**：B 页面里 `VUL` 现在是跨域 Window，`alert(VUL)` 之类会因访问 window 对象的属性/序列化而抛跨域错误；原文用 `console.log(VUL)` 观察劫持结果。

## 触发条件

- 三层以上 iframe 嵌套：攻击者可控页面 A（最外层）→ 目标页面 B（中间）→ B 内部 iframe C（孙帧）；A 能以某种方式嵌入 B 并执行脚本（A 本身就是攻击者域）。
- B 页面脚本引用一个当前未定义的全局变量（例如被 Chrome XSS Auditor filter 删掉定义、或本来条件不成立/未赋值），且该变量的取值会流向有安全意义的逻辑。
- 浏览器按 HTML 规范支持 window 命名属性（iframe name → window 属性）且对跨域 frame 的 name 写入做同源检查；没有 iframe sandbox 限制（原文明确不考虑 sandbox）。
- A 能把孙帧导航到 A 同源的页面（location 跨域可写）并在导航完成后执行 name 赋值。

## 利用步骤

1. 侦察：确认目标页面 B 被嵌入后内嵌了 iframe（孙帧 C，可跨域），且 B 的脚本引用了未定义的全局变量（如 `VUL`）。可用旧版 Chrome XSS Auditor filter 模式让 B 页反射的 `VUL = "..."` 定义被过滤掉。
2. 攻击者页面 A 用 iframe 嵌入 B；在 iframe onload 回调里拿到 B 的 contentWindow（`x.contentWindow`）。
3. 沿 `x.contentWindow.frames[0]` 取得孙帧 window（跨域可读 frames）。
4. 设 `x.contentWindow.frames[0].location = "http://A.com/index.html"` 把孙帧导航到 A 同源页面（location 跨域可写）；等待导航完成（示例用 setTimeout 1000ms）。
5. 导航完成后设 `x.contentWindow.frames[0].name = "VUL"`：此时 frame document 与 A 同源，写入 name 不被同源策略 block；B 的 window 上出现命名属性 `VUL`，指向该 frame 的 WindowProxy（A 同源页面）。
6. B 触发读取 `VUL` 的逻辑（示例为点击 `<h1 onclick="test()">`），`console.log(VUL)` 打印出攻击者的 Window 对象，劫持成功。

## PoC

```html
<!-- A.com/A.html：攻击者页面 -->
<script>
function loaded(x){
    x.contentWindow.frames[0].location = "http://A.com/index.html"; // 改为与 A 同源，写 name 才不被同源策略 block
    setTimeout(function(){
        console.log('setting viewer...');
        x.contentWindow.frames[0].name = "VUL"; // 重新定义 B 页面的全局变量
    }, 1000);
}
</script>
<iframe src="http://B.com/B.html?xss=%3Cscript%3E%0A%20%20%20%20%20VUL%20=%20%22Hijack%20me%22;%0A%3C/script%3E"
        onload="loaded(this)"></iframe>
<!-- 上面的 xss 参数让 Chrome XSS Auditor(filter) 把反射的 VUL 定义整段删掉 -->
```

```html
<!-- B.com/B.html：内嵌孙帧 C.com/C.html，脚本引用未定义的全局变量 VUL -->
<iframe src="http://C.com/C.html"></iframe>
<h1 onclick="test()">click me</h1>
<script>
function test(){
    // 不能用 alert(VUL)：会访问跨域 window 的特有方法而爆跨域错误
    console.log(VUL);   // 劫持后输出 A 同源的 Window 对象
}
</script>
```

结果：访问 A.com/A.html 并触发 `test()` 后，B 页面原本 undefined 的 `VUL` 变为攻击者同源页面的 Window 对象。

## 变体与关联

- 同属 window/document 命名属性机制的库内 DOM clobbering 卡：[[web-generic-xss-dom-clobbering-iframe-srcdoc-nested-deep-reference]]（iframe name+srcdoc 嵌套构造 a.b.c 深层引用）、[[web-generic-xss-dom-clobbering-iframe-srcdoc-import-delay-no-timeout]]、[[web-generic-xss-dom-clobbering-document-getelementbyid-bypass]]、[[web-generic-xss-dom-clobbering-anchor-html-entity-quote-innerhtml]]——它们都是同页 HTML 注入元素；本卡是跨域 iframe 链 + 外部改 name 注入命名属性，注入面不同。
- [[web-generic-xss-iframe-name-eval-name-length-limit]]（iframe name 携带 eval(name) 载荷）与 [[web-generic-xss-chrome-xss-auditor-reflection-mismatch-bypass]]（XSS Auditor 反射比对绕过）是相关但不同的利用方式。
- 同源/重复规则变体：重复 id → `window.<id>` 为 HTMLCollection；重复 iframe name → 仅第一个；name 与 id 同名时 iframe name 优先。
- 局限：原文自述「就算变量劫持了，可以利用的面还是很小，只能将一个变量劫持为 window 对象」；需结合业务里该未定义变量后续如何被读取/判断才能形成完整危害。用 XSS Auditor filter 制造未定义变量的前提依赖 Chrome 74–77 一类的旧版行为（该特性后来已被移除），其余命名属性规则仍适用。

## 检测与防御

- 页面脚本不要依赖「未定义全局变量」做条件判断/功能开关，使用 `const`/`let` 模块作用域并显式初始化，避免全局命名属性被外部注入顶替。
- 给嵌套 iframe 加 `sandbox`（不授予 allow-same-origin 等）可阻断此类跨域 frame 操作；用 CSP `frame-ancestors` / `X-Frame-Options` 限制可嵌入的外层页面，用 `frame-src` 限制可加载的子帧。
- 检测：前端可断言关键全局变量类型；审计关注 `window.<name>` 裸引用与未声明标识符的使用。
