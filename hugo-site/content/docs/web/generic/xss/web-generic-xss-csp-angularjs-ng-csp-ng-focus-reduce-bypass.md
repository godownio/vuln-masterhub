---
id: web-generic-xss-csp-angularjs-ng-csp-ng-focus-reduce-bypass
title: AngularJS 1.6.1 ng-app ng-csp 无 unsafe-eval 绕过 CSP：ng-focus $event.view 得 window，[1].reduce(value.alert, ...) 原生调用 alert
type: scenario
domain: web
path: web/generic/xss
technique: csp-angularjs-ng-csp-ng-focus-event-reduce-bypass
tags:
- xss
- csp
- csp-bypass
- angularjs
- template-injection
- ng-csp
- gadget
- dom-xss
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1356
  verified_at: '2026-12-17T10:55:57+08:00'
  notes: 已对照原文全文核对：AngularJS 1.6.1 CSP 白名单 + ng-app ng-csp、ng-focus x=$event、ng-repeat in x.view、ng-if key=="window"、[1].reduce(value.alert,'xss') PoC 与 defaultHandlerWrapper 说明均与原文一致；原文无图、无 CVE、未写受影响版本；未在本机复现。
url: /docs/web/generic/xss/web-generic-xss-csp-angularjs-ng-csp-ng-focus-reduce-bypass/
draft: false
kb_aliases:
- AngularJS ng-csp CSP bypass
- ng-csp ng-focus reduce
- AngularJS 1.6.1 CSP bypass
- 无 unsafe-eval AngularJS 模板注入
- $event.view window
- defaultHandlerWrapper
- AngularJS 事件处理器 CSP 绕过
---

## 一句话结论

当页面 CSP 的 `script-src` 只放行了 AngularJS 1.6.1 的脚本地址、既没有 `'unsafe-eval'` 也没有 `'strict-dynamic'` 时，只要有 HTML 注入点，攻击者可注入 `<div ng-app ng-csp>` 模板：`ng-focus="x=$event"` 把事件对象存入 `x`（`$event.view` 即 window），`ng-repeat="(key, value) in x.view"` 遍历 window 拿到 `value=window`，再用 `{{ value.alert = [1].reduce(value.alert, 'xss') }}` 让 `Array.prototype.reduce` 原生调用 `window.alert` 执行 JS。AngularJS 在 `ng-csp` 模式下用自有表达式解释器、以 `defaultHandlerWrapper(element, event, handler){ handler.call(element, event); }` 调用处理器，全程不涉及 `eval`，因此不依赖 `unsafe-eval` 也能绕过 CSP。

## 原理

- CSP 侧：PoC 的 CSP 为 `object-src 'none'; script-src https://ajax.googleapis.com/ajax/libs/angularjs/1.6.1/angular.min.js;` —— 只允许该白名单脚本加载、内联脚本被禁；但白名单里的 AngularJS 本身会被执行。
- `ng-csp`：告知 AngularJS 当前处于 CSP 环境，Angular 改用自有解析/解释器求值模板表达式（不靠 `new Function`/`eval` 编译），因此在 CSP 未开启 `'unsafe-eval'`/`'strict-dynamic'` 时模板表达式仍会被求值。
- 取 window：`<div ng-focus="x=$event" tabindex=0>foo</div>` 在获得焦点时执行 `x=$event`，DOM 事件的 `view` 属性即 window 对象；`<div ng-repeat="(key, value) in x.view">` 遍历 window 的可枚举属性，`<div ng-if=key=="window">` 筛出 `value === window`。
- 无 eval 的函数调用：`{{ value.alert = [1].reduce(value.alert, 'xss') }}` 求值时调用的是原生 `Array.prototype.reduce(callback, initialValue)`，callback 传入 `window.alert`，由浏览器引擎直接以 `alert` 回调执行，不需要 `eval`/`Function`。
- 原文佐证：Angular 在模板内通过 `function defaultHandlerWrapper(element, event, handler) { handler.call(element, event); }` 完成事件处理器调用，“并不涉及 eval 等函数”，因此在 CSP 没有开启 `unsafe-eval` 或 `strict-dynamic` 的情况下也可实现代码执行。

## 触发条件

- 目标页面存在 HTML 注入点（可注入自定义标签/属性，如富文本）。
- 页面加载了 AngularJS（文中示例 1.6.1）且该脚本在 CSP 白名单内。
- CSP `script-src` 未依赖 `'unsafe-eval'`/`'strict-dynamic'`（本 PoC 针对这两项都未开启的情况）；内联脚本被 CSP 拦截。
- 注入的 `ng-app` 模板会被 Angular 编译（注入点在 DOM 中且 Angular 已加载/引导）。
- `ng-focus` 依赖焦点事件触发（`tabindex=0` 可聚焦；需受害者操作或页面逻辑使该元素获得焦点）。

## 利用步骤

1. 观察 CSP：`script-src` 白名单是否含 AngularJS 脚本（如 1.6.1 的 angular.min.js），是否无 `unsafe-eval`/`strict-dynamic`。
2. 在 HTML 注入点注入 `<div ng-app ng-csp>` 模板（含 ng-focus/ng-repeat/ng-if/插值）。
3. 焦点触发（tabindex=0 + ng-focus 赋值 $event）→ 遍历 `x.view` 得到 window → `[1].reduce(window.alert, 'xss')` 调用 alert，验证 JS 执行。
4. 把 alert 换成外带/敏感操作 payload 完成实际利用。

## PoC

```html
<html>
  <head>
    <meta http-equiv=content-security-policy content="object-src 'none';script-src https://ajax.googleapis.com/ajax/libs/angularjs/1.6.1/angular.min.js;">
    <script src="https://ajax.googleapis.com/ajax/libs/angularjs/1.6.1/angular.min.js"></script>
  </head>
  <body>
     <div ng-app ng-csp>
      <div ng-focus="x=$event" tabindex=0>foo</div>
      <div ng-repeat="(key, value) in x.view">
        <div ng-if=key=="window">{{ value.alert = [1].reduce(value.alert, 'xss') }}</div>
      </div>
    </div>
  </body>
</html>
```

## 变体与关联

- 变体：任何能拿到 window 全局对象的 Angular 表达式写法都可换成其他原生回调（如把 `[1].reduce` 换成其他会回调函数参数的原生方法），核心是不经 `eval` 就间接调用到目标函数。
- 关联：[[web-generic-xss-csp-allowlist-cdn-angularjs-template-injection]]（AngularJS 1.0.8 白名单 CDN + unsafe-eval 的 constructor.constructor 逃逸）、[[web-generic-xss-csp-allowlist-googleapis-angularjs-ng-csp-prototype-curry]]（AngularJS 1.0.1 + Prototype $on.curry、ng-csp 解释器模式）、[[web-generic-xss-csp-unsafe-eval-jquery-mobile-popup-id-gadget]]（jQuery Mobile popup id gadget）。
- 边界：CSP 不允许加载 AngularJS 脚本、页面未引入 Angular、注入模板未被 Angular 编译、无焦点触发时该 PoC 不成立。

## 检测与防御

- 防御：富文本输出严格过滤 `ng-*` 指令属性与 Angular 模板语法；升级 AngularJS；CSP 白名单不要暴露可被指令编译利用的库脚本，并用 nonce/hash 收紧。
- 检测：CSP 违规报告；请求/响应中出现 `ng-app`/`ng-csp`/`ng-focus`、`$event.view`、`value.alert`、`[1].reduce(` 等片段。
