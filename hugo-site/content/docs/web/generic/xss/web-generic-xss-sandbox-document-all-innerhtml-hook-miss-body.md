---
id: web-generic-xss-sandbox-document-all-innerhtml-hook-miss-body
title: 前端沙箱遍历 document.all 用 defineProperty 把 innerHTML 设 noop 时 body 尚未解析（脚本输出在 head 执行，document.all 不含 body），document.body.innerHTML 漏 hook，可写 iframe srcdoc 绕过
type: scenario
domain: web
path: web/generic/xss
technique: sandbox-document-all-innerhtml-hook-miss-body-during-head-script
tags:
- web
- xss
- sandbox
- innerhtml
- document-all
- dom
- iframe
- srcdoc
- hook-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:30:18+08:00'
  notes: 已对照原文全文（无图）核对：sandbox.js 以 Array.from(document.all).forEach defineProperty innerHTML 为 noop、裸露 script 被 Chrome 放入 head 执行时 body 未解析致 document.all 不含 body、onload 写 document.body.innerHTML 注入 iframe srcdoc 读 get_secret 源码，与原文一致；load 监听不影响的说明已标注。
url: /docs/web/generic/xss/web-generic-xss-sandbox-document-all-innerhtml-hook-miss-body/
draft: false
kb_aliases:
- document.all 不含 body
- body.innerHTML 没被 hook
- innerHTML hook 漏掉 body
- onload 写 document.body.innerHTML
- 利用 body.innerHTML 创建 iframe
- 脚本在 head 执行时 body 未解析
---

## 一句话结论

前端 XSS 沙箱先 hook `createElement` 禁掉 iframe/frame，再用 `Array.from(document.all).forEach(item => Object.defineProperty(item, 'innerHTML', { get: noop, set: noop }))` 逐元素封死 innerHTML（想堵住用 innerHTML 写 iframe）；但页面所有 `<script>` 都裸露输出在文档最前面、被 Chrome 放进 `<head>` 按序解析执行——跑 sandbox.js 时 body 还没解析出来，`document.all` 不含 body，`document.body.innerHTML` 的 set 方法没被覆盖。payload 用 `onload = function(){ document.body.innerHTML = '<iframe srcdoc="<script>parent.result = Function.prototype.toString.call(parent.get_secret)</script>"></iframe>' }` 等 body 就绪后再写，即可注入同源 srcdoc iframe，借新 realm 原生 toString 读出父页面 `get_secret` 的函数源码。

## 原理

- **沙箱的 innerHTML 封堵**：在 hook `Document.prototype.createElement`（禁止创建 iframe/frame，其他标签转调原生返回 `'Whooops'`）、`createElementNS = noop` 之后，再用 `Object.defineProperty(item, 'innerHTML', { get: noop, set: noop })` 遍历 `document.all` 的所有元素，把每个元素实例上的 innerHTML 访问器改成 noop，使 `el.innerHTML = '<iframe ...>'` 不再生效。
- **document.all 的时机问题**：`document.all` 是当前已解析出元素的 HTMLAllCollection。页面把 flag 脚本、sandbox.js 与用户 payload 三行 `<script>` 顶格输出、没有任何包裹标签，浏览器解析时先创建 head 并按序执行它们——sandbox.js 跑的那一刻 `document.body` 还不存在，`document.all` 自然不含 body，遍历封堵漏掉了之后才出现的 body（以及后续解析出的元素）。
- **漏掉的 body 未被改写**：`Object.defineProperty` 是逐实例定义在遍历到的元素对象上的，不是挂原型；漏掉 body 意味着 body 的 innerHTML 仍是原生访问器。页面加载完 onload 触发时 body 已存在，`document.body.innerHTML = ...` 正常解析并插入 iframe。
- **为什么能读函数源码**：srcdoc iframe 继承父文档 origin（同源），其内联脚本在新 realm 执行，`Function.prototype.toString` 是未沙箱重写的原生版本；`Function.prototype.toString.call(parent.get_secret)` 直接返回父页面 `get_secret` 的函数源码（服务端只对管理员 IP 把敏感内容写进其函数体），赋给 `parent.result` 供父页面读取。
- **为什么沙箱的 load 监听没挡住**：沙箱在 document 上用捕获监听 `load`，命中后把 `e.target.contentWindow.Function.prototype.toString = noop`；但 srcdoc 的内联脚本在 iframe 文档解析阶段、load 事件触发之前就执行完了，等 load 回调把 toString 置 noop 时 payload 已经跑完。原文还指出页面尚未加载完全时该 load 防御不生效。
- **本质**：按「脚本执行那一刻的动态 DOM 快照」枚举来做 hook（`document.all`），快照漏掉了尚未解析的元素（body），防御出现盲区；把写 DOM 的操作推迟到 onload 即可命中。客户端 JS 逐元素 hook 不是安全边界。

## 触发条件

- 前端沙箱用 `document.all`（或类似当前元素枚举）逐个 `Object.defineProperty` 覆盖 innerHTML 等属性，且沙箱脚本执行时 body 尚未解析（脚本位于 head / 在任何 body 内容之前输出）；
- 沙箱未在 body 出现后补 hook、未改原型层属性（只逐实例 defineProperty）；
- 允许 innerHTML 写入 `<iframe srcdoc=...>`（CSP `frame-src`/`child-src` 未禁；srcdoc 与父同源）；页面有可用的延后执行点（onload 等）；
- 沙箱对函数的其他 hook（如 toString=noop）是改当前 realm 属性，可由新 realm 原生方法绕过（见关联卡）。

## 利用步骤

1. 读沙箱代码：确认它用 `Array.from(document.all).forEach(...)` 逐元素 defineProperty innerHTML，且执行时机在 body 解析之前（脚本在 head）。
2. 确认此时 `document.all` 不含 body（head 脚本里 `document.body === null`）。
3. payload 挂 `onload`，等 body 就绪后写 `document.body.innerHTML` 注入 iframe srcdoc；srcdoc 内联脚本在 iframe 新 realm 里执行 `parent.result = Function.prototype.toString.call(parent.get_secret)` 读父页面函数源码。
4. 父页面读取 `result` 即得 get_secret 源码（含管理员专属敏感内容）。

## PoC

```javascript
// payload（经 htmlspecialchars 后放在 <script> 里执行；用 \x3c 等 JS 转义避开 < >）
onload = function(){
    document.body.innerHTML = `\x3ciframe srcdoc='\x3cscript\x3eparent.result = Function.prototype.toString.call(parent.get_secret)\x3c/script\x3e'\x3e\x3c/iframe\x3e`;
}
```

被绕过的沙箱关键代码（原文）：

```javascript
Array.from(document.all).forEach(item=>{
    Object.defineProperty(item, 'innerHTML', {
        get: noop,
        set: noop
    })
})
```

## 变体与关联

- **变体**：凡按当前 DOM 快照做 hook 的防护都有盲区——尚未解析的 body、延迟创建的元素、同源 iframe 的 contentWindow（新 realm，自带未改写的原生函数）；新 realm 绕过见 [[web-generic-xss-sandbox-tostring-hook-bypass-iframe-realm-uneval-tosource]]。
- **关联**：[[web-generic-xss-iframe-contentwindow-native-alert-override-origin-inheritance]]（srcdoc/javascript: iframe 源继承与原生函数取回）、[[web-generic-xss-csp-self-trailing-dot-hostname-fqdn-sandbox-script-block]]（同文另一种让沙箱脚本不加载的路子）。
- **边界**：顶层 `<script>` 被放进 head 依赖页面 HTML 形态（文中页面只有裸露的 script 行）；若 sandbox.js 在 body 后加载，或监听 DOMContentLoaded 后再对全部元素补 hook / 改原型层拦截，则该绕过失效。

## 检测与防御

- **修复**：沙箱不要按 document.all 快照逐元素 hook——至少在 body 解析完成后再覆盖，或直接改原型/构造器层（如对 Element.prototype 的 innerHTML 做可控限制），更可靠的是用服务端编码/CSP/净化等浏览器层防护，而不是客户端 JS。
- **检测**：页面存在 `document.all` 遍历 defineProperty 的防护脚本；payload 特征 `document.body.innerHTML` 赋值配合 `srcdoc`；CSP 报告或 DOM mutation 监控。
