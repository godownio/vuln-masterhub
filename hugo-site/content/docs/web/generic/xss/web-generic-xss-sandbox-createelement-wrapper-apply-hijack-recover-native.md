---
id: web-generic-xss-sandbox-createelement-wrapper-apply-hijack-recover-native
title: 劫持 Function.prototype.apply 取回被包装的原生 Document.prototype.createElement：沙箱包装内 oldCreateElement.apply(...) 调用时 this 即原函数，覆盖 apply 触发一次即可还原
type: scenario
domain: web
path: web/generic/xss
technique: function-prototype-apply-hijack-recover-wrapped-native-createelement
tags:
- web
- xss
- sandbox
- hook-bypass
- function-prototype
- apply
- createelement
- javascript
- frontend
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:30:14+08:00'
  notes: 已对照原文全文（无图）核对：oldCreateElement.apply(document,[a,...args]) 包装、Function.prototype.apply 被调用时 this 即原函数、覆写 apply 后 document.createElement('a') 捕获 this 写回 Document.prototype.createElement，均与原文一致；原文并指出该题中包装函数随后被原型函数循环统一置 noop 堵死，卡内 confidence=medium 与失效说明已写明。
url: /docs/web/generic/xss/web-generic-xss-sandbox-createelement-wrapper-apply-hijack-recover-native/
draft: false
kb_aliases:
- Function.prototype.apply 劫持
- 重写 apply 拿回原生 createElement
- createElement 包装函数绕过
- apply 调用时 this 是原函数
- oldCreateElement.apply(this)
- 前端防火墙 createElement hook 绕过
---

## 一句话结论

前端防火墙/沙箱重写 `Document.prototype.createElement`，但包装函数内部为了转调原实现写了 `oldCreateElement.apply(document, [a, ...args])`：`Function.prototype.apply` 是全局共享的，被调用时其 `this` 正是被调用的函数（即 oldCreateElement）。攻击者先覆盖 `Function.prototype.apply = function(){ Document.prototype.createElement = this }`，再调一次 `document.createElement('a')` 触发包装内的内层 apply，就把原生 createElement 存回 `Document.prototype.createElement`；之后 `document.createElement('iframe')` 不再被拦截，可继续创建 iframe 走后续链（同文环境中需注意沙箱随后又把原型函数统一置 noop 的情况会把该路堵死）。

## 原理

- **包装函数写法**：`const oldCreateElement = Document.prototype.createElement; Document.prototype.createElement = (a,...args) => { if (a !== 'iframe' && a !== 'frame') return oldCreateElement.apply(document, [a, ...args]); return 'Whooops' }` —— 创建的不是 iframe/frame 时，包装函数通过 `Function.prototype.apply` 转调原函数。
- **apply 的 this 语义（MDN）**：`func.apply(thisArg, argsArray)` 执行时，`Function.prototype.apply` 自身的 `this` 就是 `func`。因此把 `Function.prototype.apply` 换成攻击者的函数后，包装函数里 `oldCreateElement.apply(...)` 一执行，攻击者的函数里 `this === oldCreateElement`。
- **还原**：`Function.prototype.apply = function(){ Document.prototype.createElement = this; }`；然后 `document.createElement('a')`（非 iframe 元素名，走包装的转调分支）→ 捕获 `this`（oldCreateElement）写回 `Document.prototype.createElement` → 从此 `document.createElement` 恢复原生。
- **为什么有效**：内建函数对象挂共享的原型上，防御脚本若没冻结 Function.prototype，攻击者可先改 `Function.prototype.apply`；包装函数为了复用原实现必然保留原函数引用并以 apply/call 调用，等于把这个原函数经一条攻击者可劫持的通道交了出去。
- **本文目标中的失效说明**：沙箱随后又用循环 `['Document','Element','Node'].forEach(k => Object.keys(window[k].prototype).forEach(key => { if (window[k].prototype[key] instanceof Function) window[k].prototype[key] = noop }))` 把所有 Document/Element/Node 原型上的函数（包括这个 createElement 包装）统一置 noop；包装函数本身被覆盖后，调用 createElement 不会再走到内层 apply，劫持 apply 便捕获不到 oldCreateElement，该路径被堵死（confidence medium 原因）。
- 本质：防御层“包装 + apply/call 转调”模式会把原函数经可被覆写的全局原型方法暴露给同页面脚本。

## 触发条件

- 防御/沙箱以「包装函数 + 内部 oldFn.apply(...) 或 oldFn.call(...) 转调」方式重写原生方法（如 createElement），且未冻结 `Function.prototype`、也未在之后把包装函数再覆盖/置空；
- 攻击者能先于包装函数被触发前覆写 `Function.prototype.apply`（同页面 JS 上下文内）；
- 攻击者能调用该包装函数并触发转调分支（如 `document.createElement('a')` 为非 iframe 元素名）。

## 利用步骤

1. 读被 hook 的 createElement 包装代码，确认内部以 `.apply(` 或 `.call(` 转调原函数（如 `oldCreateElement.apply(document, [a, ...args])`）。
2. 覆写 `Function.prototype.apply` 捕获 this：`Function.prototype.apply = function(){ Document.prototype.createElement = this; };`
3. 调一次非 iframe 参数的 `document.createElement('a')` 触发包装函数内的 apply。
4. 此时 `Document.prototype.createElement` 已还原为原生；`document.createElement('iframe')` 正常返回 iframe，继续后续（如 iframe 新 realm 原生 toString 读函数源码，见关联卡）。
5. 如需恢复 apply 自身，可在捕获 this 后保存原 apply 并写回。

## PoC

```javascript
// 沙箱的包装（原文示意）：
// const oldCreateElement = Document.prototype.createElement;
// Document.prototype.createElement = (a, ...args) => {
//     if (a !== 'iframe' && a !== 'frame')
//         return oldCreateElement.apply(document, [a, ...args]);
//     return 'Whooops';
// };

Function.prototype.apply = function() {
    Document.prototype.createElement = this;   // this === oldCreateElement
};
a = document.createElement('a');               // 触发包装内部 oldCreateElement.apply(...)
ifr = document.createElement('iframe');        // 已恢复原生，可正常创建 iframe
ifr.srcdoc = '\x3cscript\x3eparent.result = Function.prototype.toString.call(parent.get_secret)\x3c/script\x3e';
document.head.append(ifr);
```

## 变体与关联

- **变体**：同理可覆写 `Function.prototype.call`（若包装用 `oldFn.call(thisArg, ...)` 转调）；可捕获其它被包装原生函数（appendChild、window.open 等）；若包装函数内直接闭包调用原函数（`oldFn(...)`，不经 apply/call）则此招无效。
- **关联**：[[web-generic-xss-sandbox-tostring-hook-bypass-iframe-realm-uneval-tosource]]（还原 createElement 后建 iframe 新 realm 读函数源码）、[[web-generic-xss-sandbox-document-all-innerhtml-hook-miss-body]]（同一沙箱中另一个绕过 createElement hook 的方式）、[[web-generic-xss-iframe-contentwindow-native-alert-override-origin-inheritance]]（iframe 新环境取未被覆盖原生函数）。
- **边界**：若沙箱冻结/锁死 Function.prototype（writable:false）、用 Proxy 包装而非转调、或在包装后又把原型方法统一置 noop（本文目标即如此），该手法失效。

## 检测与防御

- **防御**：不要用「包装 + apply/call 转调」的方式做客户端核心防护；若必须包装，用闭包内直接调用或 `Object.freeze(Function.prototype)` 降低被劫持面——但客户端 JS 防护本质上可被绕过，应在服务端做真正的安全边界。
- **检测**：页面存在对 Document/Element/Node 原型批量 `instanceof Function` 绑定/置空等逻辑；可在 console/扩展检查 `Function.prototype.apply` 是否被替换。
