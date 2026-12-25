---
id: web-generic-inpage-script-builtin-hook-js-secret-interception
title: 前端 JS 文件里的敏感数据不因作用域而安全：同页攻击者脚本（扩展注入 script 标签/XSS）覆写 fetch、Object.prototype setter 与 Array 迭代器钩子，截获 IIFE/严格模式内的 API key
type: scenario
domain: web
path: web/generic
technique: inpage-script-builtin-hook-secret-interception
tags:
- web
- javascript
- client-side
- builtin-hook
- fetch-override
- prototype-setter
- symbol-iterator
- secret-leak
- browser-extension
- iife
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1427
  verified_at: '2026-12-20T14:25:07+08:00'
  notes: 已对照原文核对：三种同页钩子（覆写 window.fetch 读 options.body；Object.prototype.__defineSetter__/__defineGetter__ 截获 api_key 属性赋值且业务无感；覆写 Array.prototype[Symbol.iterator] 在 for...of 时拿到整个数组）与原文示例代码一致；原文对全局 var/严格模式/IIFE/块作用域的说明以及『内容脚本无法共享页面 window、需注入 script 标签』的表述均准确。dedup_review 核对成立：既有 XSSI 卡是攻击者页面 <script src> 跨域包含受害者动态 JS 的场景，本卡是同页脚本注入（扩展注入 script/XSS）场景下针对业务脚本运行期使用的密钥，入口与前提不同且两卡互链，保留；dedup 除自身外 top 为 related（cosine 0.8944），非同一利用链。原文无组件版本，未设 affected_versions；无 DoS。
url: /docs/web/generic/web-generic-inpage-script-builtin-hook-js-secret-interception/
draft: false
kb_aliases:
- JS 文件敏感信息窃取
- 覆盖 fetch 窃取 API key
- __defineSetter__ 截获属性赋值
- Symbol.iterator 窃取敏感数组
- IIFE 与严格模式不保护密钥
- 浏览器扩展注入脚本共享 window 窃取
- 同页脚本钩子截获前端变量
---

## 一句话结论

把 API key 等敏感数据写进前端 JS 文件，即使放进 IIFE + `"use strict"` + 函数/块作用域局部变量也挡不住同页、先于目标脚本执行的攻击者脚本：覆写 `window.fetch` 可直接读到发出的请求体，在 `Object.prototype` 上 `__defineSetter__` 可截获任何 `obj.api_key = …` 的属性赋值（再用 `__defineGetter__` 让业务照常读取），覆写 `Array.prototype[Symbol.iterator]` 可在 `for...of` 时拿到整个敏感数组——数据只要「被使用」就会经过可覆写的全局内置。

## 原理

- **作用域只防「按名字直接读」**：全局 `var`/未声明赋值是 `window` 属性；函数作用域 `var`、ES6 `let/const` 块作用域的变量外部读不到；`"use strict"` 只禁止未声明变量（隐式全局），IIFE 只用于制造函数作用域避免污染全局命名空间。这些都不改变一个事实：敏感值最终必须被使用，而使用时经过的 `fetch`、`Object.prototype` 访问器、`Array.prototype[Symbol.iterator]` 都是全局共享、可被先执行的脚本改写的。
- **覆写 fetch**：`window.fetch = (url, options) => { … }` 后，外部脚本里的 `fetch('/api/v1/getusers', { method: 'POST', body: 'api_key=' + api_key })` 调用的就是攻击者的函数，`options.body` 里明文带着 key；可以原样转发或发往攻击者服务器。
- **原型 setter/getter**：`Object.prototype.__defineSetter__('api_key', fn)` 在该原型上装了访问器；任何普通对象在没有自有 `api_key` 时执行 `options.api_key = '<key>'` 都会触发 setter（属性写入沿原型链走访问器），fn 的 `value` 即敏感值；配套的 `__defineGetter__` 让后续读取 `options.api_key` 返回 `this._api_key`，业务代码无感。
- **自定义迭代器**：`Array.prototype[Symbol.iterator] = function () { /* this 即整个数组 */ }`；外部脚本 `for (let element of secretArray)` 会调用它，闭包内可访问整个 `secretArray` 并逐个返回值维持循环正常。
- **前提是「同 window 且先执行」**：攻击者脚本必须与目标脚本在同一页面上下文且被先定义。文章点名的现实途径是恶意浏览器扩展——内容脚本运行在隔离世界（isolated world），拿不到页面的 `window`，所以扩展特意把 `<script>` 标签注入 DOM 以共享页面 window；同理任何脚本注入点（XSS）也满足前提。
- **对开发者的含义**：前端 JS 里的秘密「谁都能看到」的根源不只是源码可读，更在于运行期可被钩子截获；文章结论是从服务器按需动态获取敏感数据，而不是写进 JS 文件。

## 触发条件

- 目标站把敏感数据（API key、token 等）写进前端 JS 文件并赋给变量（哪怕在 IIFE/严格模式/块作用域内）。
- 攻击者脚本能与目标脚本同页、同 window 且先于其执行：恶意浏览器扩展注入 `<script>` 标签到 DOM，或存在任意脚本注入点（XSS）。
- 目标脚本使用敏感值时经过可覆写的全局内置：`fetch`/XHR、普通对象属性赋值、`for...of`/数组方法遍历等。
- 不需要从外部按名字直接读到变量——只要它「被使用」，钩子即可拿到。

## 利用步骤

1. 读目标 JS（或前端源码）：确认敏感值的使用方式——拼进 `fetch` 请求体、赋给对象属性（`options.api_key = …`）、放进数组用 `for...of` 遍历。
2. 在目标脚本之前注入攻击者脚本（扩展注入 script 标签 / XSS），按使用方式覆写对应钩子：`window.fetch`、`Object.prototype.__defineSetter__`/`__defineGetter__`、`Array.prototype[Symbol.iterator]`（可三者全挂）。
3. 目标脚本运行时钩子触发，敏感值被记录并外带（信标/请求到攻击者服务器）。
4. 用窃得的 key 完成后续滥用（文章示例的 key 用于 `/api/v1/getusers` 的 POST body）。

## PoC

```js
// 攻击者脚本：须先于目标脚本执行，且与目标脚本同一 window
// 1) 覆写 fetch：截获请求体里的 api_key
window.fetch = (url, options) => {
  console.log(`URL: ${url}, data: ${options && options.body}`);   // 实际可改为外发到攻击者服务器
};

// 2) Object.prototype 上定义 setter/getter：截获 api_key 属性赋值
Object.prototype.__defineSetter__('api_key', function (value) {
  console.log(value);                 // 捕获
  return this._api_key = value;
});
Object.prototype.__defineGetter__('api_key', function () {
  return this._api_key;               // 让业务代码照常读取，不露馅
});

// 3) 覆写 Array 迭代器：for...of 时拿到整个敏感数组
Array.prototype[Symbol.iterator] = function () {
  let arr = this, index = 0;
  console.log(arr);                   // 捕获整个数组
  return { next: function () { return { value: arr[index++], done: index > arr.length }; } };
};

// 随后目标脚本在同页执行（扩展注入 <script> 或页面本身加载）：
// <script src="/static/secret.js"></script>
```

```js
// 目标脚本的三种典型写法（文章示例，敏感值用占位符）——都会被上面的钩子截获
(function () {
  "use strict";
  var api_key = "<API_KEY>";
  fetch('/api/v1/getusers', { method: "POST", body: "api_key=" + api_key });   // fetch 钩子截获
})();

(function () {
  "use strict";
  let options = {};
  options.api_key = "<API_KEY>";        // setter 钩子截获
  options.name = "Alice";
  options.endpoint = "get_user_data";
  anotherAPICall(options);              // getter 保证照常读取
})();

(function () {
  let secretArray = ["this", "contains", "an", "API", "key"];
  for (let element of secretArray) {    // 迭代器钩子截获整个数组
    doSomething(element);
  }
})();
```

## 变体与关联

- 关联：[[web-generic-xssi-dynamic-js-sensitive-data-prototype-hook]]（同一组钩子用于 XSSI 跨站场景：攻击者页面用 `<script src>` 跨域加载受害者动态 JS，钩子在攻击者页面执行；本卡是同组钩子在「同页脚本注入（恶意扩展/XSS）」场景下截获业务脚本运行期使用的密钥，并强调 IIFE/严格模式/块作用域不构成保护）。
- 变体：钩子面还可换成 `XMLHttpRequest.prototype.open/send`、`JSON.parse`、`console.log`、`setTimeout`、`Function.prototype.call`、`Array.prototype.forEach/map` 等目标脚本用到的任何内置。
- 变体：函数作用域内 `var x = …` 是局部绑定、不经原型链，setter 截不到（XSSI 卡已注明）；此时靠它在后续 fetch/迭代/属性赋值等使用点的钩子截获。
- 边界：攻击者脚本必须与目标脚本同 window 且先执行——扩展内容脚本默认在隔离世界，需注入 `<script>` 标签才能共享页面 window；同源策略不阻止同页脚本改写内置。

## 检测与防御

- 修复：不要把 API key/令牌等敏感数据写进前端 JS；敏感数据由服务端会话内接口按需返回并绑定用户与场景，密钥只放服务端。
- 检测：页面加载早期对 `window.fetch`、`Object.prototype.__defineSetter__`、`Array.prototype[Symbol.iterator]` 等原生对象的改写（完整性/基线比对）；可疑 `<script>` 标签注入。
- 防御：严格模式、IIFE、`const/let` 只能避免全局命名污染，不能保护机密；CSP `script-src` nonce/hash、SRI 可限制被注入脚本的执行，但挡不住已在同页执行的环境（如恶意扩展）；敏感操作必须在服务端鉴权。
