---
id: web-generic-xss-sandbox-tostring-hook-bypass-iframe-realm-uneval-tosource
title: '前端 XSS 沙箱重写 Function.prototype.toString 隐藏函数源码的绕过：同源 iframe（srcdoc / javascript: 伪协议）新 realm 取原生 toString 调 parent.get_secret 读源码，Firefox 用 uneval()/toSource()'
type: scenario
domain: web
path: web/generic/xss
technique: sandbox-tostring-hook-bypass-iframe-new-realm-native-tostring
tags:
- web
- xss
- sandbox
- tostring
- function-source
- iframe
- srcdoc
- javascript-uri
- firefox
- uneval
- tosource
- hook-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:30:20+08:00'
  notes: '已对照原文全文（无图）核对：Function.prototype.toString=noop 隐藏 get_secret 源码、srcdoc 与 javascript: 伪协议两种同源 iframe 新 realm 原生 toString 调 parent.get_secret、load 捕获监听不起作用、Firefox uneval()/toSource() 旁路，均与原文一致；与 code-analysis-reverse-anti-debug-js-tostring-environment-bypass 为不同场景/目的/ PoC，dedup_review 成立。'
url: /docs/web/generic/xss/web-generic-xss-sandbox-tostring-hook-bypass-iframe-realm-uneval-tosource/
draft: false
kb_aliases:
- toString 被 hook 读函数源码
- iframe 新 realm 原生 toString
- srcdoc iframe 同源 toString
- javascript: 伪协议 iframe 同源
- uneval 读函数源码
- Function.prototype.toSource
- 隐藏函数源码绕过
---

## 一句话结论

前端沙箱把 `Function.prototype.toString = noop` 来阻止攻击者读到 `get_secret` 函数源码（其函数体含管理员专属敏感内容）；但 toString 只是被当前 realm 重写：新建一个**同源 iframe**（`srcdoc` 属性或 `src="javascript:..."` 伪协议都继承父文档 origin，可访问父域对象），新 realm 里 `Function.prototype.toString` 是浏览器原生未重写版本，iframe 内脚本执行 `parent.result = Function.prototype.toString.call(parent.get_secret)` 即直接拿到父页面函数源码。Firefox 还有免 iframe 的旁路：`uneval(get_secret)` 与 `get_secret.toSource()` 直接返回函数源码。

## 原理

- **沙箱为什么 hook toString**：flag 脚本在管理员 IP 下把敏感内容（admin.php 的 base64）写进 `function get_secret(){'...'}` 的函数体；`get_secret.toString()` 本可直接读出源码。沙箱 `Function.prototype.toString = noop` 后，任何 `f.toString()` 返回 undefined，源码被隐藏。
- **新 realm 的原生 toString**：内置原型属于每个 realm（每个窗口 / iframe 各有一份），重写当前窗口的 `Function.prototype.toString` 不影响新建 iframe 的窗口——iframe 新环境里有未被污染的 native `Function.prototype.toString`。
- **同源才能读 parent**：要读父页面对象 `parent.get_secret`，iframe 必须与父同源，否则被同源策略拦。两种造同源 iframe 的方式：
  - `iframe.srcdoc = '<script>parent.x = Function.prototype.toString.call(parent.get_secret)</script>'`：srcdoc 生成的文档继承父 origin；
  - `iframe.src = 'javascript:...'`：javascript: 伪协议文档在 iframe 中继承父文档 origin（与同源策略一致），脚本直接执行。
  - 原文 HTML 入参经 htmlspecialchars 转义，payload 用 `\x3c`、`\x6a\x61...` 等 JS 转义拼字符串，避免源码中直接出现 `<` 等字符。
- **新 realm 自己调用原生 toString**：脚本在 iframe 文档里执行，其 `Function.prototype.toString` 是原生；`.call(parent.get_secret)` 把 this 设为父页面的函数，返回该函数源码字符串，赋给 `parent.result` 让父页面拿出来。
- **为什么 load 监听拦不住**：沙箱在 document 上以捕获方式监听 `load`，在 `e.target.contentWindow` 把 `Function.prototype.toString` 置 noop；但 srcdoc 的内联脚本在 iframe 解析阶段、load 事件触发前就已执行完，监听器来不及动手。原文还指出该 load 防御在页面未加载完全时不起作用。
- **Firefox 特有旁路**：Firefox 的非标准 API `uneval(fn)` 返回对象的源代码表示（输入函数即函数源码）；以及 `Function.prototype.toSource()`（`fn.toSource()` 返回源码）。二者不走 `Function.prototype.toString`，toString 被重写后仍可读函数源码：`uneval(get_secret)`、`get_secret.toSource()`。
- **本质**：只在单个 realm 覆写内置原型不是安全边界——每个新 iframe/窗口都是独立 realm，自带未修改的内置方法；同源 srcdoc/javascript: iframe 让新 realm 仍可访问父文档对象。

## 触发条件

- 页面（XSS 沙箱）通过覆写当前 realm 的 `Function.prototype.toString`（或类似方法）隐藏函数源码，但目标函数对象仍可从父页面访问；
- 攻击者能注入脚本并创建 iframe（直接 `createElement('iframe')`，或绕过其 hook 如用 document.body.innerHTML 写 iframe，见关联卡；CSP 未用 frame-src 禁 iframe）；
- 目标浏览器允许 `srcdoc` 或 `javascript:` 伪协议 iframe 继承父文档 origin（文中 Chrome 成立，现代 Chrome/Firefox 亦然）；
- Firefox 旁路要求浏览器支持 `uneval` / `toSource`（Firefox 专有非标准 API，后续版本已逐步移除）。

## 利用步骤

1. 确认沙箱把 `Function.prototype.toString` 置为 noop（`get_secret.toString()` 无返回），目标函数挂在全局。
2. 创建同源 iframe：`ifr = document.createElement('iframe')`（若 createElement 被 hook，改用 document.body.innerHTML 等方式创建）；`ifr.srcdoc = '<script>parent.result = Function.prototype.toString.call(parent.get_secret)</script>'`，或 `ifr.src = 'javascript:parent.result = Function.prototype.toString.call(parent.get_secret)'`；append 到 document.head。
3. iframe 解析执行脚本，父页面 `result` 得到 get_secret 源码字符串。
4. Firefox 下可直接 `alert(uneval(get_secret))` 或 `alert(get_secret.toSource())`，无需 iframe。

## PoC

```javascript
// 方式一：srcdoc 同源 iframe（在父页面 payload 中执行）
ifr = document.createElement('iframe');
ifr.srcdoc = '\x3cscript\x3eparent.result = Function.prototype.toString.call(parent.get_secret)\x3c/script\x3e';
document.head.append(ifr);
```

```javascript
// 方式二：javascript: 伪协议 iframe 同源
ifr = document.createElement('iframe');
ifr.src = '\x6a\x61\x76\x61\x73\x63\x72\x69\x70\x74:parent.result = Function.prototype.toString.call(parent.get_secret)';
document.head.append(ifr);
```

```javascript
// Firefox 特有（无需 iframe）
alert(uneval(get_secret));
alert(get_secret.toSource());
```

## 变体与关联

- **变体**：在 iframe 新 realm 里直接执行任意逻辑并把结果写回 parent；CSP 限制内联脚本时需换 CSP 绕过（javascript: 伪协议同样受 script-src 约束）。
- **关联**：[[code-analysis-reverse-anti-debug-js-tostring-environment-bypass]]（同一「干净 iframe 取原生 toString」原语用于反调试 toString 检测绕过的场景，对比见 dedup review）、[[web-generic-xss-iframe-contentwindow-native-alert-override-origin-inheritance]]（iframe contentWindow/javascript: 源继承取未被覆盖原生函数）、[[web-generic-xss-sandbox-document-all-innerhtml-hook-miss-body]]（同文用 document.body.innerHTML 绕过 createElement hook 创建该 iframe）。
- **边界**：只绕过「当前 realm 属性被改」类 hook，不防浏览器/引擎级防护；需能创建 iframe 且未被 CSP frame-src/script-src 拦；Firefox uneval/toSource 属历史非标准 API，不能依赖在现行版本可用。

## 检测与防御

- **修复**：不要依赖在 JS 中覆写 `Function.prototype.toString` 隐藏源码——根本办法是不把敏感内容下发到非授权客户端（服务端鉴权判断），或至少不将其放在客户端可见的函数体里；如必须防读源码，需考虑同源 iframe 新 realm / 跨窗口调用等路径并非 toString 单点可挡。
- **检测**：页面存在 `Function.prototype.toString = noop` 类覆写；payload 出现 `srcdoc`、`javascript:` iframe、`Function.prototype.toString.call`、`uneval(`、`toSource(` 等特征。
