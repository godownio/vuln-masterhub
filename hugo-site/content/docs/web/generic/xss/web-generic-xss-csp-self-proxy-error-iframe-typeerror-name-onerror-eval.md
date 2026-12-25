---
id: web-generic-xss-csp-self-proxy-error-iframe-typeerror-name-onerror-eval
title: 严格 CSP（script-src 'self'）下的无括号 XSS：同源反代错误页 iframe 不带 CSP 头，覆写 TypeError.prototype.name 把报错信息变成代码，经 onerror=contentWindow.eval 在 iframe 域执行
type: scenario
domain: web
path: web/generic/xss
technique: csp-self-proxy-error-page-iframe-typeerror-name-onerror-eval
tags:
- web
- xss
- csp
- csp-bypass
- no-parentheses
- typeerror
- onerror
- iframe
- reverse-proxy
- dom
- js
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V991
  verified_at: '2026-11-21T16:34:33+08:00'
  notes: 已对照原文与12张图片逐张核对：严格CSP script-src self、字符集[a-zA-Z$_=.u007f-uffff]、%26cb==alert回调改造、innerHTML→innerText注入链、反代/%GG 400与/%2f 404错误页无CSP头、about:blank继承父CSP、i.onload=atob触发TypeError、覆写TypeError.prototype.name把报错变代码、onerror=i.contentWindow.eval在iframe域执行、Chrome的Uncaught前缀与Firefox差异及var Uncaught//多语言payload（-alert(top.secret);var Uncaught//，secret=1337）、替代解i.onload=setTimeout+i.Event.prototype.toString/flags，均与原文及截图一致；confidence medium与翻译版省略%26cb前置细节相符；dedup仅自身命中，iframe name eval、CSP staged eval等为不同链；无CVE与受影响版本，未设版本
url: /docs/web/generic/xss/web-generic-xss-csp-self-proxy-error-iframe-typeerror-name-onerror-eval/
draft: false
kb_aliases:
- 无括号 XSS 任意代码执行
- 严格 CSP 绕过
- TypeError.prototype.name 载荷
- onerror contentWindow.eval
- 反向代理错误页 CSP 绕过
- innerHTML innerText HTML 注入链
- U+2028 U+2029 行终止符
- harderxss 挑战解法
---

## 一句话结论

在 `default-src 'self'; script-src 'self'` 的严格 CSP 且注入字符集受限（无括号、无引号、无数字，如 `[a-zA-Z$_=.\u007f-￿]`）的条件下，仍可通过四段拼接实现任意 XSS：用 `innerHTML→innerText` 链注入 HTML；把同源反向代理对畸形 URL 的 4xx 错误页（由代理直接生成、不带应用层 CSP 头）放进 iframe 当作"无 CSP 执行域"；给 iframe 挂 `onload=atob` 触发 TypeError，并覆写 `TypeError.prototype.name` 让报错信息前缀变成攻击者代码；最后 `onerror=i.contentWindow.eval` 把整条报错信息交给 iframe 域 eval，`var Uncaught//` 同时吸收 Chrome 的 `Uncaught ` 前缀与尾部原生报错文本，Chrome/Firefox 同一 payload 生效。

## 原理

- **严格 CSP 挡掉常规路径**：`script-src 'self'`（无 `'unsafe-inline'`、无 `'unsafe-eval'`）会拒绝内联 `<script>`、`on*` 属性以及 `eval("...")`/`Function("...")()` 这类字符串求值。因此不能直接写 `alert()`，也不能直接 eval 字符串，必须找到"被 CSP 视为同源脚本资源"或"根本不受该 CSP 管辖的文档"来执行代码。
- **无括号/受限字符集下的基础原语**：`location=name` 会把 `window.name` 当作 URL 导航（`window.name` 可设为 `javascript:alert()` 这类 URL），从而在完全不写括号调用的情况下执行外部预置代码；U+2028（LINE SEPARATOR）与 U+2029（PARAGRAPH SEPARATOR）在 JS 中是 LineTerminator，可替代分号分隔语句，如 `eval('x=123 alert(x)')` 会先赋值再弹窗（分号不在允许字符集时非常关键）。
- **HTML 注入链**：RenwaX23 的无括号技巧 `document.body.innerHTML = location.search; document.body.innerHTML = document.body.innerText;`——先把 URL 中的 HTML 片段解析进 DOM，再把渲染后的 `innerText` 重新赋给 `innerHTML` 触发二次解析；原文挑战中 `location`/`window.name` 被限制，预期改用 `document.referrer`，最终 payload 用 `<img/id="x"title="alert(top.json.secret)">` 经该链落地。
- **CSP 的盲区在错误页**：CSP 头是随响应下发的，只约束"带该头的文档"。同源反向代理对畸形请求往往在转发到后端之前就直接返回错误：`/%2f` 返回 404、`/%GG` 因无法做 URL decode 返回 400 Bad Request。这些错误响应由代理生成，不含应用层 `Content-Security-Policy` 头，加载到 iframe 后就是一个同源、却没有 CSP 的文档——在其中 `eval` 不受限制。
- **必须等 iframe 真正加载**：刚注入的 iframe 是 `about:blank`（空文档），空文档继承父文档 CSP，此状态下 `eval` 仍会被拦；且 `contentWindow` 必须等到同源文档加载完成才指向目标 realm。因此要利用 iframe 的 `onload` 时机，而不是立即 eval。
- **把报错信息改造成代码**：`i.onload=atob` 让 `atob` 以 iframe 元素为 `this` 被调用（元素未实现 Window 接口），抛出 TypeError；浏览器随后把 `ErrorEvent` 传入 `window.onerror`，其 `message` 为 `err.name + ': ' + err.message`（Firefox）或 `'Uncaught ' + err.name + ': ' + err.message`（Chrome）。覆写 `TypeError.prototype.name = "-alert(top.secret);var Uncaught//"` 后，报错信息以攻击者可控的代码开头；把 `onerror` 设为 `i.contentWindow.eval`，这条错误信息字符串就作为第一个参数在 iframe 域（无 CSP）中被 eval。
- **一份 payload 兼容两浏览器**：`var Uncaught` 会被提升（hoisting），所以 Chrome 的 `Uncaught -alert(top.secret)` 会被解析为 `undefined - alert(top.secret)`（alert 照常执行，随后 `var Uncaught` 声明完成）；Firefox 没有 `Uncaught ` 前缀，开头的 `-alert(top.secret)` 是合法一元表达式直接执行；两种情况下 `//` 都把后面的原生报错文本注释掉。`-` 让 payload 在语句位置合法，`var Uncaught//` 同时消解前缀差异与尾部残留。

## 触发条件

- CSP 为 `default-src 'self'; script-src 'self'`（或 `script-src 'self'`），内联脚本与字符串求值被禁止，且页面没有 nonce/hash 收窄到可挡同源资源。
- 攻击者能在目标页注入 HTML/脚本片段（原文挑战为受字符集 `[a-zA-Z$_=.\u007f-￿]` 约束的注入点，需先通过回调参数等机制进入可拼接位置，如原文的 `%26cb==alert`）。
- 同源反向代理存在"畸形 URL 直接返回、不进后端渲染、不带应用 CSP 头"的错误响应（`/%GG` 400、`/%2f` 404 等）；这是整条链成立的关键前提。
- iframe 加载的文档与父页同源（本例即同源错误页），否则 `contentWindow.eval` 会被同源策略拒绝。
- 目标浏览器为 Chrome 或 Firefox（两者的报错前缀差异已由多语言 payload 处理）；页面未使用 Trusted Types 等额外限制阻断 `innerHTML` 注入。

## 利用步骤

1. 确认 CSP 与注入边界：页面响应头为严格 `script-src 'self'`，测试允许字符集（原文为 `[a-zA-Z$_=.\u007f-￿]`，无括号/引号/数字/分号），并确认能改写回调处理（原文第一步 `?t=%26cb%3D%3Dalert`，把回调方法导向 `alert`）。
2. 探测反代错误页：请求 `/%2f`、`/%GG` 等，确认返回 404/400 且响应无 CSP 头，同时确认是代理直接产生（不经过应用模板）。
3. 注入 iframe 指向错误页：`document.body.innerHTML="<iframe id=i src=%GG>"`，让同源、无 CSP 的 400 文档成为 iframe 内容。
4. 挂载触发与载荷：`i.onload=atob`（触发 TypeError）、`onerror=i.contentWindow.eval`（错误信息进入 iframe 域 eval）、`TypeError.prototype.name="-alert(top.secret);var Uncaught//"`（报错前缀即 payload）。`onload` 在 iframe 加载完成后才触发，此时 `contentWindow` 已指向无 CSP 的同源错误文档。
5. 最终 payload 在 iframe 域执行 `-alert(top.secret);var Uncaught//: 'atob' called ...`，弹出目标机密（原文挑战为 `top.secret`），完成严格 CSP 下的任意 XSS；`secret=1337` 为挑战里的验证变量。

## PoC

```javascript
document.body.innerHTML="<iframe id=i src=%GG>"
i.onload=atob
onerror=i.contentWindow.eval
TypeError.prototype.name="-alert(top.secret);var Uncaught//"
secret=1337
```

```javascript
// 辅助验证：eval 可脱离 this 调用，setTimeout 不行（后者需要 Window this）
eval.call({}, 'console.log(/1337/)')      // 输出 /1337/
setTimeout.call({}, 'console.log(/1337/)') // Uncaught TypeError: 'setTimeout' called on an object that does not implement interface Window.
```

## 变体与关联

- 变体（原文替代解）：不用 eval，改在 iframe 加载前给命名窗口挂 `onload=setTimeout`，并覆写 `i.Event.prototype.toString=RegExp.prototype.toString`、`i.Event.prototype.flags="-alert(top.secret)"`，使事件对象被字符串化为 `/undefined/-alert(top.secret)` 这类合法表达式，由 `setTimeout` 的字符串求值执行；注意直接把 `i.contentWindow.setTimeout` 当 `onerror` 用时其内部 eval 仍受调用方 CSP 约束而失败，只有在同源 iframe 的窗口上下文里才成立。
- 变体（无 CSP 的受限环境）：`location=name` 配合 `window.name='javascript:alert()'` 即可无括号执行；U+2028/U+2029 可替代分号，把多条语句塞进单行求值字符串。
- 关联：[[web-generic-xss-javascript-url-char-filter-throw-onerror-tostring]]（同样利用 window.onerror 与 toString/类型转换在括号被过滤时执行，但该卡是 `throw` + `onerror=alert` 直接调用，本卡是"报错信息即代码"并在 iframe 域 eval，且叠了 CSP 绕过）、[[web-generic-xss-csp-self-callback-perload-char-limit-staging]] 与 [[web-generic-xss-csp-unsafe-eval-name-externalized-staged-eval]]（同为 `script-src 'self'` 下的 CSP 绕过，但走同源回调脚本分片，本卡走反代错误页 iframe）、[[web-generic-xss-js-regex-dot-line-terminator-u2028-u2029-filter-bypass]]（U+2028/U+2029 的另一用法）、[[web-generic-xss-iframe-name-eval-name-length-limit]]（iframe name 作为载荷通道）。
- 边界：原文是面向挑战环境的翻译版 writeup，挑战的注入/回调改造细节被大幅压缩，`%26cb==alert` 等前置步骤只给出结论；不同反代（Nginx/HAProxy/CDN）对畸形 URL 产生错误页的行为与是否带安全头差异很大，需实际探测；Chrome/Firefox 的报错文案不同，其他浏览器需重新适配前缀与 `TypeError` 行为。

## 检测与防御

- 检测：页面出现 `document.body.innerHTML=location.search`/`innerText` 二次赋值、`TypeError.prototype.name` 覆写、`onerror=` 指向 `contentWindow.eval`/`setTimeout`、`<iframe src=/%GG>` 等畸形同源 URL；反代日志中大量 400/404 畸形路径请求后紧跟同源 document 请求。
- 修复：CSP 必须由反向代理/CDN 对所有响应统一下发，包括代理自己生成的 400/404/5xx 错误页；不要让错误响应绕过安全头。
- 加固：优先用 nonce/hash + `strict-dynamic` 收窄 `script-src`；启用 Trusted Types 禁止 `innerHTML` 字符串赋值；不要用字符集黑名单当安全边界（它只提高利用成本）；对 `frame-src`/同源 iframe 做限制并不能替代正确的 CSP 覆盖；监控 `TypeError.prototype` 等内建原型的运行时篡改告警。
