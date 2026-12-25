---
id: web-generic-xss-implicit-global-whitelist-bypass-window-open
title: '隐式全局变量使前端白名单校验失效：未声明的 page 被赋值为 location.hash，window.open 打开 javascript: URI 触发 XSS'
type: scenario
domain: web
path: web/generic/xss
technique: implicit-global-variable-whitelist-bypass-navigation-xss
tags:
- xss
- dom-xss
- javascript-uri
- client-side
- variable-scope
- whitelist-bypass
- code-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-14'
verification:
  verified_by: V1197
  verified_at: '2026-12-14T00:05:08+08:00'
  notes: 已对照原文案例1与图片01核对，未声明page成为隐式全局、白名单只影响Content.page、执行处window.open打开javascript伪协议与原文一致；挑战题出处未写入卡片
url: /docs/web/generic/xss/web-generic-xss-implicit-global-whitelist-bypass-window-open/
draft: false
kb_aliases:
- 变量升级 XSS
- 未声明变量全局污染
- 前端白名单绕过 XSS
- window.open javascript 伪协议
- Fake Protect
- 非严格模式隐式全局
---

## 一句话结论

前端用 `const whiteList` 对 `location.hash` 做页面白名单校验，但赋值写成 `page = location.hash.slice(1)`（未用 var/let/const 声明），非严格模式下创建了全局 `page`；白名单只影响 `Content["page"]`，而执行处 `page ? loadPage(page) : loadPage(Content.page)` 优先读取全局 `page`，于是 `window.open` 直接打开未经校验的 `javascript:` URI，白名单形同虚设，形成 DOM XSS。

## 原理

- **隐式全局变量**：非严格模式下给未声明的标识符赋值，会在全局对象上创建属性（浏览器中即 `window.page`）。`page = location.hash.slice(1)` 因此把原始 hash 值（未经白名单判断）固定写入全局。
- **校验与执行读取了不同变量**：白名单分支只在命中时执行 `window.page = page`，未命中时仅设置 `Content["page"]="404.html"`；但执行处先判断全局 `page`——它永远为真（hash 非空时），于是 `loadPage(page)` 用原始 hash 调用 `window.open`，`Content.page` 的兜底永远轮不到。
- **javascript: 伪协议**：`window.open("javascript:alert(1)")` 会把 URI 后续内容当作脚本在窗口上下文执行（伪协议不是网络请求），与站点同源，可读取 DOM/Cookie、发起同源请求。
- **为什么是开发者“自己给自己写 XSS”**：防护逻辑本身没问题（有白名单、有兜底页），但漏写声明符导致变量作用域升级，使防护分支与执行分支不再操作同一个值；这类“变量升级”在 JS 里非常常见（for 循环中 `var i`、with 块内赋值同理）。
- **触发条件**：页面非严格模式、代码使用未声明变量、hash 值进入导航 sink（window.open/location）。

## 触发条件

- 前端代码从 `location.hash`（或 search）取值并赋给未声明变量，同时存在白名单/校验逻辑。
- 执行处（`window.open`、`location.href`、`location.assign` 等导航 sink）读取该变量或另一个未经校验的值。
- 页面未启用严格模式（`"use strict"`/ES module），也未用 ESLint 等阻止未声明变量。
- 攻击者可构造页面 URL 的 hash 部分（诱导受害者打开链接）。

## 利用步骤

1. 阅读前端代码，确认存在“先赋值未声明变量、后做白名单判断、再按变量导航”的模式。
2. 构造 hash 为 javascript: 伪协议：`poc.html#javascript:alert(1)`（必要时 URL 编码为 `javascript:alert%601%60` 或 `javascript:alert(document.domain)`）。
3. 打开链接，脚本把 hash 值写入全局 `page`；白名单未命中但 `page` 为真，执行 `window.open(page)`。
4. 浏览器执行 `javascript:` 代码，弹窗/窃取 Cookie/发起同源请求。

## PoC

```html
<script>
  const whiteList = ['index.html','404.html','hpdoger.html'];

  function init(){
      const Content = new Object();
      Content["title"] = "XSS Demo";
      page = location.hash.slice(1);          // 未声明 → 隐式全局

      if(!whiteList.includes(page)){
        Content["page"] = "404.html";         // 白名单只影响 Content
      }else{
        window.page = page;
      }
      return Content;
  }

  function loadPage(page){
      window.open(page);                       // 打开未校验的全局 page
  }

  let Content = init();
  alert(Content["title"]);
  page?loadPage(page):loadPage(Content.page);
</script>
```

```text
访问：/poc.html#javascript:alert(1)
控制台确认：page === "javascript:alert(1)"（隐式全局），随后 window.open 执行脚本。
```

## 变体与关联

- 变体：把 sink 换成 `location.href = page`、`location.assign(page)`、`iframe.src=page`、`form.action=page`，同样可执行 `javascript:`；见 [[web-generic-xss-dom-js-scheme-navigation-sink]]。
- 变体：未声明变量在 `with` 块内赋值同样会升级到全局（块内对象缺少该属性时），可改写全局 `location` 直接跳转，见 [[web-generic-xss-with-scope-escalation-global-location]]。
- 关联：[[web-generic-xss-dom-clobbering-window-name-collision]]（另一种“前端校验与实际取值不一致”的 DOM 技巧）。
- 边界：严格模式/模块脚本下未声明赋值直接抛 ReferenceError；开启 ESLint no-undef 可提前发现；对导航目标做 http/https/相对路径白名单后 javascript: 失效。

## 检测与防御

- 检测：代码审计关注“赋值给未声明标识符”与“白名单判断后仍使用原始变量”的组合；前端监控 `window.open`/`location` 出现 `javascript:` 的调用；CSP 报告 inline script 执行。
- 防御：全部脚本启用严格模式或 ES module；用 let/const 声明所有变量并配 ESLint no-undef；导航前对 URL 做协议白名单（只允许 http:/https:/相对路径）；对 hash 输入做校验后再使用，并保证校验与执行读取同一变量。
