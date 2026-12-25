---
id: web-generic-xss-script-gadget-classes-taint-discovery
title: Script Gadget 绕过 XSS 防御：五类 gadget（字符串操作/元素创建/函数创建/JS 执行/表达式解析）与 DOM 污点分析半自动发现
type: scenario
domain: web
path: web/generic/xss
technique: script-gadget-five-classes-dom-taint-discovery
tags:
- xss
- waf-bypass
- sanitizer-bypass
- csp-bypass
- gadget
- script-gadget
- taint-analysis
- dom-xss
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1356
  verified_at: '2026-12-17T10:56:01+08:00'
  notes: 已对照原文全文核对：script gadget 五类分类（Polymer inner-h-t-m-l、createElement/jQuery、Underscore new Function、eval 等、Aurelia s.bind）与两示例 PoC、25 Million Flows Later 污点分析半自动发现及局限均与原文一致；原文无 CVE/版本；未在本机复现。
url: /docs/web/generic/xss/web-generic-xss-script-gadget-classes-taint-discovery/
draft: false
kb_aliases:
- script gadget 分类
- script gadgets
- XSS 防御绕过 gadget
- 代码复用攻击 Web
- 五类 gadget
- Polymer inner-h-t-m-l
- Aurelia s.bind 表达式
- Underscore 模板 Function gadget
- 25 Million Flows Later
- DOM 污点分析 gadget 发现
---

## 一句话结论

当页面存在 HTML 注入（如富文本）但被正则/字符匹配型 WAF、浏览器 XSS Filter、HTML Sanitizer（如 DOMPurify）或 CSP 拦截时，可复用页面已加载 JavaScript 库中的代码片段（script gadget）完成执行或绕过。论文把 gadget 分为字符串操作、元素创建、函数创建、JavaScript 代码执行、表达式解析五类；发现方式有手工查找与基于浏览器污点分析的半自动扫描。

## 原理

- **Gadget 定义**：与二进制 gadget 类似，指库中可被恶意输入触发并最终导向危险 sink 的代码片段。简单例子：`button.innerHTML = button.getAttribute("data-text")` 会把元素属性写入 `innerHTML`，构造 `<button id="mbutton" data-text="<img src=x onerror=alert(/xss/)>">a</button>` 即造成 XSS。
- **五类 gadget**：
  1. **字符串操作**：输入经变换后变成危险字符串。Polymer 的 `dash.replace(/-[a-z]/g, (m) => m[1].toUpperCase())` 把连字符转驼峰，`inner-h-t-m-l` 会变成 `innerHTML`；WAF 只按 `innerHTML` 明文匹配时可能被绕过。
  2. **元素创建**：`document.createElement(input)`、`document.createElement("script")`、`jQuery("<" + tag + ">")`、`jQuery.html(input)` 等在输入可控时直接创建标签甚至 script。
  3. **函数创建**：Underscore.js 模板 `new Function(settings.variable || 'obj', '_', source)` 间接编译执行构造出的代码。
  4. **JavaScript 代码执行**：`eval(input)`、`inputFunction.apply()`、`node.innerHTML = "prefix" + input + "suffix"`、`scriptElement.src = input`、`node.appendChild(input)` 等直接执行/加载输入的片段。
  5. **表达式解析**：前端框架模板引擎解析表达式执行。Aurelia 示例：`<div ref=me s.bind="$this.me.ownerDocument.defaultView.alert(1)"></div>` 触发代码执行。
- **为什么能绕过防御**：WAF 多对请求值/返回值做正则或字符匹配（看不到经库变换后的真实 sink 字符串，也看不到白名单 HTML）；HTML Sanitizer 基于 DOM 解析白名单（gadget payload 只用白名单标签/属性）；CSP 在 `unsafe-eval` 或 `strict-dynamic` 情况下可被库自身的求值/调用能力绕过。

## 触发条件

- 存在 HTML 注入点（例如富文本编辑器等允许任意 HTML 的应用）。
- 页面加载了含可利用代码片段的前端 JS 库/框架（jQuery、jQuery Mobile、AngularJS、Polymer、Aurelia、Underscore 等）。
- 防御形态为：正则/字符匹配型 WAF、浏览器 XSS Filter、基于 DOM 的 HTML Sanitizer（DOMPurify 等）、CSP（含 `unsafe-eval` 或 `strict-dynamic` 的情况）。

## 利用步骤

1. 识别页面加载的 JS 库及版本，对照五类 gadget 手工或工具扫描 sink（`innerHTML`、`eval`、`new Function`、模板表达式解析等）。
2. 选用不含 WAF 关键字、只用 sanitizer 白名单标签/属性的 DOM 结构驱动 gadget（如 `data-role=popup` + `id` 的 jQuery Mobile 示例、`ng-app` 模板的 AngularJS 示例）。
3. 在注入点放入 payload，观察是否执行/回连验证。
4. 半自动发现：基于浏览器的污点跟踪扫描站点（见“变体与关联”）。

## PoC

原文示例 PoC（各 gadget 详情见关联卡）：

```html
<div data-role=popup id='-->&lt;script&gt;alert(1)&lt;/script&gt;'>
</div>
```

```html
<div ng-app ng-csp>
  <div ng-focus="x=$event" tabindex=0>foo</div>
  <div ng-repeat="(key, value) in x.view">
    <div ng-if=key=="window">{{ value.alert = [1].reduce(value.alert, 'xss') }}</div>
  </div>
</div>
```

## 变体与关联

- **gadget 半自动发现**（基于 2013 CCS "25 Million Flows Later — Large-scale Detection of DOM-based XSS"）：在浏览器中对 `eval`、`document.write` 等敏感调用和 `innerHTML` 等敏感属性做污点跟踪，爬取 Alexa Top 5000 站点；当发现数据流入敏感 sink 时用预置攻击载荷尝试利用，成功即找到 gadget。局限：只分析第一级链接、未做用户交互与验证、验证时未考虑防御机制绕过。
- 关联：[[web-generic-xss-csp-unsafe-eval-jquery-mobile-popup-id-gadget]]（jQuery Mobile popup id gadget）、[[web-generic-xss-csp-angularjs-ng-csp-ng-focus-reduce-bypass]]（AngularJS 1.6.1 ng-csp 无 unsafe-eval 示例）。
- 边界：无 HTML 注入点、库版本已修复、sanitizer 严格拒绝非白名单属性、CSP 不信任页面库脚本时，相应 gadget 不成立。

## 检测与防御

- 防御：及时升级前端库；富文本输出用最新 HTML Sanitizer 并收紧属性白名单；CSP 用 nonce/hash 并谨慎开启 `unsafe-eval`/`strict-dynamic`；对自有前端库做 gadget 审计/扫描。
- 检测：WAF 告警中出现连字符形式属性名（`inner-h-t-m-l`）、模板指令属性（`ng-app`、`s.bind`）、异常 `data-role` 等；CSP 违规报告。
