---
id: web-generic-xss-hash-source-innerhtml-documentwrite-eval-sinks
title: DOM XSS 源到汇基础：location.hash 直入 innerHTML / document.write / eval 的三种 payload（#<svg/onload>、<script>、单引号闭合）
type: scenario
domain: web
path: web/generic/xss
technique: dom-xss-hash-source-innerhtml-documentwrite-eval-sink
tags:
- xss
- dom-xss
- location-hash
- innerhtml
- document-write
- eval
- localstorage
- javascript
- client-side
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-16'
verification:
  verified_by: V1317
  verified_at: '2026-12-16T01:36:10+08:00'
  notes: '已对照原文全文与12张图片核对：img06 location.hash→#<svg/onload=alert(1)>→innerHTML 弹窗、img08 document.write #<script>alert(''酸菜鱼'')</script>、img09 eval 单引号闭合 #'',alert(1);// 注释、img10/11 localStorage→<img src=xx onerror=alert(1)>→innerHTML，以及 img07 innerHTML/innerText/outerHTML 区别图均与原文一致；原文为入门综述、基础 payload 由卡片整理；原文未给组件版本，无 affected_versions、cve 为空正确；未执行 PoC。'
url: /docs/web/generic/xss/web-generic-xss-hash-source-innerhtml-documentwrite-eval-sinks/
draft: false
kb_aliases:
- DOM XSS 常见源汇
- location.hash innerHTML XSS
- document.write hash XSS
- eval location.hash 单引号闭合
- localStorage innerHTML DOM XSS
- DOM XSS 基础 payload
---

## 一句话结论

页面 JS 把 `location.hash` 等可控源直接写入 `innerHTML`、`document.write` 或拼进 `eval` 字符串时，不需要服务端反射就能执行 JS：`innerHTML` 用 `#<svg/onload=alert(1)>`、`document.write` 用 `#<script>alert(1)</script>`、单引号字符串拼接的 `eval` 用 `#',alert(1);//`；hash 不发送给服务器，天然绕过服务端过滤与 WAF，来自 localStorage/SessionStorage/Cookies 的值写入 innerHTML 时则用 `<img src=xx onerror=alert(1)>`。

## 原理

- **DOM XSS 的三大优势**：`location.hash`（`#` 片段）不会被发到服务器，WAF 与访问日志看不到；`location.search` 部分参数也可放在 `?` 后由 JS 读取；长度不受服务端限制；用 Cookie/localStorage 作为源的 DOM XSS 隐蔽且持久。
- **innerHTML sink**：

```js
let hash = location.hash;
if (hash.length > 1) {
    let hashValueToUse = unescape(hash.substr(1));
    let msg = "Welcome <b>" + hashValueToUse + "</b>!!";
    document.getElementById("msgboard").innerHTML = msg;
}
```

  `innerHTML` 把字符串按 HTML 解析并设置内容，`<svg/onload=alert(1)>` 等标签或事件属性会执行；与之相对 `innerText` 会把 HTML 标签当普通文本不执行，`outerHTML` 同样会重写节点（写标签同样要处理编码）。

- **document.write sink**：`document.write(hash)` 把 hash 内容直接写进文档流，`<script>alert('...')</script>` 直接执行。
- **eval sink**：`eval("var x = '" + location.hash + "'")` 中 hash 被拼进单引号字符串字面量，提交 `#',alert(1);//` 会闭合字符串、调用 alert，`//` 注释掉原来的尾部引号。
- **特殊取值源**：`localStorage`、`SessionStorage`、`Cookies` 里存的值常被认为来源可信未做处理，被取出写进 innerHTML 即存储型 DOM XSS（`<img src=xx onerror=alert(1)>`）；`document.referrer`、`window.name`、`postMessage` 也是常见源，只是触发方式不同（referrer 需从上一页进入）。
- **为什么成立**：所有数据流都在浏览器端完成，服务端输出编码、参数过滤都看不到这些输入；只要 sink 按 HTML/JS 语法解析，未编码的 payload 就会被执行。

## 触发条件

- 前端存在「可控源 → 危险 sink」数据流：源为 location.hash/search、localStorage/sessionStorage/cookies、document.referrer、window.name、postMessage 等；sink 为 innerHTML/outerHTML/document.write/eval/setTimeout/setInterval 等。
- 中间没有上下文编码（HTML 实体编码）或安全的属性赋值（textContent/value）。
- 无 CSP 禁止内联脚本。

## 利用步骤

1. 读前端 JS，定位读取源与使用位置（sink）：看是否 `location.hash` → innerHTML / document.write / eval 拼接。
2. innerHTML：`#<svg/onload=alert(1)>`（或 `<img src=x onerror=alert(1)>`），注意 `unescape` 场景无需 URL 编码。
3. document.write：`#<script>alert(1)</script>`。
4. eval 单引号拼接：`#',alert(1);//`（双引号拼接则 `#",alert(1);//`）。
5. 存储源（localStorage/cookie 写入 innerHTML）：把 `<img src=xx onerror=alert(1)>` 存进该值后访问页面。
6. 验证弹窗后可换读取 cookie/同源请求等载荷。

## PoC

```text
# location.hash → innerHTML
http://target/js/dom.html#<svg/onload=alert(1)>

# location.hash → document.write
http://target/js/dom.html#<script>alert('x')</script>

# eval("var x = '" + location.hash + "'") 单引号闭合
http://target/js/dom.html#',alert(1);//

# localStorage / cookie → innerHTML（domgo 练习）
payload = <img src=xx onerror=alert(1)>
```

```js
// 三种典型脆弱代码
document.getElementById("msgboard").innerHTML = "Welcome <b>" + unescape(location.hash.substr(1)) + "</b>!!";
document.write(location.hash.slice(1));
eval("var x = '" + location.hash + "'");
```

## 变体与关联

- 变体：sink 还可换 `outerHTML`、`insertAdjacentHTML`、jQuery `.html()`、`setTimeout/setInterval` 字符串参数、`location.href`（伪协议）；innerHTML 若被 DOMPurify 等清洗则转入 mXSS/绕过类卡。
- 变体：源可换 `location.search`、`document.referrer`、`window.name`、`postMessage` 的 event.data。
- 关联：[[web-generic-xss-hash-route-param-jquery-html-sink]]（hash 路由参数进 jQuery .html 的具体案例）、[[web-generic-xss-dom-js-scheme-navigation-sink]]（导航 sink 的 javascript:）、[[web-generic-xss-html-entity-decode-innerhtml-support]]（innerHTML 实体解码相关）。
- 边界：sink 使用 `textContent`/`value` 等安全赋值、输出做 HTML 实体编码、CSP 禁止内联事件时失效。

## 检测与防御

- 检测：前端源码审计 `location.hash/search/localStorage → innerHTML/document.write/eval` 数据流；浏览器 CSP 报告；请求/页面中出现 `<svg/onload`、`onerror=`、`<script>` 等特征（但 hash 部分不入服务端日志需前端监控）。
- 防御：优先 `textContent`/`innerText` 赋值；必须写 HTML 时用成熟清洗库（DOMPurify）并做上下文编码；避免 eval 与字符串拼接执行；对 localStorage/cookie 来源同样视为不可信；部署 CSP。
