---
id: web-generic-xss-csp-nonce-static-dom-xss-hash-css-attribute-exfil
title: CSP nonce 对纯静态 DOM XSS 无效：location.hash 不触发后端响应、nonce 不刷新，注入脚本仍可带合法 nonce；无脚本时用 CSS 属性选择器按前缀把属性（nonce 等）逐字符外带
type: scenario
domain: web
path: web/generic/xss
technique: csp-nonce-static-dom-xss-hash-css-attribute-exfil
tags:
- xss
- csp
- nonce
- dom-xss
- location-hash
- css-injection
- exfil
- browser
- csp-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1500
  verified_at: '2026-12-22T02:32:36+08:00'
  notes: 已对照原文（CSP 变迁一文）核对：nonce CSP 每次响应随机、location.hash 等纯前端输入不触发后端响应故 nonce 不刷新使纯静态 DOM XSS 绕过 nonce；CSS 属性选择器前缀外带示例与原文一致。dedup 与 nonce-base-uri/static-nonce-reuse/css 子串并行外带等卡区分成立。
url: /docs/web/generic/xss/web-generic-xss-csp-nonce-static-dom-xss-hash-css-attribute-exfil/
draft: false
kb_aliases:
- CSP nonce 静态 DOM XSS
- location.hash nonce 不刷新
- CSP nonce 缓存 绕过
- CSS 属性选择器 读取 nonce
- CSS selector attribute exfil nonce
- nonce CSP 无防范 DOM XSS
- 纯静态 XSS 绕过 nonce
- nonce 不刷新 绕过
---

## 一句话结论

CSP nonce（`script-src 'nonce-<随机串>'`）只对「每次后端响应都重新生成 nonce」的页面有效：如果站点存在由 `location.hash` 等纯前端输入驱动的 DOM XSS，攻击请求（fragment 不发送到服务端）不会触发后端新响应、页面与脚本来自缓存，nonce 不刷新，同一页面里注入的脚本（或复用页面既有带 nonce 的脚本）仍可带合法 nonce 执行，nonce CSP 形同虚设。原文还给出无脚本时的外带方式：注入 `*[attribute^="a"]{background:url("record?match=a")}` 这类 CSS 属性前缀选择器，命中就让页面发请求，逐字符读出页面属性（nonce、token 等）——页面只变了 CSS，属纯静态 XSS。

## 原理

- **nonce CSP 的防护模型**：后端每个响应生成随机 nonce，响应头写 `Content-Security-Policy: default-src 'self'; script-src 'nonce-{random-str}'`，页面每个可信 `<script nonce="{random-str}">` 带同一值；浏览器只执行 nonce 匹配的脚本。
- **前提是「每次响应都刷新」**：文章指出，现代浏览器的缓存/回退机制下，当页面不修改、不需要再次请求后端时浏览器可从缓存读取内容；`location.hash` 是典型例子——`#` 后的内容不发送到服务端。如果 JS 存在操作 `location.hash` 导致的 DOM XSS，这类攻击请求不经过后端，nonce 就不会刷新。
- **纯静态 DOM XSS 使 nonce 失效**：nonce 不刷新 → 本次页面上下文里 nonce 值保持可用，DOM XSS 注入的脚本/改写原有带 nonce 的脚本即可执行。原文引 2016-12 一篇「用 DOM XSS 绕过 CSP nonce」研究文章的结论：Nonce CSP 对纯静态的 DOM XSS 几乎没有防范能力。
- **CSS 属性选择器外带（无需 JS）**：原文给出的新攻击方式——
  ```css
  *[attribute^="a"]{background:url("record?match=a")}
  *[attribute^="b"]{background:url("record?match=b")}
  *[attribute^="c"]{background:url("record?match=c")}
  ```
  当某元素的 `attribute` 以 `a`/`b`/`c` 开头时，该条规则命中并让页面发出对应的 `record?match=…` 请求。反复以「已知前缀 + 下一个候选字符」构造规则，看哪条请求被触发就能逐字符确定属性值（例如读出 nonce 或其它敏感属性）；整个过程只变化 CSS，页面是纯静态的 XSS，CSP 不生效。
- **与普通反射/DOM XSS 的区别**：普通 XSS 会被 nonce 拦住，但「不进后端、页面与 nonce 均不更新」的 DOM XSS 从根上跳过了 nonce 的随机性；CSS 外带则是在没有可执行脚本时仍能读取页面属性/内容的旁路。

## 触发条件

- 目标 CSP 使用 nonce（`script-src 'nonce-<随机>'`），且页面存在可被缓存/不重新请求后端的路径（如 `location.hash` 驱动的 DOM XSS、history API 等）。
- 页面存在 DOM XSS sink（如读取 `location.hash` 写入 `innerHTML`/文档等），或存在可注入 CSS 的面（用于 CSS 属性选择器外带，原文未展开 style-src 前提）。
- 攻击输入仅在 fragment/前端，不触发新的服务端响应（nonce 不刷新）。
- CSS 外带需浏览器应用攻击者 CSS（`style-src` 放行内联/注入面，或已存在样式注入点）。

## 利用步骤

1. 观察响应头 CSP：`default-src 'self'; script-src 'nonce-…'`，确认 nonce 每次响应会变化。
2. 找纯前端入口：页面 JS 是否读取 `location.hash` 并写入 DOM（DOM XSS），且该输入不会到达后端。
3. 在 `#` 后构造 payload 触发静态 DOM XSS：不经过服务器的请求，页面 nonce 不刷新（来自缓存/原响应）。
4. 利用同一页面里的合法 nonce：注入带同 nonce 的 script，或借已有带 nonce 的 script 执行任意 JS。
5. 无脚本可用时改用 CSS：注入 `*[attribute^="<候选中字符>"]{background:url("record?match=<候选中字符>")}` 等规则，按外连带回的前缀逐字符复原 nonce/属性值。
6. 拿到 nonce 后注入带该 nonce 的 `<script>` 执行任意 JS / 外带数据。

## PoC

原文示例（nonce CSP 响应头与带 nonce 的 script）：

```php
Header("Content-Security-Policy: script-src 'nonce-".$random."'");
?>
<script nonce="<?php echo $random?>">
```

CSS 属性选择器外带（原文示例）：

```css
*[attribute^="a"]{background:url("record?match=a")}
*[attribute^="b"]{background:url("record?match=b")}
*[attribute^="c"]{background:url("record?match=c")}
/* 命中某前缀 → 浏览器请求 record?match=<前缀>，逐字符还原属性值 */
```

DOM XSS（location.hash 不回传后端、不刷新 nonce）的结构示意：

```html
<script>
  // 典型 sink：读取 location.hash 并写入 DOM（纯前端，不发请求，nonce 不变）
  var h = location.hash.slice(1);
  document.getElementById('sink').innerHTML = decodeURIComponent(h);
</script>
```

## 变体与关联

- 服务端只生成一次 nonce 的静态复用：`web-generic-xss-csp-static-nonce-reuse-injected-script`；本卡是「每次响应随机、但纯静态 DOM XSS 不刷新」的互补情形。
- CSS nonce 外带加强版：`web-generic-xs-leaks-css-nonce-substring-parallel-exfil`（style-src 放行 CDN 时，用 `script[nonce*="<三字符子串>"]` 并行外带再拼回）；本卡是基础的前缀/属性选择器外带。
- 借 nonce 的其它手法：`web-generic-xss-csp-nonce-base-uri-relative-script`、`web-generic-xss-csp-nonce-incomplete-script-duplicate-attr`。
- strict-dynamic / script gadget 方向：`web-generic-xss-script-gadget-classes-taint-discovery`；内联可用时外带：`web-generic-xss-csp-navigation-location-meta-refresh-exfil`、`web-generic-xss-csp-missing-default-src-link-prefetch-cookie-exfil`、`web-generic-xss-dns-prefetch-csp-cookie-dns-exfil`；同源脚本：`web-generic-xss-csp-self-uploaded-js-same-origin-script`、`web-generic-xss-csp-self-jsonp-callback-bypass`。
- `web-generic-xs-leaks-css-attribute-selector-exfil`：通用的 CSS 属性选择器逐字符外带（本卡里的 CSS 外带用法是其一种应用场景）。
- `web-generic-xss-hash-source-innerhtml-documentwrite-eval-sinks`：location.hash → innerHTML / document.write / eval 的 DOM XSS 基础源汇（本卡的前置）。
- 边界：现代浏览器对缓存与 nonce 的处理（History/bfcache）及 style-src 限制会影响复现；原文以 Chrome/历史场景为例，未展开 style-src 前提。

## 检测与防御

- **不要依赖 nonce 兜底 DOM XSS**：修掉 `location.hash` 等纯前端 sink；危险 DOM 写用 `textContent` / Trusted Types。
- **nonce 必须每响应随机**：禁止缓存带 nonce 的页面（`Cache-Control: no-store`）；不要把 nonce 与可缓存静态页面混用。
- **CSS 注入面**：`style-src` 收紧（不放开内联样式/不受信 CSS），避免属性选择器外带。
- **检测**：CSP 报告里出现异常 `script` 被放行；页面出现带 `record?match=` 等规则的模式化 CSS 请求；同一会话内 nonce 不变但 DOM 被改写。
