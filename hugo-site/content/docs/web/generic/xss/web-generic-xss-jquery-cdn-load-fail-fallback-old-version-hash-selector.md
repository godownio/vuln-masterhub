---
id: web-generic-xss-jquery-cdn-load-fail-fallback-old-version-hash-selector
title: 把页面 jQuery 的 CDN 引用打失败使其回落加载旧版 jQuery + $(location.hash)：URL 超长（9000+ 字符）让 CDN 拒绝请求，旧版 jQuery 把 hash 里的 <img onerror> 当 HTML 创建并执行
type: scenario
domain: web
path: web/generic/xss
technique: jquery-cdn-load-failure-fallback-old-jquery-location-hash-xss
tags:
- xss
- jquery
- dom-xss
- cdn
- fallback
- location-hash
- chromium
- selector-injection
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1510
  verified_at: '2026-12-22T07:00:48+08:00'
  notes: 已对照原文核对：CDN 新版加载失败回落本地 1.6.1、$(location.hash)、超长 URL 令 CDN 拒绝与各浏览器差异均与原文一致；卡内仅用原文 jQuery 脚本地址，无 CDN 服务商品牌名
url: /docs/web/generic/xss/web-generic-xss-jquery-cdn-load-fail-fallback-old-version-hash-selector/
draft: false
kb_aliases:
- jQuery CDN 失败回落 XSS
- $(location.hash) XSS
- 旧版 jQuery 选择器 XSS
- 长 URL 打挂 CDN
- jquery fallback 旧版本
- jQuery 1.6 XSS
---

## 一句话结论

页面从 CDN 加载新版 jQuery、失败时用 `window.jQuery || document.write('<script src=".../jquery.js"><\/script>')` 回落到本地旧版（jQuery 1.6.1），随后执行 `$(function(){ try { $(location.hash) } catch(e) {} })`。新版 jQuery 不会把 hash 当 HTML 创建元素，但只要让 CDN 请求失败，页面就会加载旧版本地 jQuery，再把 `#<img src=1 onerror=alert(0)>` 放进 URL hash，旧版 `$(location.hash)` 把它当 HTML 创建 `<img>`，`onerror` 触发 DOM XSS。原文做法：URL 里塞 9000 多个 `a`，让请求 CDN 时超长的 Referer/URL 被 CDN 拒绝，从而触发 fallback。

## 原理

- **页面结构（示意）**：
  ```html
  <script src="https://cdn.example/jquery-3.2.1.js" integrity="sha256-..." crossorigin="anonymous"></script>
  <script>
  window.jQuery || document.write('<script src="http://target.example/jquery.js"><\/script>');
  </script>
  <script>
  $(function(){ try { $(location.hash) } catch(e) {} })
  </script>
  ```
  本地 `jquery.js` 是旧版 1.6.1（旧版 `$()` 会把形如 HTML 的字符串创建成元素）。
- **新版 jQuery 不触发**：新版 `$("<img onerror=...>")` 不会执行内联 `onerror`（或页面初始 CDN 版本下不按 HTML 解析）；所以要设法让页面走 fallback 加载 1.6.1。
- **怎么让 CDN 失败**：在 URL 上加超长参数（原文 `?a=aaa...` 9000+ 个 `a`）：浏览器向 CDN 发请求时会把整条 URL 当 `Referer` 送出，Referer 超出 CDN 可接受的长度就被拒（返回 4xx/414 等）→ `window.jQuery` 未定义 → `document.write` 加载本地旧 jQuery。
- **执行**：`#` 之后的 hash 不会发给服务器，`<img src=1 onerror=alert(0)>` 原样到浏览器；旧版 `$(location.hash)` 把 `#<img ...>` 当 HTML 选择器字符串创建 `<img>` 元素，加载失败触发 `onerror`。
- **原文实测（Chrome）**：`http://target/xss21.php?a=aaaa...(9000个)...a#<img src=1 onerror=alert(0)>`。
- **踩坑记录**：Firefox 会把 `location.hash` 里的 `<` 等 URL 编码，不成功；Safari 会把空格编码成 `%20`；`<svg/onload=...>` 不触发（页面已加载完）。

## 触发条件

- 页面引入 jQuery，且带“CDN 失败 → 回落加载旧版本地 jQuery”的 fallback（本地副本是类似 1.6.1 的旧版）。
- 页面把 `location.hash` 传给 jQuery 选择器 `$()`（或类似 sink）。
- 攻击者能构造超长 URL 使 CDN 请求被拒（长 Referer/长 URI）。
- 浏览器为原文验证的 Chrome（Firefox 会编码 hash 中的 `<`；Safari 会编码空格）。

## 利用步骤

1. 审查页面有无 `window.jQuery || document.write(...)` 回落、本地 jQuery 版本是否旧。
2. 在 URL 后加超长参数（如 `?a=aaaa...` 9000+ 字符），确认 CDN 请求被拒、页面改用本地 jQuery。
3. 在 URL 末尾加 `#<img src=1 onerror=alert(0)>`，看旧 jQuery 下 `$(location.hash)` 是否创建 img 并触发 onerror。
4. 若 Firefox/Safari 不成功，按浏览器差异调整（空格编码、`<` 被编码）。
5. 换窃取 Cookie 等实际载荷。

## PoC

```text
http://target.example/xss21.php?a=aaa...(省略 9000 个 a)...a#<img src=1 onerror=alert(0)>
```

```html
<script src="https://code.jquery.com/jquery-3.2.1.js" integrity="sha256-DZAnKJ/6XZ9si04Hgrsxu/8s717jcIzLy3oi35EouyE=" crossorigin="anonymous"></script>
<script>
window.jQuery || document.write('<script src="http://target.example/jquery.js"><\/script>');
</script>
<script>
$(function(){ try { $(location.hash) } catch(e) {} })
</script>
```

## 变体与关联

- 变体：其它“新版 CDN + 旧版本地 fallback”的前端库（AngularJS、Prototype 等）同理；任何让 CDN 加载失败（Referer 过长、阻断、离线）的机制都能触发 fallback。
- 相关：`[[web-generic-xss-jquery-selector-contains-hashchange-dom-xss]]`（旧版 jQuery `:contains()` + hashchange 选择器注入）、`[[web-generic-xss-hash-route-param-jquery-html-sink]]`、`[[web-generic-xss-location-hash-tail-eval-executor-payload]]`。
- 边界：新版 jQuery（3.x）不再把 `$("<img ...>")` 的内联事件当代码执行；没有 fallback 或 fallback 也是新版则不成立；超长 Referer 被 CDN 拦截的行为随 CDN 而异。

## 检测与防御

- 修复：不要用 CDN 失败回落旧版本；本地库也升级；不要 `$(location.hash)` / 把不可信字符串当选择器。
- CSP 禁内联事件（`script-src` 无 `unsafe-inline`）可阻断 `onerror` 内联处理器。
- 检测：URL 含数千字符超长参数 + hash 含 HTML 标签；前端代码中 `location.hash` 进入 `$()`。
