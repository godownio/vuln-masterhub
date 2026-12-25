---
id: web-generic-xss-prototype-pollution-html-sanitizer-whitelist-bypass
title: 客户端原型链污染绕过 HTML 过滤器：污染 js-xss 的 whiteList/onTag/css 与 HtmlSanitizer 的 attributeWhitelist_ 放行 onerror
type: scenario
domain: web
path: web/generic/xss
technique: client-prototype-pollution-sanitizer-whitelist-bypass
tags:
- web
- xss
- prototype-pollution
- sanitizer-bypass
- js-xss
- htmlsanitizer
- dompurify
- client-side
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
verification:
  verified_by: verifier-V969
  verified_at: '2026-11-20T15:20:27+08:00'
  notes: 已对照原文全文与本地图12-16核对（正文11张 s3.ax1x.com 外链图未下载，无法读取，卡片 confidence medium 如实）：原文文字明确 filterXSS 初始化时对象为空故 whiteList/onTag/css 可污染、parseTag 与白名单比对、污染 whiteList 添加 XSS 属性、css=false 关 CSS 过滤；HtmlSanitizer 以 attributeWhiteList_[属性名] 取值判真、污染 onerror=true 放行；DOMPurify 有防御 commit。卡片原理/PoC 机制与文字描述一致，未过度声称截图证据。dedup 非自身候选均为 related（sanitize-html innerText mXSS 为解析树层面不同链）。原文未给 js-xss/HtmlSanitizer 版本，affected_versions 留空；未验证点：外链图不可读、PoC 未本机复跑；frontmatter 无 sources/source_url。dup-scan 无涉及本卡 pair。
url: /docs/web/generic/xss/web-generic-xss-prototype-pollution-html-sanitizer-whitelist-bypass/
draft: false
kb_aliases:
- js-xss 原型污染绕过
- HtmlSanitizer onerror 污染
- sanitizer 白名单对象污染
- cssFilter 关闭绕过
- 客户端原型链污染绕过过滤器
- DOMPurify 原型污染防御
---

## 一句话结论

页面已存在客户端原型链污染（攻击者可写 `Object.prototype`）时，许多 HTML 过滤器把白名单与开关存放在普通对象/可枚举属性上，并在过滤时用「对象上是否存在该键」判断是否放行：攻击者污染原型给 `whiteList` 补上带事件属性的标签（如给 img 加 `onerror`）、或把 `css` 开关污染为 `false` 关掉 cssFilter，就能让 js-xss 放行本应过滤的 XSS 载荷；HtmlSanitizer 同理，污染原型添加 `onerror: true` 后 `attributeWhiteList_` 检索命中继承属性，`onerror` 属性不再被剥离。DOMPurify 对此类攻击做了专门防御。

## 原理

- **js-xss（leizongmin/js-xss）**：`filterXSS` 首先初始化本次过滤的 options 对象，再把 `whiteList`、`onTag`、`css` 等属性逐个挂到该对象上；初始化前对象为空，因此这些属性都可被原型污染。随后 `process` 通过 `parseTag` 解析标签与属性，逐一与白名单比较并去除不在白名单中的属性。若攻击者在原型上预先设置 `whiteList`（例如给 `img` 增加 `onerror`/`onclick` 等属性），或把 `css` 污染为 `false` 关闭 CSS 过滤，过滤器就会用攻击者扩展后的白名单做判断，带事件属性的标签原样输出，插入 DOM 后触发 XSS。
- **HtmlSanitizer（jitbit/HtmlSanitizer）**：源码里 `tagWhitelist_`、`attributeWhitelist_`、`cssWhitelist_` 等均为对象字面量，属性检查直接写成 `attributeWhitelist_[属性名]` 这类「取值判真」形式。`attributeWhitelist_` 自身没有 `onerror` 键，但对象属性读取会沿原型链查找，因此提前污染 `Object.prototype.onerror = true` 后，`attributeWhitelist_['onerror']` 返回真值，`onerror` 属性被当作白名单属性保留，最终输出可执行 XSS。
- **共同根因**：过滤决策依赖「键是否存在/取值真假」的普通对象而非自有属性检查（`hasOwnProperty`/`Object.create(null)`），把原型链上的攻击者数据误当成配置。
- **前提与边界**：该手法本身不是污染源，必须叠加一个可用的客户端原型链污染入口（如不安全的对象深合并、把 location/hash 参数解析进对象、第三方库污染 gadget）；DOMPurify 已在代码中防御此类配置污染，不适用。

## 触发条件

- 前端存在客户端原型链污染入口，可写入 `Object.prototype` 的任意键；
- 页面使用 js-xss、HtmlSanitizer 等「对象白名单 + 取值判真」实现的 HTML 过滤器，且版本未对原型污染做防御；
- 过滤后的内容会被插入 DOM（`innerHTML` 等）并最终被浏览器解析执行；
- 过滤器配置对象/白名单在初始化时可被继承属性影响（属性均挂在普通对象上）。

## 利用步骤

1. 找到页面上的客户端原型链污染源，将期望放行的标签/属性写入原型，例如 `Object.prototype.whiteList.img` 追加 `onerror`，或直接 `Object.prototype.onerror = true`；也可 `Object.prototype.css = false` 关闭 js-xss 的 CSS 过滤。
2. 在过滤器处理的数据入口（评论、富文本、URL 参数回显等）提交与污染项匹配的载荷，如 `<img src=x onerror=alert(1)>`。
3. 过滤器按被污染后的白名单判定载荷合法，原样输出；内容插入 DOM 后事件被触发，形成 XSS。
4. 若站点另有 CSP，可结合允许的脚本源或 dom clobbering 进一步利用。

## PoC

机制示意（需先有原型污染源）：

```js
// js-xss：污染白名单，让 img 的 onerror 通过
Object.prototype.whiteList = { img: ['src', 'onerror'] };
filterXSS('<img src=x onerror=alert(1)>');   // onerror 未被剥离，插入 DOM 即执行

// js-xss：或直接关闭 CSS 过滤开关
Object.prototype.css = false;

// HtmlSanitizer：污染属性白名单原型
Object.prototype.onerror = true;
HtmlSanitizer.SanitizeHtml('<img src=x onerror=alert(1)>');  // onerror 属性被保留
```

## 变体与关联

- 同一「原型污染 → 白名单判定误判」思路可套用到其它使用对象映射做策略判断的过滤器与 WAF 前端组件；
- 与 DOM clobbering 绕过 sanitizer 不同：clobbering 用 HTML 命名元素覆盖全局变量，本卡是原型链上的配置数据被误读；
- 污染源一侧可参考客户端原型污染 gadget（jQuery/Zepto/Sprint 等库的解析链）以及 jQuery 自身的原型污染漏洞；
- 过滤器若改用 `Object.hasOwn` 或冻结原型则本手法失效。

## 检测与防御

- 过滤器白名单一律用 `Object.create(null)`、`hasOwnProperty`/`Object.hasOwn` 判断，不用继承属性做决策；
- 冻结原型（`Object.freeze(Object.prototype)`）或对配置对象做深度冻结；避免把不可信数据深合并进对象；
- 使用已针对原型污染加固的 sanitizer 版本（DOMPurify 等），保持依赖更新；
- 全站 CSP 限制内联脚本与事件属性，降低过滤器被绕过后的执行面。
