---
id: web-generic-xss-sanitize-html-wildcard-attribute-map-prototype-pollution
title: sanitize-html 通配符属性白名单原型污染：Object.prototype['*'] 注入 onload 让 iframe 事件属性通过过滤
type: scenario
domain: web
path: web/generic/xss
technique: sanitize-html-wildcard-attribute-map-prototype-pollution
tags:
- xss
- prototype-pollution
- sanitize-html
- sanitizer-bypass
- wildcard
- client-side
- dom-xss
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V984
  verified_at: '2026-11-21T01:07:01+08:00'
  notes: 已对照原文与14张图核对：原文 defaults 含 iframe、has() 仅保护精确标签名、通配符分支 allowedAttributesMap[*] 未走 has()、污染 Object.prototype[*]=[onload] 后 <iframe onload> 放行（图05/06 输入输出逐字一致），均匹配；原文未标受影响版本故不设 affected_versions
url: /docs/web/generic/xss/web-generic-xss-sanitize-html-wildcard-attribute-map-prototype-pollution/
draft: false
kb_aliases:
- sanitize-html 原型污染
- allowedAttributesMap 通配符污染
- Object.prototype['*'] 绕过过滤器
- iframe onload 绕过 sanitize-html
- 客户端原型污染绕过 HTML sanitizer
---

## 一句话结论

sanitize-html 的属性白名单检查对普通标签名用 `hasOwnProperty` 保护，但对通配符分支直接读取 `allowedAttributesMap['*']`；当页面存在客户端原型污染、`Object.prototype['*']` 被设为 `['onload']` 时，通配符查找沿原型链命中污染值，任何允许标签的 `onload` 属性都会被当作白名单属性保留，`<iframe onload=alert(1)>` 原样输出并触发 XSS。

## 原理

- sanitize-html 把 `allowedAttributes`（标签名到允许属性数组的映射）转换成内部 `allowedAttributesMap`，判断某标签的某属性是否允许时执行：先 `has(allowedAttributesMap, name) && allowedAttributesMap[name].indexOf(a) !== -1` 检查精确标签名，再检查 `allowedAttributesMap['*'] && allowedAttributesMap['*'].indexOf(a) !== -1` 的通配符分支。
- `has()` 的实现是 `({}).hasOwnProperty.call(obj, key)`，只检查自有属性，因此精确标签名这一路不受原型污染影响。
- 但通配符分支没有经过 `has()`：`allowedAttributesMap['*']` 是普通的属性读取，会沿原型链查找。攻击者通过任意客户端原型污染入口写入 `Object.prototype['*'] = ['onload']` 后，所有没有自有 `'*'` 键的过滤器配置都会读到该数组。
- 通配符代表「所有标签」，因此所有标签的 `onload` 属性都变为合法；sanitize-html 默认 `allowedTags` 包含 `iframe`，`<iframe onload=alert(1)>` 既保留标签又保留事件属性，插入 DOM 后浏览器加载 iframe 触发事件。
- 本质是白名单配置对象用普通对象存储、且部分查找路径未做自有属性检查，导致原型链上的攻击者数据被当成合法配置；数组式白名单库不受影响，因为它无法扩展数组的已有索引和 length。

## 触发条件

- 页面使用 sanitize-html 清洗用户可控 HTML，且清洗结果通过 `innerHTML` 等方式插入 DOM。
- 页面存在可写 `Object.prototype` 的客户端原型污染入口（不安全的深合并、JSON/查询参数解析进对象、第三方库 gadget 等），或攻击者能先于过滤器执行注入该污染。
- 使用未对通配符属性查找做自有属性检查的 sanitize-html 版本（原文环境可复现；原文未标注具体版本）。
- 目标配置允许能触发 `onload` 的标签（默认 `allowedTags` 含 `iframe`）且无 CSP 阻止内联事件。

## 利用步骤

1. 找到页面上的客户端原型污染入口，写入 `Object.prototype['*'] = ['onload']`（如评论、JSON 合并、URL 参数解析处）。
2. 在同一页面让应用把 `<iframe onload=alert(1)>` 交给 sanitize-html 清洗（用户提交富文本、个人资料等入口）。
3. 过滤器查通配符属性白名单时读到污染数组，`onload` 被判定允许，输出 `<iframe onload="alert(1)"></iframe>`。
4. 插入 DOM 后 iframe 加载触发 `onload`，执行脚本；可改为窃取 cookie/token 或结合 CSRF。

## PoC

```js
// 污染前：属性被剥离
sanitizeHtml('<iframe onload=alert(1)>');  // => "<iframe></iframe>"

// 污染通配符属性白名单
Object.prototype['*'] = ['onload'];
sanitizeHtml('<iframe onload=alert(1)>');  // => "<iframe onload=\"alert(1)\"></iframe>"
```

## 变体与关联

- 变体：按同样思路污染其它属性名（`onerror`、`onclick`、`src`、`href`），配合默认允许的 `iframe`/`a` 等标签构造不同事件载荷。
- 关联：[[web-generic-xss-prototype-pollution-html-sanitizer-whitelist-bypass]]——同一「原型污染 → 白名单误判」思路，但那张卡污染的是 js-xss 的 `whiteList`/`css` 与 jitbit HtmlSanitizer 的 `attributeWhitelist_`，本卡针对 sanitize-html 的通配符属性分支。
- 关联：[[web-generic-xss-sanitize-html-prototype-pollution-innertext-mxss]]——同为 sanitize-html 原型污染，但那张卡污染 `Object.prototype.innerText` 走输出拼接分支，本卡污染属性白名单通配符键。
- 关联：[[web-nodejs-prototype-pollution-library-sinks]]——可作为客户端/服务端原型污染入口与 sink 的参考清单。
- 限制：过滤器改用 `Object.create(null)`、对所有白名单键（含 `'*'`）做 `hasOwn`/`hasOwnProperty` 检查，或冻结 `Object.prototype` 后失效；页面若无原型污染入口则不成立。

## 检测与防御

- 检测：请求参数中出现 `__proto__`/`constructor.prototype` 且带 `*` 属性白名单结构；sanitize-html 输出中出现输入中不存在的事件属性（尤其 iframe 的 onload）。
- 防御：升级修复该分支的 sanitize-html 版本；白名单配置用 `Object.create(null)` 并对通配符键同样走 `hasOwnProperty`；入口拒绝原型键、避免不可信数据深合并；`Object.freeze(Object.prototype)` 兜底；CSP 禁止内联事件。
