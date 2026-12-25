---
id: web-generic-xss-dompurify-allowed-attr-in-operator-prototype-pollution
title: DOMPurify 配置读取用 in 运算符：污染 Object.prototype.ALLOWED_ATTR 给 img 放行 onerror
type: scenario
domain: web
path: web/generic/xss
technique: dompurify-allowed-attr-in-operator-prototype-pollution
tags:
- xss
- prototype-pollution
- dompurify
- sanitizer-bypass
- in-operator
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
  verified_at: '2026-11-21T01:07:03+08:00'
  notes: 已对照原文与图09/10核对：ALLOWED_ATTR 经 in 运算符读原型、addToSet 复制污染数组、默认允许 img、污染后输出 <img onerror="alert(1)" src=""> 与图10逐字一致；原文仅提及 Cure53 修复 commit 未给版本区间，故不设 affected_versions
url: /docs/web/generic/xss/web-generic-xss-dompurify-allowed-attr-in-operator-prototype-pollution/
draft: false
kb_aliases:
- DOMPurify ALLOWED_ATTR 原型污染
- in 运算符遍历原型链绕过 DOMPurify
- DOMPurify onerror 放行
- Object.prototype.ALLOWED_ATTR
- 客户端原型污染绕过 DOMPurify
---

## 一句话结论

DOMPurify 判断是否使用自定义配置时用 `'ALLOWED_ATTR' in cfg`，而 `in` 运算符会遍历原型链；页面存在客户端原型污染、`Object.prototype.ALLOWED_ATTR` 被设为 `['onerror','src']` 后，即使调用时没传配置，DOMPurify 也会把污染值当成用户配置合并进允许属性表，`<img src onerror=alert(1)>` 的 `onerror` 不再被剥离。

## 原理

- DOMPurify 初始化时对每个配置项执行类似 `ALLOWED_ATTR = 'ALLOWED_ATTR' in cfg ? addToSet({}, cfg.ALLOWED_ATTR) : DEFAULT_ALLOWED_ATTR;` 的判断，其它配置项（如 `ALLOWED_TAGS`）同样用 `in` 检查。
- `in` 运算符沿原型链查找属性。调用 `DOMPurify.sanitize(html)` 时 `cfg` 通常是普通对象（原型为 `Object.prototype`），因此 `'ALLOWED_ATTR' in cfg` 会命中原型上的污染属性。
- 命中后 DOMPurify 用 `addToSet({}, cfg.ALLOWED_ATTR)` 把污染数组复制成自己的允许属性集合；由于 DOMPurify 默认允许 `<img>` 标签，攻击者只需在属性侧加入 `onerror`（及 `src`），`<img src onerror=alert(1)>` 即通过清洗。
- 本质是「配置存在性判断」依赖继承属性：过滤器的默认配置被原型链上的攻击者数据覆盖，白名单从「默认安全集」变成「攻击者指定集」。
- 原文提到 Cure53 后续提交了针对该攻击的修复，但未在文中给出具体版本区间。

## 触发条件

- 页面使用 DOMPurify 清洗用户可控 HTML，清洗结果插入 DOM。
- 页面存在客户端原型污染入口，可在 DOMPurify 初始化/调用前写入 `Object.prototype.ALLOWED_ATTR`。
- 使用未把配置存在性判断改为自有属性检查的 DOMPurify 版本（原文研究时期可复现；具体版本原文未标注，复现需以目标版本实测）。
- 无 CSP 阻止内联事件。

## 利用步骤

1. 通过原型污染入口写入 `Object.prototype.ALLOWED_ATTR = ['onerror', 'src']`。
2. 让页面把 `<img src onerror=alert(1)>` 交给 `DOMPurify.sanitize()` 处理（例如评论、昵称、富文本预览）。
3. DOMPurify 的 `'ALLOWED_ATTR' in cfg` 命中原型，采用污染后的属性白名单，输出 `<img onerror="alert(1)" src="">`。
4. 插入 DOM 后图片加载失败触发 `onerror`，执行脚本。

## PoC

```js
// 默认：onerror 被剥离
DOMPurify.sanitize('<img src onerror=alert(1)>');  // => "<img src=\"\">"

// 污染原型后：
Object.prototype.ALLOWED_ATTR = ['onerror', 'src'];
DOMPurify.sanitize('<img src onerror=alert(1)>');  // => "<img onerror=\"alert(1)\" src=\"\">"
```

## 变体与关联

- 变体：同机制可污染其它用 `in` 判断的配置项，如 `ALLOWED_TAGS` 放开危险标签（`script` 等，受浏览器解析行为限制），或 `ADD_ATTR`、`FORBID_ATTR` 等改变过滤策略。
- 关联：[[web-generic-xss-dompurify-documentmode-issupported-prototype-pollution]]——同为目标 DOMPurify 的原型污染绕过，但那张卡污染 `documentMode` 使 `isSupported` 为假、完全不执行清洗，本卡是配置白名单被替换后仍走清洗流程。
- 关联：[[web-generic-xss-prototype-pollution-html-sanitizer-whitelist-bypass]]——同一「原型污染 → sanitizer 白名单误判」大类，但目标库（js-xss/HtmlSanitizer）与污染属性不同。
- 关联：[[web-nodejs-prototype-pollution-library-sinks]]——原型污染入口/sink 参考。
- 限制：DOMPurify 后续版本把配置存在性判断改为 `Object.prototype.hasOwnProperty.call(cfg, ...)` 或对原型污染加固后失效；无原型污染入口时不成立。

## 检测与防御

- 检测：请求参数中出现 `__proto__`/`constructor.prototype` 且携带 `ALLOWED_ATTR`/`ALLOWED_TAGS` 键；DOMPurify 输出中出现输入里本应被剥离的事件属性。
- 防御：升级 DOMPurify 到已修复版本；配置判断用自有属性检查；入口拒绝原型键、避免不可信数据深合并；`Object.freeze(Object.prototype)` 兜底；CSP 限制内联事件。
