---
id: web-generic-xss-dompurify-documentmode-issupported-prototype-pollution
title: 加载前污染 Object.prototype.documentMode=9：DOMPurify.isSupported 为假，sanitize 直接返回未过滤 HTML
type: scenario
domain: web
path: web/generic/xss
technique: dompurify-documentmode-issupported-prototype-pollution
tags:
- xss
- prototype-pollution
- dompurify
- sanitizer-bypass
- browser-sniffing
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
  verified_at: '2026-11-21T01:07:05+08:00'
  notes: 已对照原文核对：isSupported 表达式、必须在加载 DOMPurify 前污染、污染后 sanitize 原样返回未过滤 HTML 与图12插桩记录一致；documentMode 为 IE 专属用于排除 IE9 的解释属合理推断，原文只说环境支持性检测，属未明说点；原文未标版本故不设 affected_versions
url: /docs/web/generic/xss/web-generic-xss-dompurify-documentmode-issupported-prototype-pollution/
draft: false
kb_aliases:
- DOMPurify documentMode 原型污染
- DOMPurify.isSupported 绕过
- 污染原型让 DOMPurify 失效
- 加载前原型污染禁用过滤器
- documentMode=9 XSS
---

## 一句话结论

DOMPurify 加载时用 `document.documentMode !== 9` 判断当前浏览器是否受支持并写入 `DOMPurify.isSupported`；`document` 对象自身没有 `documentMode` 属性时该读取会沿原型链落到 `Object.prototype`，攻击者在加载 DOMPurify 之前污染 `Object.prototype.documentMode = 9`，就能让 `isSupported` 恒为假，此后 `DOMPurify.sanitize()` 直接返回原始 HTML、完全不执行过滤。

## 原理

- DOMPurify 初始化时执行 `DOMPurify.isSupported = implementation && typeof implementation.createHTMLDocument !== 'undefined' && document.documentMode !== 9;`，其中 `documentMode` 只在旧版 IE 上存在，用于排除 IE9 这类不支持完整 DOM API 的环境。
- 在 Chrome/Firefox 等现代浏览器中，`document.documentMode` 自身未定义，普通属性读取会沿 `Document.prototype → Node.prototype → EventTarget.prototype → Object.prototype` 的原型链查找。攻击者预先污染 `Object.prototype.documentMode = 9` 后，该表达式读到 9，`isSupported` 变为 false。
- DOMPurify 的 `sanitize` 在 `isSupported` 为假时采取 fail-open 行为：不去解析和清洗，而是直接把输入的 dirty HTML 原样返回（或渲染为空节点，视版本），本意是「不支持的环境不处理」，结果变成「过滤器完全不生效」。
- 关键时序：`isSupported` 在 DOMPurify 脚本执行（`createDOMPurify` 调用）时求值一次，因此污染必须发生在加载 DOMPurify 之前；若页面在加载后再污染无效。
- 本质是把「运行环境能力检测」的结果交给了可被原型链影响的对象属性，且检测失败时选择放行而不是拒绝。

## 触发条件

- 页面加载 DOMPurify（直接引入或动态 `fetch + eval` 均可），并在其后使用 `DOMPurify.sanitize` 清洗用户可控 HTML。
- 攻击者能在 DOMPurify 加载前执行脚本或写入原型（例如页面先处理可控 JSON/参数、存在客户端原型污染 gadget，或攻击者可注入位于库之前的 `<script>`）。
- 使用按 `document.documentMode` 判断支持性、且不支持时原样返回输入的 DOMPurify 版本（原文研究版本，具体版本原文未标注）。
- 清洗结果随后插入 DOM 且无 CSP 兜底。

## 利用步骤

1. 在 DOMPurify 加载前污染原型：`Object.prototype.documentMode = 9;`
2. 加载 DOMPurify（页面自身引入，或按原文用 `fetch` 取脚本后 `eval`）。
3. 此时 `DOMPurify.isSupported === false`，调用 `DOMPurify.sanitize('<img src onerror=alert(1)>')` 返回未过滤的 HTML。
4. 把返回内容插入 DOM，`onerror` 触发 XSS；后续可改用任意恶意标签/事件。

## PoC

```js
(async () => {
  Object.prototype.documentMode = 9;              // 必须在 DOMPurify 加载前
  const js = await (await fetch(DOMPURIFY_URL)).text();
  eval(js);
  console.log(DOMPurify.isSupported);             // false
  console.log(DOMPurify.sanitize('<img src onerror=alert(1)>'));
  // => "<img src onerror=alert(1)>"（原样返回，未清洗）
})();
```

## 变体与关联

- 变体：页面直接以 `<script src=...dompurify.js>` 引入时，攻击者需要更早的执行点（如被污染的参数先于脚本解析、前置第三方脚本 gadget，或存在 HTML 注入先于该脚本标签）。
- 关联：[[web-generic-xss-dompurify-allowed-attr-in-operator-prototype-pollution]]——同为目标 DOMPurify 的原型污染绕过，那张卡替换属性白名单、仍走清洗；本卡让 `isSupported` 为假、清洗整体短路。
- 关联：[[web-generic-xss-prototype-pollution-html-sanitizer-whitelist-bypass]]——同一「原型污染 → sanitizer 失效」大类，目标库与污染键不同。
- 限制：DOMPurify 后续版本把支持性检测移入闭包局部变量、对 `documentMode` 读取加自有属性/`in` 防护或改为 fail-closed 后失效；污染晚于库加载时不成立；若页面用打包器把 DOMPurify 与业务代码混在一起，需找到加载前的执行窗口。

## 检测与防御

- 检测：加载前出现对 `Object.prototype.documentMode` 的写入；`DOMPurify.isSupported` 为 false 但页面仍继续调用 sanitize；请求参数含 `__proto__` 且带 `documentMode`。
- 防御：升级 DOMPurify；`isSupported` 判别改用局部变量与自有属性检查，不支持时 fail-closed（返回空串）；入口拒绝原型键、避免不可信数据深合并；加载顺序上把 sanitizer 尽早加载并冻结原型兜底；CSP 限制内联脚本与事件属性。
