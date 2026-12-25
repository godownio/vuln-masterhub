---
id: web-generic-xss-sanitize-html-prototype-pollution-innertext-mxss
title: sanitize-html 原型污染 mXSS：污染 Object.prototype.innerText，任意白名单标签后原样拼接未转义内容执行 XSS
type: scenario
domain: web
path: web/generic/xss
technique: sanitize-html-prototype-polluted-innertext-mxss
tags:
- xss
- mxss
- sanitize-html
- prototype-pollution
- nodejs
- htmlparser2
- jquery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-20'
verification:
  verified_by: verifier-V967
  verified_at: '2026-11-20T07:14:50+08:00'
  notes: 已对照原文全文与关键图01/02核对：图01 frame.innerText='<img src="" onerror=alert`1`>//'、result='<h><img src="" onerror=alert`1`>//'；图02 sanitizeHtml 正常清洗<script>为<a></a>，污染 Object.prototype.innerText 后 sanitizeHtml('<a>') 输出 '<a><script>alert(1337)</script></a>'，与卡原理/PoC 一致。原文未给 sanitize-html 版本号，未设 affected_versions（不猜）。jQuery init 自动 parseHTML 非预期路径仅原文文字，对应图03/04按读图限额未读。dedup 与 marked+node-html-parser 重解析卡为 related 不同机制。未复现。
url: /docs/web/generic/xss/web-generic-xss-sanitize-html-prototype-pollution-innertext-mxss/
draft: false
kb_aliases:
- sanitize-html 原型污染
- frame.innerText 污染
- Object.prototype.innerText XSS
- 白名单标签后拼接 payload
- jQuery init 自动 parseHTML
---

## 一句话结论

sanitize-html 的输出拼接逻辑会读取 htmlparser2 节点 frame 的 `frame.innerText` 并直接拼进结果；当 `Object.prototype.innerText` 被原型污染后，任意没有自有 innerText 的 frame 都继承该值，sanitize-html 会在任意白名单标签（如 `<a>`、`<h>`）之后原样拼接污染字符串，绕过标签清洗形成可执行 XSS。

## 原理

- **输出拼接点**：sanitize-html 在按标签重建 HTML 时执行类似逻辑——自闭合标签直接补 `/>`，否则先补 `>`，再判断 `if (frame.innerText && !hasText && !options.textFilter) { result += frame.innerText; addedText = true; }`。这里 `frame` 是 htmlparser2 解析出的节点对象。
- **原型链读取**：`frame.innerText` 是普通属性访问，先查自有属性，找不到会沿原型链查找。攻击者通过原型污染入口把 `Object.prototype.innerText` 设为 HTML 串后，所有没有自有 innerText 的 frame 都会“凭空”读到该值。
- **绕过清洗**：这一分支把 `frame.innerText` 直接拼接到输出，不再经过标签/属性/协议过滤；且该判断与输入是否真的是文本无关（只要 `hasText` 仍为假、未配置 textFilter）。因此任意白名单标签都会在闭合前带上攻击者的原始 HTML，例如 `<a>` → `<a><script>alert(1337)</script></a>`。
- **前置原型污染**：原文比赛通过 query 参数 `data={"__proto__":{"innerText":"<img src=\"\" onerror=alert\`1\`>//"},"text":"<h>"}` 这类合并逻辑污染 `Object.prototype.innerText`。
- **非预期变体**：jQuery 在 init 时会自动执行一次 parseHTML（即使没有显式调用任何方法），可让看似只做字符串处理的流程实际发生 HTML 解析，构成另一条 XSS 路径。

## 触发条件

- 使用存在 frame.innerText 拼接逻辑的 sanitize-html 版本（该分支未防御原型污染）。
- 应用存在攻击者可达的原型污染入口（JSON/查询参数合并、`__proto__` 键处理等），且污染 `innerText` 属性。
- 污染后同一进程内调用 sanitize-html 渲染含任意白名单标签的 HTML。
- 浏览器端执行输出（存储型/反射型均可）。

## 利用步骤

1. 找到原型污染入口，写入 `Object.prototype.innerText = '<img src="" onerror=alert(1)>//'`（`//` 用于注释掉后续拼接内容）。
2. 让应用用 sanitize-html 处理一段只含白名单标签的 HTML（如 `<h>` 或 `<a>`）。
3. 输出在标签开标签之后拼接污染值：`<h><img src="" onerror=alert(1)>//`，浏览器解析触发 XSS。
4. 若直接入口不可用，检查同页面 jQuery init 自动 parseHTML 的非预期路径。

## PoC

```text
?data={"__proto__":{"innerText":"<img src=\"\" onerror=alert`1`>//"},"text":"<h>"}
```

```javascript
// Node/浏览器控制台可复现的输出形态（sanitize-html 实例）
sanitizeHtml("<a><script>alert('x')</script>");   // => "<a></a>"（正常清洗）
Object.prototype.innerText = "<script>alert(1337)</script>";
sanitizeHtml("<a>");                              // => "<a><script>alert(1337)</script></a>"
```

说明：第二条演示原型污染后白名单标签被拼接未转义内容；实际利用时把污染值换成带事件处理器的标签并用 `//` 注释尾部。

## 变体与关联

- [[web-generic-xss-marked-sanitize-html-node-html-parser-mxss]]：sanitize-html 放行内容被二次解析的 mXSS 变体，机制不同（重解析），本卡是原型污染注入。
- [[web-nodejs-prototype-pollution-library-sinks]]：可用的原型污染入口/sink 清单。
- [[web-generic-xss-dompurify-textcontent-innerhtml-reparse]]：DOMPurify 同类“清洗后重新拼接/解析”问题。
- 变体：污染 `Object.prototype` 上 sanitize-html 读取的其它属性（如 options 相关字段）；jQuery 自动 parseHTML 的非预期路径。

## 检测与防御

- 检测：请求参数中出现 `__proto__`/`constructor.prototype` 且包含 HTML 片段；sanitize-html 输出中出现超出输入标签集的元素或事件属性；`Object.prototype` 被写入字符串属性。
- 防御：升级/修补 sanitize-html，对 frame.innerText 取值限制为自有属性并转义；在入口拒绝原型键；使用 `Object.create(null)`/冻结 `Object.prototype`；输出侧 CSP 兜底。
