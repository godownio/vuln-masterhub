---
id: web-generic-xss-client-prototype-pollution-library-wrapmap-gadget
title: 客户端原型链污染库 gadget：污染 jQuery/Zepto/Sprint 的 wrapMap 与 fragment properties，拼进 innerHTML/attr 触发 XSS
type: scenario
domain: web
path: web/generic/xss
technique: client-prototype-pollution-library-wrapmap-gadget
tags:
- web
- xss
- prototype-pollution
- jquery
- zepto
- sprint
- gadget
- client-side
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-20'
updated: '2026-11-20'
affected_versions: jQuery 1.12.4、Zepto 1.0、Sprint 0.9.2（原文测试版本）
verification:
  verified_by: verifier-V969
  verified_at: '2026-11-20T15:20:29+08:00'
  notes: 已对照原文全文与本地图12-16逐张核对：图12/13/14 Zepto 1.0 污染 Object.prototype.onerror 后 $('<img/src/>',{id}) 经 $.each for-in 遍历继承键、nodes.attr 赋值并打印 exploit，与卡一致；图15/16 Sprint 0.9.2 污染 Object.prototype.h1={intro:<img src onerror=...>} 后 createDOM 拼进 insertAdjacentHTML 执行、随后 outro.match 抛 TypeError 但 exploit 已输出，与卡一致；jQuery 1.12.4 wrapMap 污染部分原文测试图（s3.ax1x.com 外链 DQvDRe/DQx0wq）未下载不可读，按正文代码/文字核对，卡 confidence medium 如实。affected_versions 按原文『zepto测试版本v1.0/jquery v1.12.4/sprint v0.9.2』标注为测试版本。dedup 非自身候选（sanitize-html mXSS、hash 路由 .html()、Node.js 服务端原型污染）均非同链。未验证点：jQuery 触发截图未本地核对、PoC 未本机复跑；frontmatter 无 sources/source_url。dup-scan 无涉及本卡 pair。
url: /docs/web/generic/xss/web-generic-xss-client-prototype-pollution-library-wrapmap-gadget/
draft: false
kb_aliases:
- jQuery wrapMap 原型污染
- Zepto fragment properties 污染
- Sprint wrapMap intro/outro
- 客户端原型污染 XSS gadget
- 原型链污染到 XSS
- client-side prototype pollution to XSS
---

## 一句话结论

页面已存在客户端原型链污染（攻击者可写 `Object.prototype`）时，jQuery 1.12.4、Zepto 1.0、Sprint 0.9.2 等库在把 HTML 字符串解析成 DOM 的过程中，会用普通对象做「标签名 → 包装串」映射表（wrapMap）或 `for...in`/`$.each` 遍历用户提供的属性对象：属性查找/遍历命中原型上的污染键后，攻击者控制的 `intro`/`outro` 包装串被拼进 `innerHTML`，或事件属性被 `attr()` 写到节点上，最终执行 `onerror` 等事件代码形成 XSS。

## 原理

- **jQuery（wrapMap 污染）**：`$(html)` 最终走 `buildFragment`：`tag = rtagName.exec(elem)[1].toLowerCase(); wrap = wrapMap[tag] || wrapMap._default; tmp.innerHTML = wrap[1] + jQuery.htmlPrefilter(elem) + wrap[2];`。`wrapMap` 是对象字面量，若在原型上污染一个不存在的标签键（值为数组），`wrapMap[tag]` 会沿原型链命中被污染的数组，`wrap[1]` 被直接拼进 `tmp.innerHTML`，攻击者在包装串里放入 `<img src=x onerror=...>` 即随解析执行。jQuery 自身历史版本存在原型污染漏洞（`$.extend` 深合并，CVE-2019-11358），可同时提供污染源与 gadget，组成完整链。
- **Zepto 1.0（fragment properties 污染）**：`zepto.fragment(html, name, properties)` 对 `properties` 调用 `$.each`；Zepto 的 `each` 对对象类型使用 `for (key in elements)`，会枚举原型链上的可枚举属性。`$("<img/src/>", { id: "lih3iu" })` 中属性对象只有 `id`，但污染 `Object.prototype.onerror = "..."` 后，each 遍历到继承键 `onerror`，执行 `nodes.attr("onerror", value)`，事件属性被写到 img 上，图片加载失败即触发。
- **Sprint 0.9.2（wrapMap intro/outro 污染）**：`createDOM(HTMLString)` 取标签名后 `var inMap = wrapMap[tag]`，命中则 `validHTML = inMap.intro + validHTML + inMap.outro`，再 `tmp.insertAdjacentHTML("afterbegin", validHTML)`。污染 `Object.prototype.<tag> = {intro: "<img src onerror=...>", outro: "..."}` 后，intro 被拼进 insertAdjacentHTML 并执行；即使随后 `inMap.outro.match()` 因 outro 不是字符串抛错终止流程，注入已经发生。
- **共同点**：库把「映射表/配置对象」当普通对象使用，属性读取与遍历都会访问原型链；而 HTML 解析与 innerHTML 赋值是 DOM XSS 的高危 sink，两者叠加即为 gadget。库本身不是污染源，需要页面另有可写原型的入口。

## 触发条件

- 页面存在客户端原型链污染入口（URL 参数解析、深合并、第三方脚本等可写 `Object.prototype`）；
- 页面加载并使用受影响版本的 jQuery/Zepto/Sprint 等库，且代码路径会把攻击者可影响（或可预测标签）的 HTML 字符串/属性对象交给上述 API；
- 污染发生在库解析目标 HTML 之前；
- 无 CSP 或 CSP 允许事件属性/内联执行。

## 利用步骤

1. 确定页面使用的库与版本（jQuery 1.12.4 / Zepto 1.0 / Sprint 0.9.2 均验证过存在 gadget），并找到一个可写原型的入口。
2. 按目标库构造污染键：jQuery 污染 `wrapMap` 中不存在的标签键为 `[1, "<img src=x onerror=...>", ""]`；Zepto 污染 `onerror` 等事件属性；Sprint 污染目标标签为含 `intro` 的包装对象。
3. 触发库解析：调用 `$(html)`/`Sprint(html)` 或让页面自身把可控 HTML 交给库解析，包装串被拼入 DOM。
4. 事件属性执行脚本，完成 XSS；可进一步窃取 cookie/token 或发起 CSRF。

## PoC

机制示意（需先有原型污染源）：

```js
// Zepto 1.0：properties 遍历命中继承的 onerror
Object.prototype.onerror = "console.log('exploit')";
$("<img/src/>", { id: "lih3iu" });          // nodes.attr('onerror', ...) 写入并触发

// jQuery 1.12.4：污染 wrapMap 不存在的标签键
Object.prototype.foo = [1, "<img src=x onerror=alert(1)>", ""];
$("<foo></foo>");                            // buildFragment 用 wrap[1] 拼 innerHTML

// Sprint 0.9.2：污染 wrapMap 标签对象
Object.prototype.h1 = { intro: "<img src onerror=console.log('exploit')", outro: "" };
Sprint("<h1>test</h1>");                     // createDOM 把 inMap.intro 拼进 insertAdjacentHTML
```

## 变体与关联

- 与「原型污染绕过 HTML 过滤器」不同：那条链污染的是 sanitizer 的白名单配置，本卡污染的是库解析 HTML 时使用的映射表/属性对象；
- jQuery 1.x 的 `$.extend` 原型污染漏洞可同时充当污染源，使攻击面从「页面已有污染」扩展到「仅需页面处理可控 JSON/对象」；
- BlackFan 的 client-side prototype pollution gadgets 集合收录了更多库（解析器、UI 框架）的同类 gadget，可扩展选择；
- 新版 jQuery（>=3.4.0）已修复自身原型污染并对 wrapMap 读取加入自有属性检查，Zepto/Sprint 需自行修补或避免向 API 传可控 HTML。

## 检测与防御

- 升级受影响库（jQuery >= 3.4.0；Zepto/Sprint 使用维护中的 fork 或打补丁）；对映射表使用 `Object.create(null)`/`hasOwn`；
- 客户端代码避免不安全的深合并与把 location/hash 数据写入对象；可 `Object.freeze(Object.prototype)` 做兜底；
- 使用 CSP 限制内联脚本与事件属性；
- 前端代码审计时关注 `$(html)`、`insertAdjacentHTML`、`attr(key, value)` 等 sink 与原型污染源的组合。
