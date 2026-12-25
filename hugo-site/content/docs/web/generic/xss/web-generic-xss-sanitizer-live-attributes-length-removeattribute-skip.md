---
id: web-generic-xss-sanitizer-live-attributes-length-removeattribute-skip
title: HTML 属性清洗循环用实时 attributes.length 边界 + removeAttribute：多属性元素最后一个属性漏删，`<iframe t onload=alert(1)>` 存活
type: scenario
domain: web
path: web/generic/xss
technique: sanitizer-live-attributes-length-removeattribute-skip
tags:
- xss
- sanitizer-bypass
- dom
- javascript
- namednodemap
- attributes
- removeattribute
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T20:58:55+08:00'
  notes: 已对照原文 Fruit/Fruit 2 两题核对：for (i=0; i<n.attributes.length; i++) 实时活集合 + removeAttribute 交替失删、<iframe t onload=alert(1)> 输出 <iframe onload="alert(1)"></iframe>、两题仅 script 删除判断不同（图 26/27）均与原文一致；cve 留空（原文仅注释 CVE-2016-4618/CVE-2016-7650 作提示，未作为利用对象）；无版本声明；无未验证点
url: /docs/web/generic/xss/web-generic-xss-sanitizer-live-attributes-length-removeattribute-skip/
draft: false
kb_aliases:
- 属性清洗 遍历跳过
- attributes.length 动态变化
- removeAttribute 循环漏删
- Fruit 清洗绕过
- live NamedNodeMap
- 清洗器属性绕过
---

## 一句话结论

前端 HTML 清洗器对每个元素 `for (var i=0; i<n.attributes.length; i++) { ... n.removeAttribute(name); }` 边遍历边删除、却每轮用实时的 `attributes.length` 当上界：`attributes` 是活集合，删掉一个属性后 length 立即减 1 而 i 又自增 1，下一个属性被跳过。提交 `<iframe t onload=alert(1)>`（两个属性）：`t` 被删后 length 变 1，循环结束，`onload` 漏删，输出 `<iframe onload="alert(1)"></iframe>` 执行。

## 原理

- **活集合 + 移动索引**：`element.attributes` 是 NamedNodeMap，`removeAttribute` 会立即把它从集合中移除、`length` 同步减 1，后续属性索引前移；循环变量 `i` 却继续 `i++`，于是紧跟在被删属性之后的那一项永远轮不到检查。
- **两个属性刚好跳过最后一个**：输入 `<iframe t onload=alert(1)>`（属性 `t` 与 `onload`）。i=0：name=`t`，非白名单 `class` 所以 `removeAttribute('t')`，此时 attributes=[onload]、length=1；i++ 后条件 `1 < 1` 为假，循环结束 → `onload` 留在元素上。
- **同类过滤函数**：原文第二题把 `if ('SCRIPT' === n.tagName)` 换成 `/script/i.test(n.tagName)`，删除 script 标签的判断变宽，但属性清洗循环仍相同，同一 payload 依然成功。
- **理论漏删比例**：有 k 个属性时从前往后边删边 i++，会漏掉约一半属性（按顺序交替），因此只需保证使命中属性位于会被跳过的位置（如最后一个）即可。也可用 class 属性作为保留项（清洗代码放行 class）配合。
- **为什么是漏洞**：清洗器假设“遍历完所有属性就等于删完所有非白名单属性”，但活性集合的迭代语义使循环上界随删除收缩，形成越界短路；DOM 清洗不能这样写。

## 触发条件

- 应用在浏览器端解析用户 HTML（innerHTML/DOMParser 等）后，用 `i < n.attributes.length` 形式循环并对属性调用 `removeAttribute`（或类似的“边遍历边删活集合”）。
- 注入点允许创建带属性的事件元素（iframe 等）且清洗后返回 `innerHTML`/挂载到页面。
- 用户输入经 `innerHTML` 赋值解析，无 CSP 阻止内联事件处理器。

## 利用步骤

1. 识别清洗逻辑：`[].map.call(div.querySelectorAll('*'), f)` + `for (var i=0; i<n.attributes.length; i++) ... removeAttribute(name)`，保留 `class` 等少数属性。
2. 构造元素带两个及以上属性，让目标事件属性排在会被跳过的那一位：`<iframe t onload=alert(1)>`。
3. 第一轮删除 `t` 后循环因实时 length 提前结束，`onload=alert(1)` 保留。
4. 清洗后 HTML 输出 `<iframe onload="alert(1)"></iframe>` 并插入页面 → 触发 alert(1)。

## PoC

```html
<!-- 输入 -->
<iframe t onload=alert(1)>

<!-- 清洗后输出 -->
<iframe onload="alert(1)"></iframe>
```

## 变体与关联

- 同族“活集合/动态长度遍历”bug：NodeList 循环 removeChild 跳过子节点、表单用 `elements.length` 边删边遍历等。
- 针对同一类属性清洗器的另一条绕过：form 内放 `id=attributes` 子控件让 `form.attributes` 被命名属性遮蔽为非 NamedNodeMap（见既有卡 web-generic-xss-dom-clobbering-element-attributes-sanitizer-bypass）——遮蔽让整个循环不执行，本卡是活集合让部分属性被跳过。
- 保留属性条件不同（如放行 `class`/`style`）时可结合属性值中的事件/URL 注入。
- CVE 注释提示的浏览器行为与清洗逻辑 bug 无关，本例利用点在 JS 循环本身。

## 检测与防御

- 清洗循环用倒序（`for (i = attrs.length - 1; i >= 0; i--)`）或先把 `Array.from(el.attributes)` 静态快照再按白名单逐个 removeAttribute；更稳妥是 `while (el.attributes.length) el.removeAttribute(el.attributes[0].name)` 按白名单重建属性。
- 使用成熟 DOMPurify 等受维护的 sanitizer，自研清洗须有遍历不动点测试。
- 输出侧 CSP 限制内联事件；禁用 iframe 等危险标签（白名单标签/属性重建，而非黑名单删除）。

