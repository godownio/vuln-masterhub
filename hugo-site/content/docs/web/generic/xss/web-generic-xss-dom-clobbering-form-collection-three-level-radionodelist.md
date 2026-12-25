---
id: web-generic-xss-dom-clobbering-form-collection-three-level-radionodelist
title: DOM Clobbering 表单集合构造三层引用 x.y.z：HTMLCollection+name+控件 id 与 RadioNodeList forEach
type: scenario
domain: web
path: web/generic/xss
technique: dom-clobbering-form-collection-three-level
tags:
- web
- xss
- dom-clobbering
- form
- htmlcollection
- radionodelist
- named-property
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1211
  verified_at: '2026-12-14T03:43:47+08:00'
  notes: 已对照原文全文核对：两个同 id form 构造 x.y.z 三层引用、form 控件命名关系表（button/fieldset/image/img/input/object/output/select/textarea）及 RadioNodeList forEach 示例均与原文一致；未定义属性无 DOM property 的边界亦一致。
url: /docs/web/generic/xss/web-generic-xss-dom-clobbering-form-collection-three-level-radionodelist/
draft: false
kb_aliases:
- 表单集合三层 clobbering
- x.y.z 引用劫持
- form name 控件 id 三层命名访问
- RadioNodeList clobbering
- form forEach 劫持
---

## 一句话结论

当页面脚本读取 `x.y.z` 三层全局引用（或对 `x.y` 调用 `forEach` 等数组方法）时，攻击者用两个同 `id` 的 form（第一个同时带 `name=y` 且内含 `id=z` 控件）构造 HTMLCollection → form 命名访问 → 控件的三级链条，即可把任意深度的引用替换成攻击者元素；当 form 内多个控件共享同一 `id`/`name` 时，Chrome 返回 [object RadioNodeList]，可直接调用 `forEach`。

## 原理

- 多个同 `id` 的 form 让 `window.x` 成为 HTMLCollection；集合的命名访问按成员 `id`/`name` 取元素，`x.y` 命中第一个 form（`name=y`）。
- HTMLFormElement 是带命名属性 getter 的 legacy platform object，`x.y.z` 再经 form 的命名访问命中其后代控件（`id=z`），三层引用全部落在注入元素上。
- 表单命名访问覆盖的控件类型很广：button、fieldset、image、img、input、object、output、select、textarea（与 form 组合均构成命名关系），因此 `x.y.value`、`x.y.z.value` 等读法都能被喂入任意字符串。
- 当 form 内多个 listed element 共享同一 `id`/`name`（如两个 `id=y` 的 input），Chrome 把 form 的该命名属性返回为 RadioNodeList（类数组对象），`forEach` 等数组方法可用——脚本若对"预期数组"调用 forEach，会遍历攻击者注入的元素。
- 注意 `x.y` 的第二段必须是成员元素的 `id`/`name`，不能是自定义属性：HTML 规范未定义的属性没有对应 DOM property，`<form id=x y=123>` 的 `x.y` 是 undefined。

## 触发条件

- HTML 注入点允许 `form`、`input`/`output`/`select` 等控件及 `id`/`name` 属性。
- 目标脚本使用未声明的三层全局引用 `x.y.z`，或把 `x.y` 当数组/类数组调用 `forEach`/`length`/索引。
- clobbered 值最终进入有影响的 sink（读取 `.value`、遍历后拼接、作为配置使用等）。

## 利用步骤

1. 审计脚本，找 `x.y.z` 形式的深层引用或 `x.y.forEach(...)` 之类数组方法调用，确认 `x` 为未声明全局。
2. 构造两个同 `id=x` 的 form：第一个带 `name=y`，内部放目标第三段 `id=z` 的控件；第二个空 form 占位形成集合。
3. 若目标是数组方法，改为在一个 form 内放多个同 `id=y` 的 input，使 `x.y` 成为 RadioNodeList。
4. 触发业务逻辑，验证 `x.y.z` 解析到注入控件、`x.y.forEach` 遍历注入元素。

## PoC

三层引用 `x.y.z`：

```html
<form id=x name=y><input id=z></form>
<form id=x></form>
<script>
alert(x.y.z)  // [object HTMLInputElement]
</script>
```

RadioNodeList + forEach：

```html
<form id=x>
<input id=y name=z>
<input id=y>
</form>
<script>
x.y.forEach(element => alert(element))
</script>
```

## 变体与关联

- 控件类型变体：input 换成 output 可直接读 `x.y.value`（`<form id=x><output id=y>I've been clobbered</output>`）；select/textarea/button 同理。
- 集合顺序变体：第一个 form 也可只用 `id=y`，只要集合命名访问能命中即可。
- 浏览器差异：RadioNodeList 形态在 Chrome 观察为 `[object RadioNodeList]` 且带 forEach；其他浏览器需实测。
- 关联：[[web-generic-xss-dom-clobbering-window-name-collision]]（form+input 二层命名访问基础）；[[web-generic-xss-dom-clobbering-htmlcollection-anchor-cid-quote-injection]]（同名 id 锚集合二层构造）；[[web-generic-xss-dom-clobbering-iframe-srcdoc-nested-deep-reference]]（用 iframe 构造三层以上的另一条路线）。

## 检测与防御

- 检测：页面出现同名 `id` 的 form 或 form 内与脚本变量同名的控件；运行期 `x.y.z` 解析为 HTMLInputElement/HTMLFormElement 等异常类型。
- 防御：全局变量 `const`/`let` 声明并模块化；读取前做 `Array.isArray`/`typeof` 类型断言；净化时禁止 `form`/控件标签或 `id`/`name` 属性；避免直接对未校验的全局调用数组方法。
