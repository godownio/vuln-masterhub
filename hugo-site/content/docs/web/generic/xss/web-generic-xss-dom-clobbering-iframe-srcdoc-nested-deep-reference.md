---
id: web-generic-xss-dom-clobbering-iframe-srcdoc-nested-deep-reference
title: DOM Clobbering 用 iframe name+srcdoc 嵌套构造三层以上深层全局引用（a.b.c / a.b.c.d）
type: scenario
domain: web
path: web/generic/xss
technique: dom-clobbering-iframe-srcdoc-nested-named-access
tags:
- web
- xss
- dom-clobbering
- iframe
- srcdoc
- named-property
- windowproxy
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1211
  verified_at: '2026-12-14T03:42:46+08:00'
  notes: 已对照原文全文核对：iframe name+srcdoc 嵌套构造 a.b.c/a.b.c.d、setTimeout 延时与引号编码限制均与原文一致；原文仅演示引用解析为 cid:Clobbered，未打通端到端 XSS，confidence medium 合理。
url: /docs/web/generic/xss/web-generic-xss-dom-clobbering-iframe-srcdoc-nested-deep-reference/
draft: false
kb_aliases:
- iframe name contentWindow 命名属性
- srcdoc 嵌套 iframe
- DOM Clobbering 三层引用
- a.b.c.d 引用劫持
- 深层变量覆盖
---

## 一句话结论

当页面脚本使用 `a.b.c`、`a.b.c.d` 这类三层以上的深层全局引用时，单个元素无法直接构造同名嵌套结构，攻击者可用带 `name` 的 iframe 把其 contentWindow 挂成全局命名属性，再在 `srcdoc` 里嵌套下一层 iframe 或同名 id 锚标签，逐层拼出与目标引用完全一致的属性链，把最末段替换为攻击者控制的字符串（如锚的 href）。

## 原理

- Window 的命名属性支持 iframe：`<iframe name=a>` 使全局 `a` 解析为该 iframe 的 contentWindow（WindowProxy），而不是元素本身。
- contentWindow 上的属性访问同样走命名属性查找，因此在 iframe 的 `srcdoc` 文档里再放 `<iframe name=b>`，`a.b` 就得到第二层 iframe 的 contentWindow，实现任意深度的逐层拼接。
- 最末一段需要返回字符串时，用锚标签：`a.b.c` 中 `c` 是内层文档里带 `id=c` 的锚元素，字符串化（`alert`/拼接）时 HTMLAnchorElement.toString() 返回其 `href`，攻击者因此能控制链末端值。
- 若末段需要再深一层（`a.b.c.d`），在 `srcdoc` 里放两个同 `id=c` 的锚（第二个带 `name=d`），`a.b.c` 成为 HTMLCollection，`a.b.c.d` 经集合命名访问取到第二个锚，再字符串化为其 href。
- 限制：srcdoc 属性值需要嵌套引号，层级越深越要对引号编码；iframe 渲染是异步的，读取 clobbered 值必须发生在 iframe 文档就绪之后（原文用 setTimeout 延时）。

## 触发条件

- HTML 注入点允许 `iframe` 标签及其 `name`、`srcdoc` 属性（不少自定义过滤器和默认净化配置会移除 iframe，此时不成立）。
- 目标脚本使用未声明的深层全局引用 `a.b.c`/`a.b.c.d`，且其值最终进入有实际影响的 sink（拼接 HTML、跳转、请求参数等）。
- 目标脚本读取该引用的时机晚于 iframe 渲染（注入位置在脚本前，或业务逻辑延后触发）。

## 利用步骤

1. 审计脚本，找出未声明的多层全局引用及读取时机。
2. 按引用深度设计 iframe 嵌套：每层一个 `<iframe name=... srcdoc="...">`，引号逐层交替/编码。
3. 末层放锚标签承载 payload（`href` 为要注入的字符串）；需要 `a.b.c.d` 时在末层用两个同 id 锚形成集合。
4. 待 iframe 渲染完成后触发目标逻辑，观察 clobbered 值进入 sink。

## PoC

三层引用 `a.b.c`：

```html
<iframe name=a srcdoc="
<iframe name=b srcdoc='<a id=c name=d href=cid:Clobbered>test</a>'>"></iframe>
<script>setTimeout(()=>alert(a.b.c),500); // cid:Clobbered</script>
```

四层引用 `a.b.c.d`（末层同名 id 锚形成集合）：

```html
<iframe name=a srcdoc="
<iframe name=b srcdoc='<a id=c><a id=c name=d href=cid:Clobbered>test</a>'>"></iframe>
<script>setTimeout(()=>alert(a.b.c.d),500); // cid:Clobbered</script>
```

## 变体与关联

- 深度变体：继续嵌套 iframe 可构造更深引用，代价是引号编码复杂度上升。
- 末层变体：`a.b.c.d` 用同名 id 锚集合的命名访问；也可用 form+input 的 `idValue1.idValue2.value` 读控件 value。
- 关联：[[web-generic-xss-dom-clobbering-window-name-collision]]（单层命名属性基础）；[[web-generic-xss-dom-clobbering-htmlcollection-anchor-cid-quote-injection]]（二层 HTMLCollection 与 cid: 引号保留技巧）。
- 边界：原文只演示了引用被解析为 `cid:Clobbered`（alert 输出），未给出完整的端到端 XSS；最终危害取决于目标脚本如何使用该值，故 confidence 定为 medium。

## 检测与防御

- 检测：页面出现带 `name` 的 iframe 或 `srcdoc` 嵌套；运行期全局变量解析为 WindowProxy/HTMLCollection/HTMLAnchorElement。
- 防御：净化时移除 `iframe`（尤其 `srcdoc`）与 `id`/`name` 属性；深层配置一律 `const`/`let` 声明于模块作用域并冻结；读取前做类型检查；CSP 限制 frame 来源只能降低可用性，不能修复 clobbering 本身。
