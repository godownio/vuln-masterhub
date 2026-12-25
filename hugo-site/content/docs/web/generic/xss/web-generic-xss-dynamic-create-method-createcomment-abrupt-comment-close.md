---
id: web-generic-xss-dynamic-create-method-createcomment-abrupt-comment-close
title: JS 动态 create* 方法选 createComment 注释节点：innerHTML 输出 `<!-->` 空注释突然闭合，注入 script
type: scenario
domain: web
path: web/generic/xss
technique: dynamic-create-method-createcomment-abrupt-comment-close
tags:
- xss
- dom-xss
- javascript
- html-parser
- comment-node
- createcomment
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T20:58:45+08:00'
  notes: 已对照原文 DOM 题核对：document['create'+m[0]].apply 动态派发、Comment#><script>alert(1)</script> 34 字符与 <!--><script>alert(1)</script>--> 输出、iframe onload 32 字符变体、TextNode#foo 对照均与原文及图 05/06 一致；无版本声明；无未验证点
url: /docs/web/generic/xss/web-generic-xss-dynamic-create-method-createcomment-abrupt-comment-close/
draft: false
kb_aliases:
- createComment XSS
- 动态方法名 document.create
- <!--> 空注释闭合
- abrupt-closing empty comment
- createComment 注入 script
- document.create + m[0]
---

## 一句话结论

当代码用 `document['create' + 用户输入].apply(document, 用户输入.split('#').slice(1))` 这类按输入动态拼方法名的方式创建节点、再返回容器 `innerHTML` 时，攻击者可选 `createComment` 创建注释节点并传 `><script>alert(1)</script>`；注释节点序列化成 `<!--><script>alert(1)</script>-->`，HTML 解析器把 `<!-->` 识别为“空注释突然闭合”，紧随其后的 `<script>` 立即作为页面脚本执行。

## 原理

- **动态方法派发**：代码把输入按 `#` 切分，`document['create' + m[0]].apply(document, m.slice(1))` 的 `m[0]` 可以是任意 `document.create*` 方法名（createElement / createTextNode / createAttribute / createComment 等），`m.slice(1)` 是这些方法的参数——方法名与参数全由用户控制。
- **createComment 的序列化**：`document.createComment(data)` 创建注释节点；把节点 append 到容器 div 后读 `a.innerHTML`，注释会序列化为 `<!--` + data + `-->`。
- **`<!-->` 的空注释特殊规则**：按 HTML 规范，在 comment start 状态看到 `>` 会立即以“空注释”结束（abrupt-closing of empty comment）。data 以 `>` 开头时输出正是 `<!-->`：注释在前 5 个字符处闭合，随后的 `<script>alert(1)</script>` 成为正常文档内容被执行；末尾的 `-->` 只作为普通文本。
- **备选**：`Comment#><iframe onload=alert(1)` 同样成立（iframe 标签直接在文档里解析并触发 onload）。
- 常见对照：输入 `TextNode#foo` 走 `document.createTextNode("foo")`，说明这套“方法名+参数”拼装接口本身的设计出发点，但并未限制方法名白名单。

## 触发条件

- 应用存在按用户输入动态选择 `document.create*` 方法的逻辑（如 `document['create'+m[0]]`），或任何让用户控制节点类型 + 节点数据的 DOM 构造代码。
- 构造出的节点被 append 到容器且结果通过 `innerHTML`/`outerHTML`/`document.write` 等 HTML 解析路径输出到页面。
- 输出未对注释节点中的 `>` 等做 HTML 序列化安全处理，页面允许内联脚本（无严格 CSP）。

## 利用步骤

1. 观察接口约定（例如输入 `TextNode#foo` → `document.createTextNode("foo")`），确认 `#` 前是被拼进 `document['create'+x]` 的方法名后缀。
2. 选 `createComment` 作为方法（`Comment#` 前缀），参数以 `>` 开头闭合注释开头 `<!--`。
3. 输入 `Comment#><script>alert(1)</script>`（34 字符）；输出为 `<!--><script>alert(1)</script>-->`，`<!-->` 为空注释突然闭合，`<script>` 执行 alert(1)。
4. 若需要更短或不想写 script 标签，可用 `Comment#><iframe onload=alert(1)`（32 字符）。

## PoC

```js
// 输入 A
Comment#><script>alert(1)</script>
// 等价执行：document.createComment("><script>alert(1)</script>")
// a.innerHTML 输出：
<!--><script>alert(1)</script>-->

// 输入 B（更短，iframe onload）
Comment#><iframe onload=alert(1)
```

## 变体与关联

- 其他 `document.create*` 方法：`createElement` 无法携带属性（易被过滤）；`createAttribute` 需再 setAttribute；`createComment` 正好因 `<!-->` 规则免标签/属性过滤。
- HTML 注释闭合的其他形式：标准 `-->`、`--!>`（另一既有卡），本卡是 `<!-->` 空注释突然闭合，触发条件更窄（必须位于注释开头）。
- 与“危险 DOM 方法派发”（innerHTML/eval/setTimeout 把用户输入当代码/名字）同属“用户控制方法名/接收者”的 DOM-XSS 模式。

## 检测与防御

- 不要用用户输入拼 JS 方法名：`document.create*` 用白名单映射（`{text: document.createTextNode, ...}`）。
- 输出到 HTML 时对注释节点 data 做安全处理（禁止或转义 `>`、`--`），或在 append 后改走 `textContent`。
- 使用 Trusted Types / 严格 CSP 限制内联脚本；DOM 构造直接用安全 API（createElement+textContent）。

