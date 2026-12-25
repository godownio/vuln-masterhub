---
id: web-generic-xss-double-insertion-backslash-escape-template-quote
title: 同一输入插入模板两处双引号字符串：末尾反斜杠转义模板引号跨过两插入点，`];alert(1)//\` 闭合语句执行
type: scenario
domain: web
path: web/generic/xss
technique: double-insertion-backslash-escape-template-quote
tags:
- xss
- javascript
- js-string-context
- template-injection
- backslash
- htmlentities-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T20:59:37+08:00'
  notes: 已对照原文 Entities 题核对：htmlentities 转义 &<>"' 不转义反斜杠、模板 obj["${s}"] = "${s}" 同一输入两处插入、payload ];alert(1)//\（13 字符，末尾反斜杠）与图 25 输出一致；反斜杠转义第一处模板引号使 JS 字符串跨到第二处插入前的引号才闭合，第二处的 ]; 闭合索引并执行 alert(1)，// 注释余下代码，推导正确；无版本声明；无未验证点
url: /docs/web/generic/xss/web-generic-xss-double-insertion-backslash-escape-template-quote/
draft: false
kb_aliases:
- 双插入点反斜杠
- 模板两处插值 引号配对
- obj["${s}"] = "${s}" 绕过
- HTML 实体转义不转义反斜杠
- backslash escapes template quote
---

## 一句话结论

模板在 `<script>` 里把同一用户输入插进两处：`obj["${s}"] = "${s}";`（先做 HTML 实体转义 `&<>"'`，不转义反斜杠）。提交 `];alert(1)//\`（末尾一个反斜杠）：反斜杠把第一处插入后的模板引号 `"` 转义，JS 字符串一直延续到第二处插入前的引号才闭合；第二处插入开头的 `];` 正好闭合 `obj[...]` 索引并结束语句，接着 `alert(1)//` 执行、注释掉余下代码——输入 `];alert(1)//\` 成功 alert(1)。

## 原理

- 模板：`` return `<script>\n var obj = {};\n obj["${s}"] = "${s}";\n</script>`; ``，`htmlentities(s)` 把 `& < > " '` 换成数字实体，但反斜杠 `\` 不在转义表内。
- 代入 `s = ];alert(1)//\` 后输出（HTML 实体转义不影响 `]` `;` `/` 反斜杠）：
  ```
  <script>
    var obj = {};
    obj["];alert(1)//\"] = "];alert(1)//\";
  </script>
  ```
- JS 解析过程：`obj[` 后 `"` 开字符串；输入第一个字符序列里的反斜杠 + 模板紧随的 `"` 组成 `\"`（被转义，不结束字符串）；继续穿过 `] = ` 直到第二处插入前模板自带的 `"` 才遇到未转义引号，字符串结束。这样字符串跨过了两处插入点，内容是 `];alert(1)//\"] = `。
- 紧接着来自第二处插入的 `]` 闭合 `obj[...]` 索引，`;` 结束赋值语句；同一插入剩余的 `alert(1)` 作为代码执行；其后的 `//` 把模板结尾 `\";` 注释掉，语法完整。
- **本质**：HTML 实体转义只处理 HTML 元字符，对 JS 字符串元字符（反斜杠、引号）无效；同一变量多处插值、任何一处输入末尾的 `\` 会“吞掉”模板另一处的引号，改变字符串边界配对，导致跨插值注入。

## 触发条件

- 用户输入在 `<script>` 内被多处插值（同一变量插到两个字符串字面量/上下文），或插在字符串末尾紧邻引号的位置。
- 只做了 HTML 实体/字符转义，未做 JS 字符串转义（未转义 `\`、引号或未用 JSON.stringify）。
- 页面允许内联脚本并输出为 HTML。

## 利用步骤

1. 观察模板：`obj["${s}"] = "${s}";`，两处引用同一输入，转义仅 `&<>"'`。
2. 构造 payload 以 `\` 结尾，让第一处插入转义模板的 `"]` 中的 `"`，使字符串跨入下一段；再用 `]` 提前闭合索引、`;` 结束语句。
3. payload：`];alert(1)//\`（13 字符）→ 代入后 `obj["];alert(1)//\"] = "];alert(1)//\";`，`//` 注释余下模板引号与分号。
4. 浏览器执行 alert(1)。

## PoC

```
输入（13 字符，结尾是反斜杠）:
];alert(1)//\

输出（节选）:
obj["];alert(1)//\"] = "];alert(1)//\";

等效执行的 JS:
obj["];alert(1)//\"] = "];alert(1)//\";  // 索引闭合、语句结束后 alert(1) 执行，// 注释余下
```

## 变体与关联

- 相关卡：web-generic-xss-template-literal-absorbs-unclosed-quote（多输出点用反引号模板封闭中间代码）——机制相近（插值点跨接），本卡是反斜杠转义模板引号。
- 同类其他绕过：输入含 JS 引号 `'` 闭合字符串；`</script>` 截断脚本；反斜杠还可用于构造 `\uXXXX`/`\xHH` 异形转义。
- 模板中同一输入插入次数越多，可用配平组合越多。

## 检测与防御

- 不要用字符串模板拼 `<script>`：改用 `JSON.stringify` 输出到 `<script type="application/json">` 等数据块，或在 HTML 属性/`data-*` 中传递后 JSON.parse。
- 若必须内联：对 JS 字符串上下文使用上下文正确转义（转义 `\`、引号、换行、`<`/`>`），或使用前端框架自动转义插值 + CSP nonce。
- 检测：注重点“同一参数多次插入同一 `<script>`”（双插入）；可用 DAST 规则探测反斜杠结尾的反射。

