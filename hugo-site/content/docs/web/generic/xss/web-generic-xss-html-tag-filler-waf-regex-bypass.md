---
id: web-generic-xss-html-tag-filler-waf-regex-bypass
title: HTML 标签各语法位置的填充符 fuzz 绕过 WAF 与正则过滤
type: scenario
domain: web
path: web/generic/xss
technique: xss-html-filler-waf-regex-bypass
tags:
- xss
- waf
- bypass
- filter
- tokenizer
- whitespace
- control-character
- event-handler
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1206
  verified_at: '2026-12-14T02:36:17+08:00'
  notes: 已对照原文与4张截图核对：五位置填充符集合、%0B 原理、组合 payload 均一致；原文无组件版本信息，未设 affected_versions。
url: /docs/web/generic/xss/web-generic-xss-html-tag-filler-waf-regex-bypass/
draft: false
kb_aliases:
- XSS 填充符绕过
- HTML 空白符 WAF 绕过
- '%0B 垂直制表 XSS 绕过'
- filler 绕过 onxxx= 匹配
- 控制字符拆分 alert( 特征
---

## 一句话结论

当 WAF/过滤器只用正则匹配 `on\w+=`、`=alert`、`alert(` 等"正常形态"特征、而没有穷举 HTML 词法允许的全部分隔符时，可以按标签的五个语法位置逐位插入填充符（空格/`%09`/`%0A`/`%0D`/`%0C`、标签名后的 `/`、无引号值内的 `%0B` 垂直制表等）打散特征串，同时浏览器仍按原语义解析并执行事件属性。

## 原理

以 `<svg onload=alert()>` 为模型，可把标签拆成五个可插入填充符的位置：标签名与事件之间、事件名与 `=` 之间、`=` 与函数之间、函数名与 `()` 之间、结束标签处。各位置成立的原因不同：

- **属性分隔位置（前三个位置）**：HTML tokenizer 把 ASCII 空白（空格、`\t`、`\n`、`\f`、`\r`）一律当作属性间的分隔符；在"属性名之前"状态遇到 `/` 会先按自闭合标记处理，下一个字符不是 `>` 时又回到属性名状态，因此 `/` 和 `/任意字符/` 也等价于分隔符。这些字符插入后属性语义完全不变，但正则里的字面量（如 `onload=`、`on\w+=`）不再匹配。
- **函数名与括号之间（`%0B`）**：JavaScript 的空白定义包含垂直制表 U+000B，但 HTML 的空白定义不包含它。因此在无引号属性值 `onload=alert%0B()` 中，tokenizer 不会在 `alert` 处截断属性值，整个 `alert\v()` 作为一个属性值交给 JS 解析，而 JS 把 `\v` 当空白，仍解析为 `alert()` 调用。若改用 `%0A` 等 HTML 空白放在引号外，属性值会在 `alert` 处结束，`()` 沦为标签内无意义内容，调用失效——此时必须把 `%0A` 放进引号内：`onload="alert%0a()"`，值内换行对 JS 仍是空白。
- **结束位置**：`>` 前的空白、`//`（按自闭合标记处理后被忽略）不影响属性生效；甚至省略 `>`，HTML 规范允许开始标签在 EOF 时被解析，已出现的属性照样生效。

根因是过滤发生在字符串/单行层面，而浏览器在 HTML token 与 JS 语法层面解析：填充符"破坏"了特征串的字面形态，却不改变任何一层解析语义。

## 触发条件

- 用户输入落在 HTML 标签/属性上下文，服务端未做上下文输出编码（可注入标签或事件属性）；
- 过滤实现为正则/黑名单式，只匹配普通空格或部分空白，未穷举 HTML 空白与控制字符，也未对输入做归一化；
- 浏览器按 HTML 解析响应（非纯文本/JSON 上下文）。

## 利用步骤

1. 用无害 payload 确认输出点位于 HTML 上下文、事件属性可注入。
2. 用 `onload`、`onerror`、空格、`alert(` 等特征探测过滤规则覆盖了哪些位置。
3. 对五个语法位置逐位用填充符集合 fuzz（见 PoC），观察拦截与弹窗情况，找出未被规则覆盖的字符。
4. 组合多个位置构造同时绕过 `on\w+=`、`=alert`、`alert(` 三类规则的 payload。

## PoC

各位置可用填充符（均可重复叠加）：

- 标签名与事件之间：`%20`、`/`、`%09`、`%0A`、`%0D`、`/任意字符/`（如 `/xxx/`）、`%0C`
  - `<svg%09%09onload=alert()>`、`<svg/onload=alert()>`、`<svg/xxx/onload=alert()>`、`<svg%0conload=alert()>`
- 事件名与 `=` 之间：`%20`、`%09`、`%0A`、`%0D`、`%0C`
  - `<svg onload%09%09=alert()>`
- `=` 与函数之间：同上
  - `<svg onload=%0aalert()>`
- 函数名与 `()` 之间：`%0B`（无引号时唯一可用；引号内可用其他空白）
  - `<svg onload=alert%0b%0b()>`、`<svg onload="alert%0a()">`
- 结束处：`%20`、`//`、`%0A`、`%0D`、`%09`、`%0C`，或直接省略 `>`
  - `<svg onload=alert()%0a%0a`、`<svg onload=alert()//>`

组合 payload：`<svg%0a%0aonload%09=%0aalert%0b()%0a`，可同时绕过匹配 `onxxx=`、`=alert`、`alert()` 的规则。在 brutelogic xss 测试页上，`%09` 分隔标签/事件、`%09` 分隔事件/`=`、`%0B%0B` 分隔函数/括号、尾部 `%0A%0A` 省略 `>` 四种形态均确认弹窗。

## 变体与关联

- 与 `web-generic-xss-tag-regex-html-tokenizer-bypass` 同属"正则 vs HTML 词法差异"家族，该卡覆盖未闭合标签、`</style >` 结束标签空白、换行拆 `on` 与 `=`；本卡聚焦同一标签内部各分隔位置的全字符集枚举。
- 与 `web-generic-xss-filter-bypass-encoding-obfuscation` 的空白替代要点重叠，但本卡补充了 `%0B`（HTML 非空白/JS 空白）这一关键差异和按位置建模的 fuzz 方法。
- 变体：同一思路可平移到其他事件属性、`src`/`href` 属性值分隔、以及表单/标签内任意"关键字+符号"特征串的拆解。

## 检测与防御

- 根本措施是上下文输出编码：属性值用引号包裹并做 HTML 实体编码，禁止用户输入直接进入标签结构；
- 过滤不要用正则黑名单，改用 HTML 解析器 + 标签/属性白名单；
- WAF 规则入库前对输入做控制字符归一化，显式拒绝 `%0B`、`%0C` 等非常见控制符，并同时对"去空白后的骨架"做匹配；
- 部署 CSP 限制内联事件处理器执行，降低绕过成功后的危害。
