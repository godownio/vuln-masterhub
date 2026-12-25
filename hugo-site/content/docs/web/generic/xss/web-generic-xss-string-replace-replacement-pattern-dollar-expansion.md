---
id: web-generic-xss-string-replace-replacement-pattern-dollar-expansion
title: String.replace 替换串里的 `$'` / 反向引用模式展开：用户输入作 replacement 时拼接模板上下文绕过 JSON.stringify 引号
type: scenario
domain: web
path: web/generic/xss
technique: string-replace-replacement-pattern-dollar-expansion
tags:
- xss
- javascript
- string-replace
- replacement-pattern
- dollar-sign
- template-injection
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T20:59:40+08:00'
  notes: 已对照原文 %level% 题核对：JSON.stringify 后仅替换 <> 再作 userTemplate.replace(/%userData%/, userInput) 的 replacement 字符串、$' 展开匹配右侧 </script>、$` 展开匹配左侧 <script>let some = ，结果 <script>let some = "</script><script>let some = alert(1)//"</script>、payload $'$`alert(1)//（14 字符）与图 30/31 一致；无版本声明；无未验证点
url: /docs/web/generic/xss/web-generic-xss-string-replace-replacement-pattern-dollar-expansion/
draft: false
kb_aliases:
- $' 替换模式 XSS
- $` 替换模式
- String.replace replacement string injection
- 替换串 特殊变量名
- replace 用户输入 replacement
---

## 一句话结论

当代码 `userTemplate.replace(/%userData%/, userInput)` 把用户输入（哪怕是 `JSON.stringify(s)` 后带双引号的字符串）当 replacement 字符串传入而非函数时，`String.prototype.replace` 会解释替换串里的特殊模式：`$'` 展开为匹配子串右侧内容、`` $` `` 展开为左侧内容。提交 `$'$`alert(1)//`（14 字符）：JSON.stringify 包裹的双引号之间，`$'` 带出 `</script>`、`` $` `` 带出 `<script>let some = `，拼出两段脚本后第二段执行 `alert(1)`。

## 原理

- **replace 的替换字符串特殊变量**：`str.replace(search, replacementString)` 里 replacement 中的 `$$`→`$`、`$&`→整个匹配、`` $` ``→匹配子串左侧的文本、`$'`→匹配子串右侧的文本、`$n`→分组（需 RegExp）。这些展开发生在引擎内部，与用户输入里是否“看起来危险”无关。
- **本题代码**：
  ```js
  const userInput = JSON.stringify(s).replace(/[<]/g, '%lt').replace(/[>]/g, '%gt');
  const userTemplate = '<script>let some = %userData%</script>';
  return userTemplate.replace(/%userData%/, userInput);
  ```
  `JSON.stringify` 保证引号/反斜杠安全，看起来是把字符串安全放进模板；但用户可控的 `s` 成了 replacement 字符串，`$` 模式被展开。
- **代入 payload `$'$`alert(1)//`**：`JSON.stringify(s)` = `"$'$`alert(1)//"`（外层双引号 + 原字符串）。replace 展开后得到：
  `<script>let some = "</script><script>let some = alert(1)//"</script>`
  （`$'` 处插入 `<script>let some = ` 右侧的 `</script>`；`` $` `` 处插入左侧的 `<script>let some = `；加上原有双引号与 `alert(1)//`。）
- **HTML 解析结果**：第一段 `<script>` 内只有 `let some = "`（语法错误但无碍）；`</script>` 结束它；后面 `<script>let some = alert(1)//"</script>` 是合法脚本，`alert(1)` 执行，`//` 注释尾部引号。
- **本质**：用户输入作为 replacement 字符串时获得了“引用模板匹配点周围文本”的能力，可把前后标签/引号拼接成新的脚本上下文——安全编码（JSON.stringify）被替换模式的语义绕过。

## 触发条件

- 代码用 `String.prototype.replace(pattern, replacementString)`，且 replacement 为用户可控字符串（直接或经 JSON.stringify 等包装）、pattern 可为字符串/正则。
- 被替换的模板包含标签/引号等上下文（HTML/JS 模板拼接）。
- 页面允许内联脚本，结果按 HTML 返回。

## 利用步骤

1. 定位 `template.replace(placeholder, userInput)` 调用，确认第二参是字符串且含用户数据。
2. 读出模板中匹配点左侧文本 `L` 与右侧文本 `R`：本例 L=`<script>let some = `，R=`</script>`。
3. 用 `` $` `` 与 `$'` 拼接 L、R：`$'` 引入 R（闭合当前 script），`` $` `` 引入 L（生成新 script 前缀 + 语句开头）。
4. 在中间写 `alert(1)//` 使尾部引号被注释：payload `$'$`alert(1)//`。
5. 返回 HTML 中第二段 `<script>` 执行 alert(1)。

## PoC

```js
// 输入（14 字符）
$'$`alert(1)//

// userTemplate.replace 结果
<script>let some = "</script><script>let some = alert(1)//"</script>
```

## 变体与关联

- 若用户输入直接作为 replacement（无 JSON.stringify），更直接：`$'`/`` $` `` 可任意复制模板上下文；`$&`（匹配本身）、`$1` 分组同样可用。
- 既有卡 web-generic-xss-client-extend-proto-inherited-replace-pattern：原型污染把 attackers 值送进 replace 的 replacement 并用 `$`` 模式闭合属性（不同前置链，同一 replace 模式机制）。
- replaceAll/带 g 标志、正则 pattern 时 `$n` 分组引入额外素材。

## 检测与防御

- 用函数替换器：`str.replace(pattern, () => userInput)`（replacement 为函数时不做 `$` 展开），或先把用户输入中 `$` 转义为 `$$`。
- 根本：不要用 String.replace 拼 HTML/JS 上下文，使用上下文自动转义模板引擎/DOM API。
- 静态审计：grep `.replace(` 第二参来自请求参数的位置；CSP 限制内联脚本。

