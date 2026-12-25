---
id: web-generic-xss-ie-mshtml-jscript9-decode-boundary-inline-event-wrapper
title: 'IE 解析三层编码边界（mshtml/jscript9）：实体处处解码、javascript: URL 进 IsScriptExecutableUrl 时实体已解、URL 编码随后解、script 原文交 DefaultCompile；事件属性被包成 function onclick(event){...} 只解实体'
type: scenario
domain: web
path: web/generic/xss
technique: ie-mshtml-jscript9-xss-decode-boundary-inline-event-wrapper
tags:
- xss
- encoding
- ie
- mshtml
- jscript9
- html-entity
- url-encoding
- event-handler
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1496
  verified_at: '2026-12-22T00:52:25+08:00'
  notes: '已对照原文及 5 张 WinDbg 截图核对：IE mshtml/jscript9 三层编码边界（实体处处解、javascript: URL 再解 URL 编码、script 原文交 DefaultCompile）与事件属性包成 function onclick(event){...} 只解实体，机制与原文一致；已修正 IsScriptExecutableUrl 断点处仅实体已解码、URL 解码发生于其后的表述。dedup 仅命中自身草稿，与通用 HTML5 解码顺序卡为 append_scenario 互补（新增 IE 内部函数与事件 function 封装原子事实）；无受影响版本。'
url: /docs/web/generic/xss/web-generic-xss-ie-mshtml-jscript9-decode-boundary-inline-event-wrapper/
draft: false
kb_aliases:
- IE XSS 编码边界
- mshtml jscript9 解码
- javascript 伪协议只解 URL 和实体
- 事件属性 只解码实体
- script 标签 原文交 JS 引擎
- onclick function 封装
- IsScriptExecutableUrl
---

## 一句话结论

IE 中 HTML 由 `mshtml.dll` 解析、JS 由 `jscript9.dll` 执行：mshtml 只对所有 HTML 实体编码做解码（亲儿子）；`href=javascript:` 类伪协议在生成链接时经 `mshtml!IsScriptExecutableUrl` 判断（进入该函数时实体已解码而 `%XX` 仍为原文，随后 URL 解析阶段再做 URL 解码；协议名不能编码）；`<script>` 标签内的 JS 原文原封不动传给 `jscript9!ScriptEngine::DefaultCompile`；`on*` 事件属性则被 mshtml 拼成 `function onclick(event){ 用户代码 }` 后交 JS 引擎编译（`ParseProcedureText`），其中只有实体编码被解码——因此按上下文只应选对应编码：实体编码处处可用，URL 编码仅在 javascript: 伪协议的 URL 语境有效。

## 原理

- **浏览器即解释器**：mshtml 扫描 `<` 进入元素对象定义（标签名→对象、属性→成员赋值），遇到 `>` 或成对标签结束；属性值里出现 `>` 会把后续文本丢弃，故需实体编码表达特殊字符。
- **script 标签**：断 `jscript9!ScriptEngine::DefaultCompile`，`esp+4` 指向 mshtml 传来的 JS 字符串；内容为 script 的 innerHTML 原文（截图 02 显示 `function test(){...}` 原样）。
- **javascript: 伪协议**：mshtml 先拿到 href 原始字符串，生成链接（绝对/相对路径）时调用 `mshtml!IsScriptExecutableUrl` 判断是否 js 伪协议；进入该函数时实体编码已解码（`&lt;&#x61`→`<a`）而 `%6a` 仍为原文，该语境是 URL 形式（IE 支持 http/https/ftp/file 等），随后 URL 解析阶段再做 URL 解码（第二次断在 `DefaultCompile` 时传入的已是 `alert('\x3a\/?\u0061j<a');`）——故 `javascript:%61%6c%65%72%74%28%32%29` 能执行；`javascript%3aalert(3)` 因协议名被编码无法识别不执行。
- **事件属性**：断 `DefaultCompile` 可见字符串为 `function onclick(event){.alert("111111111);alert('\x3a\/?\u0061%6a<a');}.`——用户代码被包进 `function onclick(event){...}`（入口 `jscript9!ScriptEngine::ParseProcedureText`），作为 windows 消息回调的事件函数；其中只有 HTML 实体被 mshtml 解码，`%6a`、`\u0061`、`\x3a` 均原样交给 JS 引擎。
- **作者实验**：想利用函数拼装改 `onclick="};alert(1);function x(event){"` 无实际意义（无论如何都会执行）。
- **结论**：IE 解析 HTML 时只对所有实体编码解码；解析 URL 时额外解 URL 编码；script 标签原文不做处理（交给 JS 引擎自身处理 \u 等转义）。

## 触发条件

- 目标为 IE（mshtml + jscript9 架构）。
- 存在 XSS 注入点，payload 落在 HTML 属性/事件属性/javascript: URL/script 标签等不同上下文，且过滤按字面/单一编码判定。

## 利用步骤

1. 判断上下文：事件属性（仅实体）、href 的 javascript:（URL+实体，协议名不可 URL 编码）、`<script>`（原文）或普通 HTML（实体）。
2. 事件属性内用 HTML 实体（如 `&#39;`）构造引号等；不要依赖 `\u` 等 JS 转义被 HTML 解码。
3. javascript: 伪协议内对参数做 URL 编码（协议名保持明文或 HTML 实体）。
4. script 标签内依赖 JS 引擎自身语义（\u 等），不用 HTML 实体。
5. 用 WinDbg 断 `jscript9!ScriptEngine::DefaultCompile` / `mshtml!IsScriptExecutableUrl` 验证传入字符串形态。

## PoC

```html
<a href="javascript:alert('\x3a\/?\u0061%6a&lt;&#x61');">test</a>
<input value="tttttt" onclick="alert(111111111);alert('\x3a\/?\u0061%6a&lt;&#x61');" />
<script>alert('\x3a\/?\u0061%6a&lt;&#x61');</script>
```

```text
javascript:%61%6c%65%72%74%28%32%29   → 执行（URL 解码参数）
javascript%3aalert(3)                  → 不执行（协议名被编码）
```

## 变体与关联

- 同内容已有 [[web-generic-xss-decode-order-html-url-js-svg-entity]]（HTML→URL→JS 三段解码与 svg 实体）与 [[web-generic-xss-js-unicode-escape-scope-identifier-string-only]]（\u 作用域与同一组 payload 判定表）；本卡补 IE 调试视角的 mshtml/jscript9 边界与 onclick function 封装。

## 检测与防御

- 按输出上下文正确编码；不依赖“编码后不可读”当作安全；CSP 禁内联脚本与事件属性。
