---
id: web-generic-xss-u2028-line-separator-break-single-line-comment
title: JS 单行注释 // 内反射且 \r\n 被过滤：用 U+2028/U+2029 行分隔符提前终止 // 注释写出代码，--> 注释掉残余
type: scenario
domain: web
path: web/generic/xss
technique: u2028-line-separator-break-single-line-comment-html-close
tags:
- xss
- filter-bypass
- unicode
- line-separator
- js-comment
- html-comment
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1343
  verified_at: '2026-12-17T03:28:46+08:00'
  notes: 已对照原文代码及图01/02 核对：过滤 /[\r\n<\/"]/、模板 // console.log("INPUT");、U+2028 行分隔符断 // 注释再以 --> 收尾（原 payload 为 U+2028prompt(1)U+2028-->，卡内改 alert(1)），Chrome 控制台 U+2028 不可见与 IE 换行显示对比与图一致。原文未写受影响版本，未设 affected_versions 正确。无来源字段，无平台/赛事名。
url: /docs/web/generic/xss/web-generic-xss-u2028-line-separator-break-single-line-comment/
draft: false
kb_aliases:
- U+2028 断 // 注释
- 行分隔符 绕过 XSS
- U+2029 段落分隔符 注释逃逸
- HTML 注释 --> 闭合 JS
- JS 单行注释逃逸
---

## 一句话结论

当输入被放进 `<script>` 内的 `//` 单行注释（如 `// console.log("INPUT");`）且过滤 `[\r\n</"]` 时，可用 U+2028（LINE SEPARATOR）或 U+2029（PARAGRAPH SEPARATOR）——它们在 JS 里也是行终止符——提前结束 `//` 注释，把后面的 `alert(1)` 变成代码；`/` 被过滤不能用 `//`/`/*`，末尾再用一行 `-->`（HTML-like close comment）注释掉原代码残留的 `");`。

## 原理

- **JS 的行终止符不止 \r\n**：ECMAScript 的 LineTerminator 包括 LF、CR、U+2028、U+2029。`//` 单行注释一直吃到下一个行终止符为止——所以输入里一个 U+2028 就能结束注释，令后续文本被当代码解析。
- **过滤为什么挡不住**：`input.replace(/[\r\n</"]/g, '')` 删掉了 `\r`、`\n`、`<`、`/`、`"`，却没有处理 U+2028/U+2029。
- **用 `-->` 干掉残余**：模板是 `// console.log("` + input + `");`。输入 ` alert(1) -->` 后变成两行 `alert(1)` 和 `-->");`。Annex B 的 HTML-like close comment 规定：以行终止符开头、后跟 `-->` 的行是单行注释，所以 `-->");` 整行被注释，不产生语法错误。
- **为什么不用 `//`**：`/` 已在过滤字符集里，`//`、`/*` 都写不出来，`-->` 是唯一可用的注释序列（且 `-`、`>` 未被过滤）。
- **控制台里的隐形字符**：U+2028 在 Chrome 控制台里看起来像普通空格（原文截图对比），实际是 3 字节 UTF-8（`E2 80 A8`）；用 IE 控制台等能看到它占位。复制 payload 时要确认拿到的是真 U+2028。
- **前提**：输入被放入 `<script>` 内且处于 `//` 注释中（而非字符串字面量内），页面未做 HTML/JS 转义。

## 触发条件

- 白名单/黑名单过滤只删 `\r\n` 与 `<`、`/`、`"` 等字符，未覆盖 U+2028/U+2029。
- 输入输出在 `<script>` 块的 `//` 单行注释内。
- 残余代码可用 `-->`（或能构造的其它行注释/可吞掉语法）收尾。

## 利用步骤

1. 确认输出上下文：`<script> ... // console.log("INPUT"); ...</script>`，过滤为 `[\r\n</"]`。
2. 构造 payload：` alert(1) -->`（即 `<U+2028>alert(1)<U+2028>-->`，第一个 U+2028 结束 `//`，第二个让 `-->` 位于行首）。
3. 在控制台以 `' alert(1) -->'` 形式拼出带真实 U+2028 的字符串（或直接把三个字节 `E2 80 A8` 放进参数）。
4. 提交后页面 JS 变为：
   ```js
   // console.log("
   alert(1)
   -->");
   ```
   `alert(1)` 执行，`-->");` 被注释。

## PoC

```text
payload (U+2028 处为真实行分隔符字节 E2 80 A8):
<U+2028>alert(1)<U+2028>-->
```

```js
// 控制台里生成 payload
var p = ' alert(1) -->';
```

```js
// 服务器模板嵌 input 后的实际脚本
// console.log("
alert(1)
-->");
```

## 变体与关联

- 变体：U+2029（PARAGRAPH SEPARATOR）同理；行终止符也可做 `//` 注释后直接拼 `//`（但 `/` 被过滤时只能 `-->`）；若上下文在字符串字面量里，见 [[web-generic-xss-js-regex-dot-line-terminator-u2028-u2029-filter-bypass]] 的另类用法；`-->` 也可换成行终止符后的 `<!--`（HTML open comment）。
- 关联：[[web-generic-xss-html-comment-close-bang-bypass]]（`--!>` 变体）、[[web-generic-xss-js-regex-dot-line-terminator-u2028-u2029-filter-bypass]]（U+2028 截断正则）。
- 边界：现代浏览器地址栏/表单提交可能对 U+2028 编码成 `%E2%80%A8`（需看提交链路是否 decode）；若过滤加上了 `  ` 则失效；若输出被 HTML 转义或上下文不是脚本注释则无效。

## 检测与防御

- 防御：把 U+2028/U+2029 一并加入过滤与转义（`replace(/[  \r\n]/g,'')` 并在 HTML 上下文中做正确转义）；输出到脚本时使用 JSON 序列化并把 `<` 转义为 `\u003c`，避免整段拼进 `<script>`。
- 检测：日志/请求参数中出现未编码的 `E2 80 A8`/`E2 80 A9` 字节；审计「`//` 注释内直接拼输入」的模板。

