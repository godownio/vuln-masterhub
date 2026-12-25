---
id: web-generic-xss-javascript-uri-percent-decode-quote-firefox-nav-halt
title: 'javascript: URI 行为细节：%27 百分号解码嵌入引号逃逸字符串 + Firefox 用未定义变量 ;q 抛错中止执行后导航'
type: scenario
domain: web
path: web/generic/xss
technique: javascript-uri-percent-decode-quote-and-firefox-navigation-halt
tags:
- xss
- javascript-uri
- url-decoding
- firefox
- payload-construction
- filter-bypass
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1392
  verified_at: '2026-12-19T19:09:54+08:00'
  notes: '已对照原文与截图核对：javascript: URL 执行前经百分号解码，x=''%27,alert(1)// 解码成 x='''',alert(1)// 触发 alert(1)，原文 POC 用 %2527 应对 ?xss= 参数服务端解码一次（img/06 弹窗 1）；Firefox 点击 javascript: 链接执行后会导航，可用末尾 ;q（未定义变量抛 ReferenceError）中止，示例 javascript:eval(name);q，均与原文一致。dedup 复跑除自身外均为 related（最高 cos 0.9124），无重复链。无来源 URL/文章 ID/比赛名泄漏。未实机验证。'
url: /docs/web/generic/xss/web-generic-xss-javascript-uri-percent-decode-quote-firefox-nav-halt/
draft: false
kb_aliases:
- javascript 伪协议 %27 引号
- javascript URI 百分号解码
- Firefox javascript 伪协议导航
- javascript:eval(name);q
- 未定义变量中止导航
- javascript URL 百分号编码引号
---

## 一句话结论

浏览器执行 `javascript:` 伪协议前会先对内容做一次 URL 百分号解码：因此在 javascript URL 里 `%27` 等同单引号 `'`、`%2b` 等同 `+`，在单引号字符串被限制/过滤的上下文可用 `javascript:x='%27,alert(1)//` 以编码引号闭合字符串并执行 `alert(1)`（`//` 注释掉尾部残留）；另外 Firefox 在点击 javascript: 链接执行后会继续导航（如用返回值替换页面），可在短 payload 末尾追加 `;q`——引用未定义变量抛 ReferenceError 中止求值，从而阻断导航。

## 原理

- **javascript: URL 先 URL 解码再进 JS 解析器**：`<a href="javascript:x='%27,alert(1)//">Click</a>` 点击后，伪协议内容 `x='%27,alert(1)//` 先经百分号解码得到 `x='',alert(1)//`：`x=''` 赋空串，`,` 逗号运算符继续求值 `alert(1)`，`//` 把后面原字符串残留的收尾引号注释掉，弹窗执行。
- **编码引号的用途**：过滤规则若拦 `'`、`"` 等引号字符，或需要在不出现字面引号的字符串上下文里闭合字符串，可用 `%27`/`%22` 在浏览器侧“写”出引号；解码发生在 JS 解析之前，所以 `%27` 被当作真正的引号参与语法。
- **多层解码**：若参数先经服务端 URL 解码再反射（如 `?xss=`），请求中的 `%27` 会被服务端解成 `'` 命中过滤，需写 `%2527`：服务端解一次变 `%27`，属性原样带 `%27`，点击时 javascript: URL 再解码成 `'`（原文演示 URL 即用 `%2527`）。
- **Firefox 执行后导航**：点击 `javascript:` 链接执行完毕后，Firefox 会按求值结果继续导航（结果若是字符串会替换当前文档显示）。为了不让页面被替换/跳走，可在余下 payload 末尾追加 `;q`：`q` 是未定义标识符，求值到它就抛 ReferenceError，脚本异常中止，导航不发生。例：`javascript:eval(name);q`。
- **边界**：这些是 javascript: URI 的通用行为细节，需 `javascript:` 可执行且用户点击；CSP/过滤拦截 javascript: 时失效；不同浏览器对执行后导航的处理不同（Chrome 不导航，Firefox 会）。

## 触发条件

- 注入点位于 `<a href="javascript:...">`（或其他 javascript: URI 属性）且可点击触发。
- 需要对引号做过滤绕过 / 需要在短 payload 里嵌入引号；或需要在 Firefox 下防止 javascript: 执行后页面被导航替换。
- 页面允许 `javascript:` 协议，无禁止 inline 的 CSP。

## 利用步骤

1. 确认 javascript: URI 可执行、引号是否被过滤。
2. 单引号上下文下构造 `javascript:x='%27,alert(1)//`；若参数经服务端 URL 解码一次，用 `%2527` 代替 `%27`。
3. 注入到 href 并诱导点击：百分号解码后的 `'` 闭合字符串，逗号表达式执行后续代码，`//` 吸收尾部。
4. Firefox 下若希望执行后停留在原页，在 payload 末尾追加 `;q`（未定义变量抛错中止导航），如 `javascript:eval(name);q`。

## PoC

```html
<a href="javascript:x='%27,alert(1)//">Click</a>
```

```text
# 经 ?xss= 查询参数反射、服务端先 URL 解码一次时用 %2527（原文演示形式）
https://victim.example/?xss=<a href="javascript:x='%2527,alert(1)//">Click</a>
```

```html
<!-- Firefox 下执行后不导航：追加 ;q 引用未定义变量抛 ReferenceError -->
<a href="javascript:eval(name);q">Click</a>
```

## 变体与关联

- javascript: URI 的三层解码顺序（HTML 实体 → URL 百分号 → JS 转义）与更多编码组合见 [[web-generic-xss-decode-order-html-url-js-svg-entity]]；`() `被过滤时用百分号编码调用 `alert%281%29` 等见 [[web-generic-xss-parenthesis-filter-location-search-hash-this-name-alert-bypass]]。
- 在长度受限场景下，`javascript:` 内最短的加载外部 JS 入口见 [[web-generic-xss-length-limit-href-js-uri-eval-name]] 与 [[web-generic-xss-length-limit-regex-url-import-chromium]]（这些短 payload 在 Firefox 中可追加 `;q` 避免导航）。
- 模板字符串调用（`setTimeout\`...\``）等无括号变体见 [[web-generic-xss-tagged-template-blacklist-bypass]]。

## 检测与防御

- **协议白名单**：href/src 等属性拒绝 `javascript:`，只允许 http/https/相对路径；输出按属性上下文编码转义引号。
- **规范化后检测**：对参数先做 URL 解码/HTML 解码再匹配危险特征（`javascript:`、`%27`、`%2527` 叠加编码）。
- **CSP**：禁止 inline 脚本/`javascript:` URI（`script-src` 不含 `unsafe-inline`）使伪协议不可执行。
- **检测**：请求参数中出现 `javascript:`、`%27`/`%2527`、`%2b` 与短 `;q` 组合；href 反射出现 `javascript:` 即告警。

