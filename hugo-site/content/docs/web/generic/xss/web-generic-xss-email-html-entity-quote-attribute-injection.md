---
id: web-generic-xss-email-html-entity-quote-attribute-injection
title: 邮件发送验证页 email 反射进属性：HTML 实体 &#34; 绕过双引号过滤，/ 分隔属性注入 onmouseover 或 hidden input accesskey+onclick
type: scenario
domain: web
path: web/generic/xss
technique: email-reflection-html-entity-quote-attribute-injection
tags:
- xss
- reflected-xss
- html-entity
- attribute-injection
- waf-bypass
- accesskey
- onmouseover
- hidden-input
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1339
  verified_at: '2026-12-17T01:16:58+08:00'
  notes: 已对照原文与全部图片核对：email 反射进 form action/hidden input/span，WAF 拦字面引号但放行 &#34 实体，&#40;/&#41 编码括号、斜杠分隔属性，onmouseover 与 accesskey+onclick 两种载荷与截图 09-12 一致；dedup 复核非同一链；原文无受影响版本信息。
url: /docs/web/generic/xss/web-generic-xss-email-html-entity-quote-attribute-injection/
draft: false
kb_aliases:
- email 参数反射 XSS
- HTML 实体引号绕过
- '&#34; 引号绕过'
- 斜杠属性分隔注入
- hidden input accesskey onclick XSS
- form onmouseover XSS
---

## 一句话结论

邮箱验证页面把 `email` 参数反射进 `<form action="...">`、`<input type="hidden" name="email" value="...">` 和 `<span>` 文本中，WAF 拦字面空格、双引号、尖括号、反斜杠，输出端只实体编码了尖括号、没编码双引号；用 HTML 实体编码的双引号（`&#34`）和括号（`&#40;` `&#41;`）配合 `/` 作属性分隔符，可在 `<form>` 上追加 onmouseover 或在 hidden input 上追加 accesskey+onclick 来执行脚本。

## 原理

- **反射点**：请求 `GET ...?email=xxx@qq.com`，响应中 email 出现在三处属性/文本上下文：

```html
<form name="resend" action="xxx@qq.com" class="notice-email">
<input type="hidden" name="email" value="xxx@qq.com">
<span class="email-text">xxx@qq.com</span>
```

- **WAF 行为**：屏蔽字面空格、双引号、`<`、`>` 和 `\`；对 `<` `>` 做了 HTML 实体编码，但双引号没有实体化（仍被拦截）。应用层还有额外过滤：email 长度 < 40 且以 `@` 结尾；双引号、括号数量受限（原文推测不能同时出现两个双引号、括号）；正则拦 `alert(1)`、`prompt(1)`、`confirm(` 等。
- **绕过原理**：过滤器只看请求原文里的字面量——提交 `&#34`（数字字符引用，无分号亦可，遇 `/` 终止）不是字符 `"`，能通过；浏览器做 HTML 解析时把属性值里的 `&#34` 解码成 `"`，它重新成为属性值定界符 → 属性逃逸。原文测试 `email=&#34&#60@qq.com` 返回 `action=""&lt;@qq.com`：`&#34` 在输出中成为未转义的 `"`，而 `<` 被编码为 `&lt;`。
- **无空格如何分隔属性**：HTML 解析器允许用 `/` 分隔属性（属性引号值结束后遇到 `/` 进入自闭合解析状态，下一字符不是 `>` 则重新按属性名解析），于是 `&#34/onmouseover=&#34...` 解码成 `""/onmouseover="..."` 仍是合法标签。
- **事件触发**：hidden input 不渲染，鼠标类事件不可用；但 `accesskey` 是全局属性，Firefox 下按 `Alt+Shift+<key>` 会激活元素并派发 click → onclick 执行。`<form>` 是可见元素，直接挂 onmouseover 即可在鼠标移入时触发。
- **格式约束**：email 必须以 `@` 结尾且长度 < 40，把 `@qq.com` 放在载荷末尾（解析为标签内多余字符）即可同时满足格式检查。

## 触发条件

- `email` 等参数反射进 HTML 属性值，未做完整属性编码；WAF 拦字面双引号但不拦 `&#34` 等 HTML 实体。
- 输出端不做二次实体转义（若服务端把输入的 `&#34` 再编码成 `&amp;#34` 则失效）。
- 无 CSP 禁止内联事件处理器。
- form onmouseover 需要受害者鼠标划过（可诱导）；accesskey 方案需 Firefox 且受害者按快捷键，条件苛刻。

## 利用步骤

1. 在邮件验证页提交邮箱，抓包用 Repeater 观察 `email` 在响应中的位置（form action、hidden input value、span 文本）。
2. 探测过滤：分别发送 `"`、空格、`<`、`(`、`)` 观察拦截/编码；确认双引号被拦但 `&#34` 能通过。
3. 用 `/` 分隔属性，先用 hidden input 的 accesskey+onclick 验证：
   `email=&#34/accesskey=&#34X&#34/onclick=&#34alert&#40'xss'&#41&#34@qq.com`
   Firefox 下按 Alt+Shift+X 弹窗。
4. 更实用的是 form 的 onmouseover：
   `email=&#34/onmouseover=&#34alert&#40document.cookie&#41&#34@qq.com`
   鼠标移过表单即弹窗。
5. 实战替换为外带 cookie 的代码；注意长度 < 40 和 @ 结尾。

## PoC

```text
# hidden input accesskey + onclick（Firefox，按 Alt+Shift+X 触发）
email=&#34/accesskey=&#34X&#34/onclick=&#34alert&#40'xss'&#41&#34@qq.com

# form onmouseover（鼠标移入触发）
email=&#34/onmouseover=&#34alert&#40document.cookie&#41&#34@qq.com
```

URL 编码后的请求形态：
```text
...?email=%26%2334%2Fonmouseover%3D%26%2334alert%26%2340document.cookie%26%2341%26%2334%40qq.com
```

HTML 解析后相当于：
```html
<form name="resend" action=""/onmouseover="alert(document.cookie)"@qq.com" class="notice-email">
<input type="hidden" name="email" value=""/accesskey="X"/onclick="alert('xss')"@qq.com">
```

## 变体与关联

- 同类「HTML 实体引号在 HTML 解析阶段还原为定界符」：`web-generic-xss-apos-entity-attribute-js-breakout`（&apos; 进 JS 字符串）、`web-generic-xss-wp-kses-bad-protocol-incomplete-entity-colon-bypass`（缺分号实体）。
- 无空格注入属性：`/` 作属性分隔符；也可尝试换行/`\t`（若未被过滤）。
- hidden input 事件触发：accesskey+onclick（Firefox）；其他标签可注入 onmouseover/onfocus。
- 括号过滤：`&#40;`/`&#41;` 实体编码，或 `alert\`...\`` 反引号调用。

## 检测与防御

- 检测：核对 WAF 是否只拦字面引号而放行 HTML 实体数字引用；审计 email 等参数是否输出到 HTML 属性上下文。
- 防御：输出端对属性值做完整 HTML 实体编码（`" ' < > &`），服务端用严格邮箱正则校验 email，拒绝非法字符；不要依赖黑名单 WAF，应在输出层统一转义；部署 CSP 禁止内联事件。
