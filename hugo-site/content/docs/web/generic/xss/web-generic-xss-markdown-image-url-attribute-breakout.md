---
id: web-generic-xss-markdown-image-url-attribute-breakout
title: 'Markdown 渲染 XSS：图片语法 `![alt](src)` 的 URL 未做 HTML 属性转义，双引号闭合 src 注入 onerror/onload；链接语法目标可直接放 javascript: 伪协议'
type: scenario
domain: web
path: web/generic/xss
technique: markdown-image-src-attribute-breakout-xss
tags:
- xss
- markdown
- attribute-breakout
- html-injection
- onerror
- onload
- javascript-uri
- stored-xss
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1351
  verified_at: '2026-12-17T07:57:49+08:00'
  notes: 已对照原文全文与唯一配图（金毛犬照片，仅 Markdown 示例配图）核对：链接语法 [Click Me](javascript:alert('Uh oh...')) 点击触发、图片语法 ![...]("onerror="alert('XSS')) 与带合法图片的 onload 版渲染结果、Angular 场景与输入层剥离 HTML/JS 的描述均与原文一致（原文 onerror 渲染串缺闭合引号，卡片已在 PoC 标注为渲染示意）；原文未具名站点（SaaS 无版本号）未设 affected_versions 正确；无 CVE、无 sources/source_url/原文链接；无比赛名/题目名；未执行原文 payload
url: /docs/web/generic/xss/web-generic-xss-markdown-image-url-attribute-breakout/
draft: false
kb_aliases:
- Markdown XSS
- Markdown 图片属性闭合 XSS
- markdown img onerror onload 注入
- markdown javascript 链接 XSS
- Markdown 渲染器 XSS
- markdown 属性逃逸
---

## 一句话结论

把用户输入的 Markdown 渲染成 HTML 时，若渲染器把图片语法 `![alt](url)` 的 URL 原样拼进 `<img src="...">` 而不做 HTML 属性转义，提交 `![x](https://host/a.png"onload="alert(1))`（或 `![x]("onerror="alert(1))`）就能用 `"` 闭合 src 属性并注入 onload/onerror，页面加载即执行；链接语法 `[x](javascript:alert(1))` 则直接渲染出 `<a href="javascript:...">`。因为 payload 是合法 Markdown、危险 HTML 由渲染器生成，这条路径可绕过只按 HTML/JS 字样做的输入过滤与前端框架的默认清洗。

## 原理

- **Markdown 渲染映射**：`![alt text](src)` → `<img src="src" alt="alt text">`；`[text](url)` → `<a href="url">text</a>`。多数渲染器只解析 Markdown 语法，把 URL/alt 原样填进模板字符串，不按 HTML 属性上下文做实体编码。
- **属性逃逸（自动触发）**：URL 被填进 `src="` 后面。`![Uh oh...]("onerror="alert('XSS'))` 中 URL 以 `"` 开头，提前关闭 `src` 属性，`onerror=...` 变成 img 的另一个属性，渲染结果形如 `<img src="" onerror="alert('XSS')" alt="Uh oh...">`；`src` 为空导致加载失败，触发 `onerror` 执行。
- **带合法图片的隐蔽版**：`![Uh oh...](https://www.example.com/image.png"onload="alert('XSS'))` → `<img src="https://www.example.com/image.png"onload="alert('XSS')" alt="Uh oh...">`（HTML 解析器接受闭合引号后紧跟属性名），图片正常显示、`onload` 在加载后执行。
- **链接版（需点击）**：`[Click Me](javascript:alert('Uh oh...'))` → `<a href="javascript:alert('Uh oh...')">Click Me</a>`，点击链接时执行——原文先验证的就是这条。
- **为何能绕过过滤**：原文场景中应用是 Angular（默认会清洗页面上渲染的内容），且 API 层把看起来像 HTML/JS 的输入在入库前剥掉；但 `![alt](url)` / `[text](url)` 看起来只是普通 Markdown，直到渲染器输出 HTML 才出现带事件处理器的 `img`/`a`，所以前端、后端两层都没把 Markdown 当 XSS 向量。
- **渲染器差异**：原文强调「markdown 如何渲染为 HTML 因 markdown 不同而异」——是否允许原生 HTML、是否过滤 `javascript:` 等危险 scheme、属性值是否转义都影响 payload，必须按目标实际渲染输出调整。

## 触发条件

- 应用把用户可控文本按 Markdown 渲染为 HTML 并展示（评论、个人简介、笔记、Wiki、Issue、站内消息等），渲染器满足其一：
  - 图片/链接的 URL（或 alt）未做 HTML 属性实体编码（`"` 原样输出）；
  - 链接目标未做危险 scheme 过滤（`javascript:` 放行）。
- 输入层过滤只针对 HTML/JS 字样（payload 为合法 Markdown），或存储后才在渲染阶段拼接 HTML。
- `onload`/`onerror` 版浏览该页面即触发（存储型对任意访客生效）；`javascript:` 链接版需要受害者点击。

## 利用步骤

1. 在目标站找到 Markdown 输入点，提交正常内容 `![a](https://example.com/a.png)` 与 `[a](https://example.com)`，查看渲染后的 HTML 模板（Burp 查看源码）确认 `src`/`href` 的拼接方式与引号。
2. 链接版验证：提交 `[Click Me](javascript:alert('Uh oh...'))`，渲染后点击链接看是否弹窗。
3. 图片属性逃逸（无交互）：提交 `![Uh oh...]("onerror="alert('XSS'))`，若渲染出 `<img src="" onerror="alert('XSS')" alt="...">` 即访问即触发。
4. 换用带合法图片 URL 的 `onload` 版（`![Uh oh...](https://example.com/image.png"onload="alert('XSS'))`），页面外观不变、加载完成即执行。
5. 将 `alert` 换成窃取 Cookie/发起带凭证请求的代码；存储型场景投递后等待或诱导受害者浏览页面。

## PoC

```markdown
[Click Me](javascript:alert('Uh oh...'))
![Uh oh...]("onerror="alert('XSS'))
![Uh oh...](https://www.example.com/image.png"onload="alert('XSS'))
```

```html
<!-- 渲染结果示意 -->
<a href="javascript:alert('Uh oh...')">Click Me</a>
<img src="" onerror="alert('XSS')" alt="Uh oh...">
<img src="https://www.example.com/image.png"onload="alert('XSS')" alt="Uh oh...">
```

## 变体与关联

- 变体：属性用单引号包裹时用 `' onerror='alert(1)`；`(`/`)` 被过滤时可用反引号标签模板等替代调用。
- 变体：alt 文本进入 `alt="..."` 同样可闭合；不同渲染器输出模板（有无 alt、有无 rel、是否换行）不同，先看正常渲染结构再定 payload。
- 变体：若渲染器允许 Markdown 内嵌原始 HTML，可直接 `<img src=x onerror=alert(1)>`（见 [[web-generic-xss-scriptless-execution-vectors]]）。
- 关联：[[web-generic-xss-markdown-iframe-javascript-scheme-newline]]（Markdown 渲染器 + iframe javascript: 换行绕过）、[[web-generic-xss-goldmark-markdown-entity-url-check]]（Goldmark 危险 URL 检查绕过）、[[web-generic-xss-marked-sanitize-html-node-html-parser-mxss]]（marked + sanitize-html mXSS）、[[web-generic-xss-markdown-viewer-lfi-htpasswd-ssh]]。
- 边界：渲染器对属性值做 HTML 实体编码（`"` → `&quot;`）或 URL scheme 白名单（禁 `javascript:`）时两种 payload 都失效；CSP 可阻断内联事件处理器。

## 检测与防御

- 检测：Markdown 输入里出现 `"onerror=`、`"onload=`、`](javascript:`等模式；渲染后 HTML 中出现 `src=""` 或模板之外的属性/事件处理器。
- 防御：Markdown 渲染器输出对所有属性值做 HTML 实体编码；启用安全模式并过滤危险 URL scheme（仅放行 http/https/mailto 等）；渲染后再用成熟 sanitizer（如 DOMPurify）清洗；部署 CSP 禁用内联事件。
- 线索：输入层“看到 HTML/JS 就剥掉”不能替代 Markdown 渲染层的输出编码——合法 Markdown 语法会绕过它。
