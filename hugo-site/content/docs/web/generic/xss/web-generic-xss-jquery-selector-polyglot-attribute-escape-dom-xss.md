---
id: web-generic-xss-jquery-selector-polyglot-attribute-escape-dom-xss
title: jQuery 选择器 DOM polyglot XSS：反斜杠转义构造合法 CSS 选择器兼 HTML 片段，iframe srcdoc 执行脚本
type: scenario
domain: web
path: web/generic/xss
technique: jquery-selector-polyglot-attribute-escape-dom-xss
tags:
- xss
- dom-xss
- jquery
- selector-injection
- polyglot
- iframe-srcdoc
- dom-invader
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V897
  verified_at: '2026-11-17T08:35:12+08:00'
  notes: 已对照 content.md 全文与 3 张图核对：图01 canary 反射进 id 属性（element.innerHTML 调用栈）、图02 单个双引号 break 页面而 \" 保持正常、图03 developer.paypal.com 弹 alert(document.domain)，与卡内 sink 描述和两个 PoC 向量（完整 srcdoc 版、简化 script 版）一致。卡内 quickExpr/旧版 jQuery 按 HTML 解析的机制为补充背景（原文只说必须是合法 CSS selector、jQuery 会转换 script，未给 jQuery 版本），与 jQuery 1.1.x 早期宽泛 quickExpr 行为相符，已按'旧版'审慎表述。原文未写受影响版本，未设 affected_versions。dedup 最高非自身候选为 :contains()+hashchange 卡（选择器上下文与载荷不同，related），dup-scan 无涉及本篇 pair。未验证点：未在真实 PayPal 页面复测 polyglot。
url: /docs/web/generic/xss/web-generic-xss-jquery-selector-polyglot-attribute-escape-dom-xss/
draft: false
kb_aliases:
- DOM polyglot XSS
- jQuery 选择器 polyglot
- CSS 选择器内联注入
- iframe srcdoc polyglot
- PayPal DOM XSS
- DOM Invader 发现 DOM XSS
---

## 一句话结论

页面把用户输入拼进 jQuery/CSS 选择器字符串（形如 `input[value='<值>']`）时，可用反斜杠转义双引号与 `<`（`\"`、`\<`）构造一个「同时是合法 CSS 选择器、又包含 HTML 片段」的 polyglot：旧版 jQuery 的 HTML 判定把整串当作 HTML 解析，其中的 `<iframe srcdoc=...>` 在目标源解析并执行脚本；原文用它打通 PayPal developer 站的 DOM XSS（随后再用 CSP 绕过使其真正执行）。

## 原理

- **sink 形态**：参数值被拼进 jQuery 选择器字符串（属性选择器 `input[value='<值>']`），同时该值也会反射进 HTML 的 `id` 属性（DOM Invader 中可见 `id="countries-<值>"`）。页面若无条件把该串交给 `$()`，就同时存在选择器语法与 HTML 解析两条解释路径。
- **为什么必须是合法选择器**：实测发送单个 `"` 时页面变空白（选择器语法被破坏、脚本报错），发送 `\"` 时页面完整且值仍到达该 sink——说明注入值必须让整个选择器串语法合法，这既是限制也是 polyglot 的构造条件：用 `\` 转义 `"` 与 `<` 后，整串仍是合法的 CSS 属性选择器。
- **为什么仍会执行 HTML**：旧版 jQuery 的 `init` 用宽泛的 quickExpr（形如 `[^#<]*(<[\w\W]+>)[^>]*$`）判断字符串是否含 HTML——只要串中有 `<...>` 片段，整串就被当作 HTML，`parseHTML` 从中提取 `<iframe srcdoc=...>`/`<script>...` 并用 `globalEval` 执行脚本（globalEval 依赖 `eval`，受 CSP `'unsafe-eval'` 约束）。反斜杠只是让前段不影响选择器/HTML 判定，`<iframe srcdoc>` 才是真正载荷。
- **srcdoc 的作用**：在 DOM XSS 里通过 `innerHTML`/`$()` 注入的 `<script>` 可能不执行，但 `<iframe srcdoc="<script>...</script>">` 里的脚本会在 iframe 文档中正常解析执行，且 iframe 继承目标页的安全上下文受限——对外层页面而言它提供了二次 HTML 解析入口；原文用它承载后续 CSP bypass 所需的外部脚本。
- **发现方法（DOM Invader）**：Burp 内置浏览器开启 DOM Invader，注入 canary 后查看每个页面的 sources 与 sinks；对可疑 sink 追加 `<>'"` 探测字符，若 canary 被反射进 `id` 等属性并出现在 `element.innerHTML` 的调用栈中，再验证转义行为即可确认。

## 触发条件

- 前端把可控输入（URL 参数、hash 等）拼接进 jQuery `$()` 选择器字符串或等价 CSS 选择器上下文。
- 页面使用旧版 jQuery（HTML 判定宽泛，含 `<...>` 即走 HTML 解析；原文未给出 PayPal 页面的 jQuery 版本）。
- HTML 注入点未被严格编码，或转义可被反斜杠等方式绕过。
- 执行内联脚本的最终一步受 CSP 限制；若 CSP 不可绕过，需要配合 CSP bypass（见关联卡）。

## 利用步骤

1. 用 DOM Invader（或手工）确认输入源与 sink：发送 canary，观察其是否出现在 `$()`/innerHTML 等 sink 与调用栈中。
2. 发送 `<>'"` 等探测字符：若单个 `"` 使页面空白、而 `\"` 页面正常且值仍到达 sink，说明注入值需保持为合法 CSS 选择器。
3. 构造 polyglot：以 `input[value='` 开头、`\"']` 结尾，中间用 `\">\` 引出 HTML 片段，例如：
   `burpdomxss input[value='\">\<iframe srcdoc=&lt;script&gt;alert(document.domain)&lt;/script&gt;>\"']`
4. 原样发送时若被 CSP 拦截（脚本不执行），需要先绕过 CSP（原文用白名单域 jQuery/youtube.js gadget，见关联卡），或直接在 srcdoc 中加载 CSP 允许的脚本。
5. 若页面 jQuery 在 `'unsafe-eval'` 下会把注入的 `<script>` 当 HTML 转换执行，可简化为直接注入脚本：
   `input[value='\">\<script>alert(1)//>\"']`
6. 放入 URL 时整体做 URL 编码；载荷位于 srcdoc 等嵌套 HTML 上下文时需按层数做 HTML 编码（原文对嵌套向量做了双重 HTML 编码）。

## PoC

完整向量（原文，canary 前缀为 DOM Invader 标记）：

```text
burpdomxss input[value='\">\<iframe srcdoc=&lt;script&gt;alert(document.domain)&lt;/script&gt;>\"']
```

简化向量（依赖 jQuery + `'unsafe-eval'` 直接转换脚本）：

```text
input[value='\">\<script>alert(1)//>\"']
```

说明：`\"`/`\<` 让整串保持合法 CSS 选择器结构，`\">\` 之后是 jQuery 会识别的 HTML 片段；尾部的 `//` 注释掉剩余字节以闭合上下文。

## 变体与关联

- 与 [[web-generic-xss-jquery-selector-contains-hashchange-dom-xss]] 对比：那张卡的 sink 是 `:contains()` 参数且依赖宽泛 quickExpr 把整串当 HTML；本卡是属性选择器上下文，需要反斜杠转义维持 CSS 合法性，并用 iframe srcdoc 承载脚本，载荷构造与触发条件不同。
- CSP 被拦截后的绕过见 [[web-generic-xss-csp-allowlist-paypalobjects-jquery-youtube-gadget]]（白名单域旧库 gadget + unsafe-eval 脚本转换）。
- 其他 iframe srcdoc 载体用法见 [[web-generic-xss-iframe-srcdoc-user-html]]；jQuery `.html()` 类 sink 见 [[web-generic-xss-hash-route-param-jquery-html-sink]]。
- 边界：新版本 jQuery（3.x）不再把非 `<` 开头的选择器串当 HTML；页面严格编码引号/尖括号或存在不可绕过的 CSP 时该链不成立。

## 检测与防御

- 防御：绝不把不可信数据拼进 `$()`/Sizzle 选择器或任何 CSS 选择器字符串；jQuery 升级到 3.x，并避免使用 `$(htmlString)` 处理用户输入。
- 防御：对反射进 HTML 属性的值做上下文正确的编码（引号、尖括号、反斜杠）；CSP 不使用 `'unsafe-eval'`/`'unsafe-inline'`，脚本使用 nonce/hash。
- 检测：URL 参数中出现 `\">`、`\<iframe`、`srcdoc=`、`alert(` 等 polyglot 特征；前端报错/空白页与单引号、反斜杠探测请求；CSP 违规报告集中在 srcdoc/iframe 与异常脚本源。
- 审计：搜索 `$(.*location\.(search|hash)|$\(.*\+.*document\.|innerHTML.*\+` 等拼接模式，以及 DOM Invader/静态规则扫描 selector sink。
