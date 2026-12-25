---
id: web-generic-xss-csp-self-error-page-script-src-srcdoc
title: CSP default-src 'self' 绕过：同源错误页回显路径作外链 JS（闭合引号），iframe srcdoc 让注入的 script 执行
type: scenario
domain: web
path: web/generic/xss
technique: csp-self-error-page-script-src-iframe-srcdoc
tags:
- xss
- csp
- csp-bypass
- srcdoc
- iframe
- error-page
- script-src
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1191
  verified_at: '2026-12-13T21:46:08+08:00'
  notes: 已对照原文核对：default-src self 下同源错误页回显路径当外链 JS、单引号闭合、innerHTML 不执行 script、iframe srcdoc 承载等要点与原文及本地 404 回显截图一致，payload 与原文逐字一致；未验证点：最终弹窗截图为外链未下载，按文字描述，confidence 已标 medium
url: /docs/web/generic/xss/web-generic-xss-csp-self-error-page-script-src-srcdoc/
draft: false
kb_aliases:
- CSP self 同源脚本绕过
- 错误页当 JS 源
- srcdoc 执行 script
- innerHTML 插入 script 不执行
- hash payload 二次编码
---

## 一句话结论

在 `default-src 'self'` 的 CSP 下内联脚本被阻止，但同源错误页会把请求路径回显进响应；把 `'-alert(document.domain)-'` 一类片段放进路径、借错误页模板中的引号闭合使其成为可执行 JS，再用 `<script src>` 指向该同源响应即可加载执行；由于经 `innerHTML` 插入的 `<script>` 不会执行，外层用 `<iframe srcdoc='<script src=...>'>` 承载——srcdoc 文档继承父页面源，CSP 的 `'self'` 允许加载同源脚本，最终弹窗。

## 原理

- **CSP `default-src 'self'` 的边界**：它只允许同源资源，内联 `<script>`、内联事件处理器被拦，但指向同源 URL 的 `<script src>` 完全合法——CSP 约束的是“源”，不约束同源响应的内容。
- **innerHTML 不执行 script**：HTML 规范规定经 `innerHTML` 解析插入的 `<script>` 元素不会执行。`<iframe srcdoc>` 内的文档是独立解析的，其 script 正常执行；`about:srcdoc` 文档继承父页面的 origin，仍受父页面 CSP 约束，因此同源 `script src` 依然被 `'self'` 放行。
- **同源脚本从哪来**：站点的 404 错误页把请求路径原样嵌入响应文本。构造路径形如 `'-CODE-'`，利用模板中包裹路径的引号做闭合，使响应在被当作脚本解析时把 CODE 还原为 JS 表达式执行（示例响应文本 `404 - 'File '"-prompt(1)-"' was not found in this folder.'`，路径片段进入字符串上下文并在闭合后参与表达式）。
- **为什么不能直接回显 `<script>` 标签**：注入点走 `innerHTML = unescape(responseText)`，响应里即便带 `<script>` 也不会执行；改为注入 `<iframe srcdoc>` 后，srcdoc 内部文档的 script 解析不受 innerHTML 限制。
- **编码要求**：payload 在 hash 中需二次编码，保证经过浏览器解析、`unescape`、服务端回显链路后，srcdoc 属性与 src 的引号、百分号仍能还原。

## 触发条件

- CSP 为 `default-src 'self'` 或等效配置（允许同源脚本、禁止内联）。
- 存在同源端点把攻击者输入回显为可执行 JS 片段（典型为错误页把路径放进字符串上下文且未转义引号）。
- 存在 HTML 注入点（如 `innerHTML`），可注入 iframe。
- 浏览器支持 srcdoc 且 iframe 未被 sandbox 去掉 `allow-same-origin`（去掉后文档变为不透明源，同源脚本与 Cookie 均不可用）。

## 利用步骤

1. 确认 CSP 与注入点，验证内联脚本被 CSP 拦截。
2. 找同源错误页：请求带 `'-alert(document.domain)-'` 的路径，观察响应中路径进入字符串的位置，确定引号闭合方式（可在控制台把 404 响应当脚本求值验证）。
3. 构造 srcdoc 载荷：`<iframe/srcdoc='<script src="x%27-alert(document.domain)-%27"></script>'>`，src 指向会回显该路径片段的同源 404 地址。
4. 将整个 payload 二次编码后放入 location.hash（或其它注入面），经 `innerHTML` 渲染出 iframe；srcdoc 文档请求同源 script，响应中的闭合引号使 `alert(document.domain)` 执行。

## PoC

```html
<iframe/srcdoc='<script src="x%27-alert(document.domain)-%27"></script>'>
```

```text
同源 404 响应示意（路径被回显进字符串上下文）：
404 - 'File '"-prompt(1)-"' was not found in this folder.'
```

说明：无完整可执行 PoC；错误页模板的引号形式因站点而异，闭合方式需按实际响应调试后确定。

## 变体与关联

- **同源脚本源的其他选择**：站内 JSONP/callback 端点、可上传并同源可访问的 JS/文本文件、回显可控内容的静态错误页——思想一致：`'self'` 只限制源，内容可控即代码。
- **与上传同源 JS 卡对比**：[[web-generic-xss-csp-self-uploaded-js-same-origin-script]] 需要上传能力；本卡借用错误页反射，无写入面。
- **与 srcdoc 实体编码卡对比**：[[web-generic-xss-srcdoc-html-entity-keyword-filter-bypass]] 解决的是关键字过滤；本卡解决的是 CSP `'self'` + innerHTML 不执行 script。
- **失败变体**：`<iframe src="javascript:...">` 通常被 CSP 拦截；sandbox 缺少 `allow-same-origin`、`script-src` 不含 `'self'`、错误页对引号/尖括号转义时链路失效。

## 检测与防御

- **检测**：CSP 违规报告出现 inline-script 拦截后紧跟对同源错误页的脚本请求；hash/参数中出现 `srcdoc`、`<script`、引号与多重百分号编码；错误页 URL 被当作 script 资源加载；同一源对含 JS 片段的路径返回 200/403/404。
- **防御**：错误页不回显请求原文，或对所有回显做 HTML/JS 上下文编码；CSP 细化 `script-src` 到具体脚本路径并开启 `strict-dynamic`/nonce；前端使用 `textContent`/Trusted Types 阻断 `innerHTML` 注入；iframe 使用 sandbox（不含 `allow-same-origin`）；对同源可反射端点做输出编码审计。
