---
id: web-generic-xss-hash-xhr-innerhtml-error-page-differential-traversal
title: DOM XSS 借同源错误页差异注入 innerHTML：404 编码 vs 403 原样回显，配 ../ 穿越与参数二次编码
type: scenario
domain: web
path: web/generic/xss
technique: hash-xhr-innerhtml-error-page-differential-traversal
tags:
- xss
- dom-xss
- innerhtml
- error-page
- path-traversal
- encoding
- hash
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1191
  verified_at: '2026-12-13T21:45:51+08:00'
  notes: 已对照原文核对：hash->XHR ./reasons/->unescape->innerHTML 数据流、404 编码且%替换为_、403(.htaccess)原样回显、../ 上跳与参数二次编码两要点均与原文一致；未验证点：文中其余截图为外链未下载，最终注入效果按文字描述，confidence 已标 medium
url: /docs/web/generic/xss/web-generic-xss-hash-xhr-innerhtml-error-page-differential-traversal/
draft: false
kb_aliases:
- hash → XHR → innerHTML DOM XSS
- 404/403 错误页编码差异
- .htaccess 403 回显
- unescape innerHTML sink
- 错误页回显目录穿越
---

## 一句话结论

前端把 `location.hash` 当作路径参数发起 XHR，并把 `unescape` 后的响应写入 `innerHTML` 时，直接在 hash 里注入会被 404 页面的“特殊字符编码 + `%` 替换为 `_`”破坏；但同源的 403 页面（如请求 `.htaccess`）会把请求参数原样回显，于是用 `../` 跳出固定资源目录、对参数做二次编码去请求 `.htaccess`，XHR 取回未过滤的 HTML，再经 `innerHTML` 渲染即可完成 HTML 注入。

## 原理

- **可控数据流**：`hash = location.hash.substr(1)` → `displayReason(hash)` → `window.location.hash = hash` 并 `xhr.open("GET", "./reasons/" + hash + ".txt")` → 加载完成后 `document.getElementById("reason").innerHTML = unescape(responseText)`。hash 完全由攻击者控制，响应文本经 `unescape` 后按 HTML 解析，`innerHTML` 是 HTML 渲染 sink。
- **直接注入为什么失败**：把 HTML 标签写进 hash 后，请求落到 404 页面；该 404 响应会对特殊字符做 HTML 编码，并把 `%` 替换为 `_`，payload 在写入 `innerHTML` 前已被破坏，标签无法成立。
- **换错误页为什么可行**：对 `.htaccess` 等受保护文件的请求返回 403 页面，其响应把请求中的参数原样回显（不做编码）。把 HTML payload 作为 `.htaccess` 的查询参数，XHR 取回的 403 页面正文就包含原始 HTML 片段。
- **两个必需处理**：① XHR 固定拼接 `./reasons/` 前缀，需要 `../` 上跳目录，使 URL 归一化后命中站点根的 `.htaccess`；② `.htaccess` 查询参数需二次 URL 编码——一次编码会在请求/回显链路中被解码消耗，二次编码才能让回显还原出带引号与尖括号的原始 payload。
- **成立前提是解析差异**：校验/取数发生在不同响应模板上——404 模板做转义、403 模板原样输出；只要把数据源换成“不做转义的那个响应”，同一个 sink 就从安全变成可利用。

## 触发条件

- 前端存在 hash/URL 参数 → XHR 路径拼接 → `innerHTML` 的 DOM XSS 数据流，且路径前缀可通过 `../` 穿越。
- 站点存在回显请求内容的错误页，且不同错误页对特殊字符处理不一致（一个编码、一个原样）。
- XHR 请求允许携带查询参数并返回可渲染的响应体。
- 尚不需要绕过 CSP（脚本执行属于后续步骤）。

## 利用步骤

1. 确认 `hash → XHR → unescape → innerHTML` 数据流与 404 编码规则（特殊字符实体化、`%` → `_`）。
2. 直接注入被编码后，改测 403 页面：请求 `/.htaccess?<payload>`，确认响应原文包含未编码的 payload。
3. 构造 reason：`../.htaccess?<二次编码后的 HTML payload>`，使最终请求经过 `./reasons/../` 归一化后落到 `/.htaccess` 并携带注入参数。
4. 触发 hash 变化（hashchange/onchange 或直接赋值 `location.hash`），XHR 响应经 `unescape` 写入 `innerHTML`，注入的 HTML（如 `<iframe srcdoc=...>`）被解析渲染。
5. 如需脚本执行，转入 CSP 绕过步骤（见关联卡）。

## PoC

```text
hash（两次 URL 编码的示意）：
../.htaccess?%253Ciframe%2520srcdoc%253D%2527...%2527%253E

实际 XHR：
GET ./reasons/../.htaccess?%3Ciframe%20srcdoc%3D%27...%27%3E.txt

403 响应原样回显：
<iframe srcdoc='...'>          （HTML payload 未编码）

innerHTML = unescape(403 响应) → 注入生效
```

说明：无完整可执行 PoC；payload 的编码层数与 `.txt` 后缀落入查询串后的影响需按目标错误页模板现场调整。

## 变体与关联

- **换回显端点**：任意“回显请求原文”的同源端点都可替代 403 错误页——查询参数回显、路径回显、报错信息回显、调试页。
- **找编码差异而非找漏洞**：同一站点不同模板（404/403/500、静态目录、反向代理错误页）对同一输入的处理经常不一致，逐个对比即可找出“不转义”的那一支。
- **与既有错误页 XSS 卡的关系**：[[web-generic-xss-error-page-method-parameter-name-reflect]] 是服务端错误页直接反射参数；本卡强调在 XHR→`innerHTML` 数据流中利用“不同错误页处理差异 + `../` 目录穿越 + 二次编码”取回未过滤响应。
- **后续利用**：HTML 注入后若遇 CSP，可接 [[web-generic-xss-csp-self-error-page-script-src-srcdoc]]（同源错误页当外链 JS + `iframe srcdoc` 执行）。

## 检测与防御

- **检测**：hash 中出现 `../`、`%25` 等二次编码、`.htaccess` 等受保护路径被 XHR 请求；错误页响应被赋给 `innerHTML`；对同一资源先出现 404 编码尝试、随后改为 403 路径探测；DOM 中出现用户可控的标签/iframe。
- **防御**：错误页统一对所有回显内容做 HTML 编码，尽量不回显请求原文；前端禁止把 URL 派生数据写入 `innerHTML`，改用 `textContent` 或 DOM API；XHR 路径做归一化并对 `../`、绝对路径、受保护文件名做白名单限制；对输出统一编码可同时消除不同模板的差异。
