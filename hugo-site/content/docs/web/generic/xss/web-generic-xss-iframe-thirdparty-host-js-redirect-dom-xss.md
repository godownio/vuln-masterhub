---
id: web-generic-xss-iframe-thirdparty-host-js-redirect-dom-xss
title: 'iframe src 拼接白名单第三方域：转打第三方登录页 javascript: 重定向 DOM XSS，HTML 实体冒号与八进制点绕过 WAF'
type: scenario
domain: web
path: web/generic/xss
technique: iframe-whitelisted-thirdparty-js-redirect-dom-xss
tags:
- xss
- dom-xss
- iframe
- third-party
- whitelist
- javascript-uri
- waf-bypass
- html-entity
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1339
  verified_at: '2026-12-17T01:17:01+08:00'
  notes: '已对照原文与全部图片核对：iframe src 拼接第三方白名单 host，转打第三方登录页 redirect_uri javascript: DOM XSS，&#x3A; 实体冒号与 \56 八进制点绕过 WAF，跨域访问 window.parent.document 报 SecurityError（截图 13-16 一致）；dedup 复核非同一链；原文无受影响版本信息。'
url: /docs/web/generic/xss/web-generic-xss-iframe-thirdparty-host-js-redirect-dom-xss/
draft: false
kb_aliases:
- iframe 第三方域 XSS
- 第三方白名单 iframe 转打
- redirect_uri javascript 伪协议
- 白名单域 DOM XSS
- HTML 实体冒号绕过
---

## 一句话结论

当页面的 iframe src 由 URL 参数与后端给定的第三方 host 拼接、且特殊字符被实体化不能直接注入时，可以转向该白名单第三方服务自身的 JS 跳转/DOM XSS（如登录页 redirect_uri 接 javascript: 伪协议），在 iframe 内于第三方域执行脚本；外层 WAF 过滤 `document.cookie` 与 `javascript:alert` 时，用 HTML 实体编码冒号（`&#x3A;`）和 JS 八进制转义点号（`\56`）绕过。受同源策略限制，脚本只能读第三方子页面域的 cookie，读不到父页面（主站）document。

## 原理

- 主站页面把用户可控的 `url` 参数与后端给定的第三方 host 拼成 `<iframe src="...">` 直接加载，iframe 内文档的 origin 是第三方宿主域名。
- 测试发现 `url` 参数直接注入特殊字符会被实体化，无法在 iframe src 上做属性逃逸。
- 换个思路：iframe 加载的第三方服务登录页存在 JS 跳转问题（登录页带 redirect_uri / url 一类参数，可把 `javascript:` 伪协议带入跳转或 DOM 写入）。把第三方 URL 的 `redirect_uri` 设为 `javascript:...` 塞进外层 `url` 参数，iframe 内即执行任意 JS（页面弹框，弹框来源为子页面域）。
- 权限边界：该 XSS 真正运行在第三方子页面的 origin；实测 `window.parent.document.cookie` 被同源策略拦截（`SecurityError: Permission denied to access property "document" on cross-origin object`）；把 redirect_uri 换成外域 JS URL 也只是把脚本加载进子页面文档，并未改变父页面 src。
- WAF 绕过：外层参数拦截 `document.cookie` 与 `javascript:alert` 等关键字。用 HTML 实体 `&#x3A;` 表示冒号（在 HTML 解析阶段还原为 `:`），用 JS 八进制转义 `\56` 表示 `.`（在 JS 字符串上下文还原为 `.`，拼接出 `document.cookie`）。

## 触发条件

- 页面按 URL 参数拼接 iframe src，且限制在某个第三方 host（或与后端给定的第三方 host 拼接）。
- 该第三方服务存在可接收跳转参数的 DOM XSS（redirect_uri/url/next 等接到 javascript: 伪协议）或可串联的开放重定向。
- WAF 过滤关键字但未对 HTML 实体/JS 转义做归一化。

## 利用步骤

1. 发现 iframe src 拼接用户参数 + 固定第三方 host，先测试 `"` `<` `>` 等是否被实体化。
2. 收集该第三方域下的功能点（登录跳转 redirect_uri/url 参数等），找能接 javascript: 的跳转点/DOM XSS。
3. 在外层 url 参数里塞第三方 URL 的跳转参数：`url=redirect_uri=javascript:...`，确认 iframe 内弹框，弹框来源属于第三方子页面域。
4. 被 WAF 拦关键字时用 `&#x3A;`（冒号）和 `\56`（点）变形：`redirect_uri=javascript&#x3A;console.log(document\56cookie)`。
5. 由于跨域，只能获取第三方域下的 cookie/DOM；无法用 `window.parent.document.cookie` 读取主站。

## PoC

```text
https://target.example/?url=redirect_uri%3Djavascript%26%23x3A%3Bconsole.log(document\56cookie)
```

url 参数解码后即 `redirect_uri=javascript&#x3A;console.log(document\56cookie)`，iframe 内执行 `console.log(document.cookie)`（输出的是子页面域 cookie）。

```text
# 跨域读取父页面（失败，仅作边界说明）
...redirect_uri=javascript&#x3A;console.log(window.parent.document\56cookie)
# => SecurityError: Permission denied to access property "document" on cross-origin object
```

## 变体与关联

- 相关：javascript: 伪协议 DOM XSS 原理见 `web-generic-xss-dom-js-scheme-navigation-sink`；HTML 实体编码绕过见 `web-generic-xss-apos-entity-attribute-js-breakout`。
- 变体：白名单第三方域自身若有开放重定向 + javascript: 或 DOM XSS 均可当跳板；若第三方与主站同源/同父域可能突破跨域限制（视 document.domain 等）。
- 边界：本例未能进一步读取主站 cookie，属于第三方域 XSS（原文：真正的域是子页面的）。

## 检测与防御

- 检测：审计 iframe src 拼接参数是否校验完整 URL、是否限制协议和 host；关注第三方服务自身 redirect/callback 参数是否允许 javascript:。
- 防御：iframe src 用 URL 解析校验，只允许 https 与白名单 host；对外链第三方组件做安全评估；WAF 不应只做关键字黑名单，应在输出/渲染层做白名单校验。
