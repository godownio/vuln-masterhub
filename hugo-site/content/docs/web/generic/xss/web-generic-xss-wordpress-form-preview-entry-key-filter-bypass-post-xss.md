---
id: web-generic-xss-wordpress-form-preview-entry-key-filter-bypass-post-xss
title: 某 WordPress 表单插件预览参数 before_html/after_html 反射型 XSS：在 on[entry_key]load 事件名中插入 [entry_key] 占位串，服务端渲染前删除使浏览器 XSS 过滤失效
type: scenario
domain: web
path: web/generic/xss
technique: preview-before-html-post-reflected-xss-entry-key-xss-auditor-bypass
tags:
- web
- xss
- reflected-xss
- wordpress
- plugin
- filter-bypass
- post-based
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
affected_versions: 2.05.02/2.05.03 修复（原文标记，未给受影响区间）
verification:
  verified_by: verifier-V1498
  verified_at: '2026-12-22T01:43:11+08:00'
  notes: 已对照译文核对：before_html/after_html 注入 HTML、POST 表单 action 指向 admin-ajax.php?action=frm_forms_preview、on[entry_key]load 占位串在预览前被插件删除以绕过浏览器内置 XSS 过滤，均与原文一致。affected_versions 按原文修复版本标记设置（2.05.02/2.05.03）。dedup 仅自身命中，其余 related。未复现 PoC。
url: /docs/web/generic/xss/web-generic-xss-wordpress-form-preview-entry-key-filter-bypass-post-xss/
draft: false
kb_aliases:
- after_html 反射XSS
- before_html XSS
- '[entry_key] 绕过 XSS 过滤'
- XSS Auditor 绕过 占位串
- frm_forms_preview xss
---

## 一句话结论

某 WordPress 表单插件的预览接口直接把 `before_html`/`after_html` 参数拼进返回的预览 HTML；把 `<svg on[entry_key]load=alert(/xss/) />` 这样在事件名中间插了 `[entry_key]` 占位串的 payload 以 POST 表单提交（action 指向 `admin-ajax.php?action=frm_forms_preview`），插件渲染前会删除 `[entry_key]`，响应变成合法的 `onload=alert(/xss/)`——因反射串与请求体不完全一致，浏览器内置 XSS 过滤（XSS Auditor）被绕过，形成基于 POST 的反射型 XSS。

## 原理

- **反射点**：`before_html`/`after_html` 被嵌入预览 HTML（原文：“危险的 HTML 可以在 after_html 和 before_html 参数中注入来创建基于 POST 的 XSS”）。
- **浏览器 XSS 过滤**：当时浏览器（Chrome）的 XSS Auditor 会把响应与请求参数比对，发现同一段 `<svg onload=...>` 原样出现在响应中就会拦截页面。把事件名拆成 `on[entry_key]load` 请求体与响应就不同了。
- **服务端删除占位串**：插件在输出预览前会删掉 `[entry_key]` 这一段（原文：预览前该插件会删除 `[entry_key]` 这部分），于是响应里的 HTML 重新变成 `<svg onload=alert(/xss/) />`。
- **为什么成立**：过滤发生在浏览器侧（靠模式比对），任何“请求里怪、响应里还原”的变形都能骗过它；服务端又不做 HTML 转义/白名单，直接在响应里输出控制块。

## 触发条件

- 站点启用该表单插件且预览 action 可未授权访问。
- 目标浏览器带 XSS Auditor 类反射过滤（当时 Chrome/Edge 默认）——绕过针对的是过滤器，不是 CSP。
- 受害者的浏览器能访问目标站点并访问攻击者页面（或直接点提交表单）。

## 利用步骤

1. 构造一个自动提交的 HTML 表单，`method=POST`、`action=https://target.site/admin-ajax.php?action=frm_forms_preview`。
2. 隐藏字段 `before_html`（或 `after_html`）填 `<svg on[entry_key]load=alert(/xss/) />`。
3. 诱导/让受害者提交→响应 HTML 中的占位串已被删除→`onload` 执行。

## PoC

```html
<form method="POST" action="https://target.site/admin-ajax.php?action=frm_forms_preview">
  <input name="before_html" value="<svg on[entry_key]load=alert(/xss/) />">
</form>
```

## 变体与关联

- 同一套预览参数还导致：未授权简码评估 [[web-generic-auth-wordpress-form-plugin-unauth-preview-shortcode-eval]]、存储型 XSS 链（管理员端自动提交表单触发本条 POST XSS）[[web-generic-xss-wordpress-form-record-wp-kses-id-class-dom-chain-admin-preview]]。
- WordExpressions/XSS 过滤绕过类：[[web-generic-xss-wordpress-preview-percent-u-decode-javascript-scheme]]、[[web-generic-xss-wordpress-comment-shortcode-escape-sequence-javascript-href]]。
- 泛化：任何把请求参数原样回显进 HTML 的预览/回显接口都可用“请求里插入哑字符、响应端删除/解码还原”骗过滤。

## 检测与防御

- 检测：POST `admin-ajax.php?action=frm_forms_preview` 且 before_html/after_html 含 `<svg`、`on[`、`onload`、`[entry_key]` 等；响应中回显事件属性。
- 防御：对 before_html/after_html 做 HTML 编码/白名单（wp_kses 严格模式）或只接受纯文本；移除输出中的用户控制 HTML；升级插件（2.05.02/2.05.03+）。
