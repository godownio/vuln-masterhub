---
id: web-generic-xss-self-xss-unsubscribe-link-unauth-stored-escalation
title: Self-XSS 借邮件退订链接升级为未授权存储型 XSS：报告名称在邮件退订页无鉴权原样回显
type: scenario
domain: web
path: web/generic/xss
technique: self-xss-unsubscribe-link-unauth-stored-escalation
tags:
- xss
- stored-xss
- self-xss
- escalation
- unsubscribe
- email
- angularjs
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1367
  verified_at: '2026-12-18T16:07:30+08:00'
  notes: 已对照原文与截图核对：AngularJS {{4*4}} 求值自测、payload {{constructor.constructor('alert("XSS")')()}}（图 04）、邮件底部 Unsubscribe 链接（图 02）、未登录可访问的 'Unsubscribe a report' 页面原样回显报告名（图 03）、退订页弹出 alert 'XSS'（图 05）均一致；原文未披露站点名（redacted.com），卡片未含来源 URL/作者；原文无版本/CVE 未设正确；为自建场景，非重复。
url: /docs/web/generic/xss/web-generic-xss-self-xss-unsubscribe-link-unauth-stored-escalation/
draft: false
kb_aliases:
- self-xss 升级存储型 xss
- 退订链接 XSS
- 邮件退订页 未授权 回显
- unsubscribe 链接 XSS
- AngularJS self-xss 放大
- 报告名称反射 XSS
---

## 一句话结论

一个只在自己账号内可见的 Self-XSS（报告名称字段被 AngularJS `{{ }}` 插值渲染），因为同一报告名还会出现在系统邮件底部「Unsubscribe」链接指向的未授权页面（`Unsubscribe a report`）上并原样回显、不做编码，于是升级为任何人打开该链接即触发的存储型 XSS。

## 原理

- 报告名称（report name）是用户可控字段，在登录后的页面以 AngularJS 表达式插值渲染；`{{constructor.constructor('alert("XSS")')()}}` 这类 AngularJS 模板注入 payload 存入只有自己可见的字段时，只是 Self-XSS（只有创建者本人看得到该报告）。
- 但同一报告名也被邮件模板引用：发送报告邮件后，邮件底部有取消订阅链接（"To unsubscribe from this report please follow this link: Unsubscribe"）；该链接打开的退订页（"Unsubscribe a report"）展示 "Are you sure you would like to unsubscribe from the report <报告名>?"，**不需要任何身份验证**，且直接把报告名渲染进页面（不编码）。
- 攻击者把报告名设为 AngularJS payload 并给自己发一封报告邮件，取出退订链接（可发给任何人）——任何未登录用户打开该链接时 payload 在其浏览器执行 → 存储型 XSS。
- 根因：同一可控字段存在「受限回显面（需登录、只有自己）」与「公开回显面（邮件退订页，无鉴权、无编码）」两处渲染；后者打破 Self-XSS 的访问隔离，把反射/存储 XSS 暴露给任意人。

## 触发条件

- 目标应用有「可自定义名称的用户创建资源（报告/项目/文件等）」，该名称在登录后页面按 AngularJS 插值渲染（`{{4*4}}` 求值为 16）→ 原为 Self-XSS。
- 同一名称还会出现在某个无需认证即可访问的页面（邮件退订链接、分享预览、公开链接、导出页等），且未编码输出。
- 攻击者可生成该公开链接（如发报告邮件获得退订链接）并投递给受害者。
- 页面运行会解析可控模板的客户端框架（AngularJS 等）时 payload 才会执行。

## 利用步骤

1. 探测 AngularJS 插值：在可控字段输入 `{{4*4}}`，是否显示 16。
2. 在「发送报告」功能把报告名设为 payload `{{constructor.constructor('alert("XSS")')()}}`，发送至自己邮箱。
3. 打开邮件底部 "Unsubscribe" 链接（无需登录），确认页面显示报告名未编码且脚本执行 → 存储型 XSS 成立。
4. 把该退订链接发给任意受害者（或放到可访问位置），受害者打开即在未认证上下文执行 payload。
5. 将 payload 换成实际危害动作：窃取会话/敏感数据、结合其它功能。

## PoC

```
# 报告名称字段 payload（AngularJS 表达式注入，原文字面）
{{constructor.constructor('alert("XSS")')()}}

# 邮件底部链接 → 未授权页面 "Unsubscribe a report" 回显报告名 → 弹出 XSS
```

## 变体与关联

- 变体：同类「未授权公开回显面」还有分享链接/预览页、导出 PDF/CSV、公开 RSS 等；不同客户端框架（Angular、Vue、Knockout 等）各有表达式 payload。
- 关联：[[web-generic-xss-self-xss-csrf-auto-create]]（self-XSS 经 CSRF 自动创建放大）、[[web-generic-xss-self-xss-oauth-login-csrf-iframe-sso-escalation]]（经 OAuth 登录 CSRF 放大）、[[web-generic-xss-cookie-self-xss-subdomain-domain-cookie-escalation]]、[[web-generic-xss-angularjs-sandbox-escape]]（AngularJS constructor.constructor 沙箱逃逸 payload）。
- 边界：退订页做了 HTML 编码或要求登录、报告名字符/长度被过滤、页面不运行 AngularJS 时 payload 不执行。

## 检测与防御

- 所有回显字段按上下文转义；AngularJS 场景用 `ng-non-bindable`/插值转义，避免 `{{ }}` 被解释。
- 邮件退订等公开页面不展示可控内容原文，或需鉴权/一次性令牌校验。
- 检测：字段值中出现 `{{`、`constructor.constructor`；公开页面/退订链接的异常访问。
