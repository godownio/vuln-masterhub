---
id: web-generic-xss-invite-referral-hidden-param-attribute-injection
title: '邀请/推荐链接的隐藏参数挖掘与属性注入 XSS：搜索引擎 dork site: 枚举同端点其他参数，v 参数原样拼进 content="…/anniversary_1.png" 属性，引号闭合注入新标签'
type: scenario
domain: web
path: web/generic/xss
technique: invite-referral-hidden-param-attribute-injection
tags:
- web
- xss
- reflected-xss
- attribute-injection
- hidden-parameter
- search-engine-dork
- bug-bounty
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1426
  verified_at: '2026-12-20T13:43:31+08:00'
  notes: '已对照原文与图03核对：site: dork 枚举邀请链接发现隐藏参数 m/v、v 原样拼进 content 属性、1"><img src=x onerror=...> 闭合属性注入、CSP nonce 拦截后转外部脚本绕过，均与原文一致；真实厂商名/域名已替换为占位符（example.com）；未实测。'
url: /docs/web/generic/xss/web-generic-xss-invite-referral-hidden-param-attribute-injection/
draft: false
kb_aliases:
- 邀请链接 隐藏参数 XSS
- 推荐链接 v 参数 属性注入
- 搜索引擎 dork site: 找隐藏参数
- content 属性 引号闭合 XSS
- partners.example.com referrals ms v=
- 知名 URL 上的漏洞
---

## 一句话结论

不要因为一个 URL 很“常见”（如邀请/推荐链接）就认为它没漏洞：用搜索引擎 dork `site:partners.example.com` 收集大量真实分享的邀请链接，对比后发现同一端点还有额外的 `m=ANNIVERSARY&v=` 参数；`v` 的值被原样拼进 `content="static/images/milestones/anniversary/anniversary_1.png"` 属性且毫无过滤，用 `1"><img src=x onerror=alert(document.cookie)>` 闭合引号即可反射 XSS（实际执行需再绕过 CSP，见关联卡）。

## 原理

- **知名 URL 的参数挖掘**：`https://partners.example.com/p3/referrals/ms?i=<invite_code>` 是广为流传的邀请链接（只有 `i` 参数）。用 `site:partners.example.com` 的 dork 能收集到非常庞大的邀请链接列表，对比后发现用户分享时带上了新参数：`&m=ANNIVERSARY&v=1`（`v` 表示作为该平台司机的工作年数，周年纪念场景，`m` 为场景值）。
- **注入点**：页面渲染图片 `content="static/images/milestones/anniversary/anniversary_1.png" />`，其中 `anniversary_<v>.png` 的 `v` 直接来自查询参数，没有任何过滤。
- **闭合属性**：`v=1"><img src=x onerror=alert(document.cookie)>` 得到 `content="…anniversary_1 "><img src=x onerror=alert(document.cookie)>.png" />`——引号闭合原属性并注入新的 img 标签与 onerror。
- **被 CSP 挡住**：注入生效但无弹窗；查看 CSP 响应头后发现 script-src 带 nonce（`'unsafe-inline'` 被忽略），于是转向外部脚本绕过（见关联卡）。
- **方法论（原文小结）**：不要假设“这是个很出名的 URL，别指望在这里找到漏洞”；多看别人的文章并理解其思路。

## 触发条件

- 目标端点/URL 已被大量公开分享（论坛、社交平台等），可用搜索引擎 dork（`site:`）批量收集；
- 同端点存在未被文档化、由分享者带入的额外参数（如场景/年数参数）；
- 参数值被未转义地拼进 HTML 属性（引号未编码）；
- 若页面有 CSP，还需可执行的外部脚本绕过路径（如白名单 JSONP）。

## 利用步骤

1. 以 `site:<子域>` 做搜索引擎 dork，收集该端点被分享的 URL 列表；
2. 对比参数差异，发现隐藏参数（m、v 等）；
3. 对每个新参数做注入测试：值中放 `"><img src=x onerror=...>`；
4. 查看源码确认属性闭合与标签注入；
5. 遇到 CSP 时转用外部脚本绕过（如白名单子域 JSONP，见关联卡）。

## PoC

```text
原始属性（源码）：
content="static/images/milestones/anniversary/anniversary_1.png" />

注入 v 后：
v=1"><img src=x onerror=alert(document.cookie)>
→ content="static/images/milestones/anniversary/anniversary_1 "><img src=x onerror=alert(document.cookie)>.png" />
```

## 变体与关联

- [[web-generic-xss-csp-wildcard-subdomain-thirdparty-saas-jsonp]]：本注入点在 CSP 下的完成形态（forms.example.com 第三方 SaaS JSONP 绕过）。
- [[web-generic-xss-feedback-imglist-img-src-attribute-onerror]]、[[web-generic-xss-attribute-reflection-onauxclick-backtick-bypass]]：属性注入类的同类卡。
- 变体：`site:` dork 既能帮攻击者找到带隐藏参数的分享链接，也能帮防守方自查暴露的额外参数。

## 检测与防御

- 对进入 HTML 属性的所有参数做强类型/白名单校验（如 v 必须是数字），输出时对引号做 HTML 属性编码；
- 梳理公开分享的 URL 样式，避免在分享参数上带入未校验的反射参数；
- CSP 侧避免通配子域白名单（见关联卡）。
