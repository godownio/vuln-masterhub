---
id: web-generic-clickjacking-allow-from-hijacked-subdomain
title: 'X-Frame-Options: ALLOW-FROM 白名单放行可被劫持子域：在被接管子域页面嵌目标站 iframe 实施点击劫持'
type: scenario
domain: web
path: web/generic/clickjacking
technique: subdomain-takeover-x-frame-options-allow-from-clickjacking
tags:
- clickjacking
- x-frame-options
- allow-from
- subdomain-takeover
- iframe
- ui-redress
- web
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1436
  verified_at: '2026-12-20T19:20:29+08:00'
  notes: 已对照原文核对：X-Frame-Options ALLOW-FROM 被 IE/Edge/Safari 支持、『子域在白名单中即可构建目标页面实施点击劫持』的原文结论一致；卡内已注明 ALLOW-FROM 已废弃、现代 Chromium 支持有限，confidence 标 low；dedup_review 对 likely_duplicate web-generic-clickjacking-transparent-iframe-ui-redress（未禁止嵌入的透明覆盖）前提相反的区分成立，--force 合理（未实测）
url: /docs/web/generic/clickjacking/web-generic-clickjacking-allow-from-hijacked-subdomain/
draft: false
kb_aliases:
- ALLOW-FROM 子域劫持
- X-Frame-Options 子域白名单
- 子域接管 点击劫持
- allow-from clickjacking
- 框架白名单 子域
---

## 一句话结论

若目标页面用 `X-Frame-Options: ALLOW-FROM https://sub.example.com` 只允许某个子域嵌入它，而该子域可被接管，攻击者接管后就能在被劫持子域的页面上用 iframe 嵌入目标页面并叠加透明层，实施点击劫持（诱导用户在已登录态下点击敏感操作）。

## 原理

- `X-Frame-Options` 的 `ALLOW-FROM` 指令把可嵌入页面的来源限制为指定主机；被列出的来源被视为可信。
- 若白名单里是子域且该子域可接管，信任就落到攻击者头上：攻击者在自己的页面上用 iframe 嵌入目标页不再被阻止。
- 点击劫持：把目标页面 iframe 设为接近全透明并定位到诱饵按钮上方，用户以为点击的是诱饵页面的按钮，实际落在目标页面的敏感操作（删除、转账、授权等）上。
- 原文称 Internet Explorer、Edge 和 Safari 支持 `ALLOW-FROM` 指令，并给出结论：「如果你的子域被列入白名单，则可以构建目标页面，以此执行点击劫持攻击」。
- **现实边界**：`ALLOW-FROM` 是已废弃的指令，现代 Chromium/Safari 对其支持有限（通常忽略或拒绝），主流现代做法是 CSP `frame-ancestors` 来源白名单；若目标用 `frame-ancestors` 白名单放行同一可劫持子域，本卡逻辑同样适用（把 `frame-ancestors` 视为等价白名单）。实际可利用性需按目标用户浏览器验证，故 confidence 标 low。

## 触发条件

- 目标页面响应头 `X-Frame-Options: ALLOW-FROM https://<sub.example.com>`（或等价的 CSP `frame-ancestors` 白名单包含该子域）。
- 该子域可被接管（悬空 DNS 等，见核心卡）。
- 受害者所用浏览器支持 `ALLOW-FROM`（或 `frame-ancestors` 等价机制）。
- 目标页面有可被点击的敏感操作（且缺乏 CSRF/二次确认等防护）。

## 利用步骤

1. 抓取目标页面响应头：`curl -sI https://target.example/ | grep -i -E "x-frame-options|content-security-policy"`，查看 `ALLOW-FROM` / `frame-ancestors` 白名单。
2. 若白名单主机是目标子域，检查其是否可被接管（DNS 悬空、默认 404、能否重新声明）。
3. 接管该子域，在其上托管攻击页：`<iframe src="https://target.example/敏感操作页">` + 透明覆盖层 + 诱饵按钮。
4. 诱导已登录目标的受害者访问攻击页并点击；点击落入目标页的敏感按钮。
5. 报告：响应头、接管证据、点击劫持 PoC 与效果。

## PoC

```text
$ curl -sI https://target.example/ | grep -i x-frame-options
x-frame-options: ALLOW-FROM https://sub.target.example
```

```html
<!-- 托管在接管的 sub.target.example 上 -->
<iframe src="https://target.example/account/delete"
        style="opacity:0.0001;position:absolute;width:1200px;height:800px;top:0;left:0"></iframe>
<button style="position:absolute;top:380px;left:520px">点击领取优惠</button>
```

说明：原文仅用一句话描述该场景；`ALLOW-FROM` 浏览器支持有限，需在目标用户所用浏览器上验证。PoC 为结构示意，未在本地执行。

## 变体与关联

- 点击劫持基础：[[web-generic-clickjacking-transparent-iframe-ui-redress]]
- CSP `frame-src` 通配子域白名单 + 兄弟子域 XSS：[[web-generic-xss-csp-frame-src-wildcard-subdomain-document-domain-parent-cookie]]
- 核心接管手法：[[web-generic-subdomain-takeover-dangling-dns-saas-custom-domain-claim]]
- 边界：Chromium 不实现 `ALLOW-FROM`；`frame-ancestors 'none'`/`'self'` 且未包含该子域时无效；目标无敏感可点击操作时无意义。

## 检测与防御

- 用 CSP `frame-ancestors` 精确白名单（优先 `'none'`/`'self'`），不要把可被接管的子域列入。
- 子域资产治理与接管监控。
- 敏感操作加二次确认、CSRF token 或用户激活校验。
- 检测信号：响应头 `ALLOW-FROM` 指向已悬空/可接管的子域。
