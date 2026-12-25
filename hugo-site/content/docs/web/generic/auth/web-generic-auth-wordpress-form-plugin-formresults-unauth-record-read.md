---
id: web-generic-auth-wordpress-form-plugin-formresults-unauth-record-read
title: 某 WordPress 表单插件 formresults 短代码未授权读取表单提交记录：经 frm_forms_preview 的 after_html=[formresults id=N] 直接返回全部表单响应（联系方式等敏感数据）
type: scenario
domain: web
path: web/generic/auth
technique: formresults-shortcode-unauth-form-submissions-read
tags:
- web
- wordpress
- plugin
- info-disclosure
- shortcode
- unauth
- pii
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
affected_versions: 2.05.02/2.05.03 修复（原文标记，未给受影响区间）
verification:
  verified_by: verifier-V1498
  verified_at: '2026-12-22T01:43:05+08:00'
  notes: 已对照译文核对：formresults 简码经 frm_forms_preview after_html 未授权返回 form id=123 全部提交记录（含联系细节等敏感信息），curl 命令与原文一致。affected_versions 按原文修复版本标记设置（2.05.02/2.05.03）。dedup 仅自身命中，其余 related，无同链重复。未复现 PoC。
url: /docs/web/generic/auth/web-generic-auth-wordpress-form-plugin-formresults-unauth-record-read/
draft: false
kb_aliases:
- formresults 未授权读取
- WordPress 表单提交记录 泄露
- frm_forms_preview formresults
- 表单响应 未认证读取
---

## 一句话结论

某 WordPress 表单插件自带 `[formresults id=N]` 短代码用于查看表单提交的响应；把它放进未授权的预览请求（`admin-ajax.php` 的 `action=frm_forms_preview` 且 `after_html=[formresults id=123]`），未登录即可拿到 form id=123 的全部提交记录——这类记录通常含联系人姓名、邮箱、电话等敏感信息。

## 原理

- `[formresults]` 的设计用途是展示站点上用户提交的表单响应；表单响应一般包括联系细节与其它敏感信息（原文）。
- 该短代码本身依赖“只有受信用户才处在能评估简码的上下文”这一隐含前提；但预览动作 `frm_forms_preview` 对未登录开放且会把 after_html 当简码评估（见 [[web-generic-auth-wordpress-form-plugin-unauth-preview-shortcode-eval]]），于是 formresults 被未认证调用。
- 响应直接包含 form id 对应的全部提交记录（原文：响应包含所有 form id 为 123 提交的记录）。
- 为什么成立：短代码里的数据权限判断缺位（未校验当前用户），加上未授权简码评估入口 → 读取任意 id 的表单数据。

## 触发条件

- 站点启用该表单插件且存在表单提交记录（有记录可泄露）。
- 未授权预览动作可用。
- 目标 form id 存在（枚举 id 即可）。

## 利用步骤

1. POST `https://<target>/wp-admin/admin-ajax.php`，`action=frm_forms_preview`，`after_html=[formresults id=<N>]`。
2. 从响应中读 form N 的全部提交记录（字段=表单字段名）。
3. 遍历 id（1,2,3…）收集所有表单数据。

## PoC

```bash
curl 'https://target.site/wp-admin/admin-ajax.php' \
    --data 'action=frm_forms_preview&after_html=[formresults id=123]'
```

## 变体与关联

- 触发入口与同类短代码问题：[[web-generic-auth-wordpress-form-plugin-unauth-preview-shortcode-eval]]。
- 同插件其它下游：[[web-generic-sqli-wordpress-form-plugin-display-frm-data-order-orderby-blind]]、[[web-generic-xss-wordpress-form-preview-entry-key-filter-bypass-post-xss]]。
- WordPress 未授权读取/权限校验缺失类：[[web-generic-auth-wordpress-rankmath-updatemeta-unauth-metadata-escalation]]、[[web-generic-auth-wordpress-idx-broker-wrapper-page-missing-capability]]。

## 检测与防御

- 检测：未登录调用 admin-ajax.php action=frm_forms_preview 且 after_html/before_html 含 `formresults`；对 form id 的顺序枚举响应。
- 防御：formresults 短代码内校验 `current_user_can`/nonce；预览 action 禁止 nopriv 或加权限校验、`strip_shortcodes`；升级插件（2.05.02/2.05.03+）。
