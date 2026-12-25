---
id: web-generic-xss-wordpress-plugin-overview-skin-get-reflected
title: WordPress 插件后台 overview 页面回显 $_GET['skin'] 到 HTML 属性：构造带 payload 的链接在管理员上下文执行 JS 的反射型 XSS（Google Map Pro）
type: scenario
domain: web
path: web/generic/xss
technique: wordpress-plugin-overview-skin-get-reflected-xss
tags:
- wordpress
- plugin
- xss
- reflected
- admin
- get-parameter
- php
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1438
  verified_at: '2026-12-20T19:33:50+08:00'
  notes: 已对照原文核对：core/class.plugin-overview.php 拼接 data-current-* 属性、$skin = $_GET['skin']、后台管理员上下文、供应商称仅管理门户受影响均与原文一致；原文未给完整 payload/URL，confidence low 已如实标注，未运行 PoC
url: /docs/web/generic/xss/web-generic-xss-wordpress-plugin-overview-skin-get-reflected/
draft: false
kb_aliases:
- Google Map Pro XSS
- WordPress 插件后台反射型 XSS
- $_GET skin XSS
- 插件 overview 页面 XSS
- WordPress 管理员上下文 XSS
- html 标签后 echo 变量 grep
---

## 一句话结论

WordPress 插件 Google Map Pro 的 `core/class.plugin-overview.php` 把变量直接拼进 HTML 属性（`data-current-product` 等，`<?php echo $...; ?>` 无转义）；其中被回显的变量可追溯到 `$skin = $_GET['skin'];`。攻击者构造带 payload 的链接让管理员点击，JavaScript 就在管理员上下文中执行——后台反射型 XSS。原文称供应商回应「只有管理门户受到了影响」。

## 原理

- **审计方法**：`grep -rain "]*echo[ ]\{1,\}\\\\$"` 搜索「已打开的标签（PHP/HTML）后跟变量回显」，可列出多数「变量被写进响应」的行。
- **命中的行（原文）**：`core/class.plugin-overview.php:165: <div class=" flippercode-ui fcdoc-product-info" data-current-product=productTextDomain; ?> data-current-product-slug=productSlug; ?> data-product-version = productVersion; ?> data-product-name = "productName; ?>" >`（grep 输出把 PHP 短标签与变量名混在一起，实为 `<?php echo $productTextDomain; ?>` 一类的拼接）。
- **追踪回显变量**：`$skin = $_GET['skin'];` —— 攻击者可控的 GET 参数。
- **为什么能执行**：变量被直接拼进 HTML 属性、未做 `esc_attr` 转义，可闭合属性/追加事件处理器或标签；该页面是后台 overview（管理门户），管理员访问含 payload 的 URL 时脚本在其会话上下文执行。
- **供应商回应**：承认「只有管理门户受到了影响」——即后台管理员页面就是攻击面。

## 触发条件

- 安装 Google Map Pro 插件的 WordPress 站点；
- 攻击者可构造链接（URL 参数含 payload）并让管理员/后台用户访问（钓鱼链接、站内留言等）；
- 回显无 `esc_attr` 等转义（原文 grep 结果即如此）；
- 目标页面（插件后台 overview 页面）可由管理员会话打开。

## 利用步骤

1. `grep -rain "]*echo[ ]\{1,\}\\\\$"` 找 HTML 标签后紧跟变量回显的行；`grep -rain "\\$_\(GET\|POST\)"` 找输入源。
2. 定位 `core/class.plugin-overview.php` 的 `data-current-*` 属性拼接与 `$skin = $_GET['skin'];`。
3. 构造 URL：`...?skin="><img src=x onerror=alert(document.domain)>`（按实际属性引号选择闭合方式）。
4. 诱导管理员访问该链接，JS 在其上下文执行（原文未给出具体页面 URL 与最终 payload）。

## PoC

无完整 PoC（原文只给出 grep 命中的代码行与 `$skin = $_GET['skin'];`，未给出触发页面 URL 与最终 payload；需按实际部署定位）。

## 变体与关联

- 变体：同类「插件后台页面回显 GET 参数」还有 Media Library Assistant 的反射 GET（原文称其管理页需有效 nonce、攻击可能不切实际），未单独建卡。
- 关联卡：[[web-generic-xss-wordpress-mla-settings-search-reflected]]（MLA 设置页 s 参数反射 XSS）、其它 WordPress 后台反射/存储型 XSS 卡。
- 边界：需管理员访问恶意链接；若页面校验 nonce/referer 或对属性上下文做了转义则不成立；原文未给完整细节，confidence low。

## 检测与防御

- 检测：后台访问日志中含 `<`、`onerror`、`"><` 等特征串的查询参数（skin 等）；WAF 对 HTML 属性注入告警。
- 防御：输出用 `esc_attr`/`esc_html` 转义；升级插件；后台页面避免直出 GET 参数。
