---
id: web-generic-xss-wordpress-plugin-directory-version-meta-unescaped-stored
title: 插件目录页面把 get_post_meta 取出的版本号直接拼进 HTML：插件作者在 version 字段注入脚本形成存储型 XSS，可劫持开发者账号蠕虫化扩散
type: scenario
domain: web
path: web/generic/xss
technique: plugin-directory-post-meta-version-unescaped-stored-xss
tags:
- web
- xss
- stored-xss
- wordpress
- plugin-directory
- post-meta
- unescaped-output
- supply-chain
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1243
  verified_at: '2026-12-14T10:52:47+08:00'
  notes: 已对照原文核对：插件目录 class-meta.php 第43-44行 get_post_meta 版本号未转义输出（图06）与原文一致；无 CVE 号；原文未给版本区间，未设 versions；利用链基于原文描述，未实测。
url: /docs/web/generic/xss/web-generic-xss-wordpress-plugin-directory-version-meta-unescaped-stored/
draft: false
kb_aliases:
- 插件目录版本号 XSS
- get_post_meta 未转义输出
- 插件仓库存储型 XSS
- 插件版本字段注入
---

## 一句话结论

插件目录站点本身也用 WordPress 构建：插件是专用 post 类型，版本号存在 post meta 的 `version` 键里，显示模板在 `printf` 中直接把 `get_post_meta($post->ID, 'version', true)` 拼进 HTML，未做任何转义；插件作者把自己的版本号填成 JavaScript/HTML payload，任何浏览插件目录的开发者或访客即触发存储型 XSS，攻击者可借受害者身份向更多插件注入 payload，形成供应链蠕虫式扩散。

## 原理

- 插件目录中的每个插件是 WordPress 的专用 post 类型，版本号作为 post meta 的 `version` 键存储；详情页模板 `wp-content/plugins/plugin-directory/widgets/class-meta.php` 第 43-44 行输出为 `printf('Version: %s', '<strong>' . get_post_meta($post->ID, 'version', true) . '</strong>')`。
- `get_post_meta()` 返回数据库原始字符串，这里没有按 HTML 上下文做 `esc_html()` 转义，`%s` 原样输出，payload 被浏览器当作标签/脚本解析。
- `version` 字段由插件作者在提交/编辑插件时填写，属于"业务上看似只是版本号"的输入；站点对它的信任假设是"值域是版本号格式"，一旦缺少服务端白名单校验，就成了任意 HTML/JS 的存储点。
- 危害被受害者群体放大：浏览插件目录的是插件/主题开发者与市场管理员，会话价值高；攻击者接管开发者账号后，可向其维护的其他插件批量注入同样 payload，浏览者再次中招，形成插件之间的蠕虫式传播（原文将其描述为供应链级风险）。
- 该漏洞由静态代码分析在插件目录源码中发现，原文报告时间为 2019 年 5 月，属于插件仓库自身的存储型 XSS 而非某个插件。

## 触发条件

- 攻击者拥有插件目录的插件提交/编辑权限（能创建新插件并控制 `version` 字段内容）；
- 版本号字段在服务端没有格式白名单/过滤（原文：任何用户都可以创建新插件并将任意 JavaScript 注入插件版本）；
- 受害者浏览插件目录详情页，页面无严格 CSP 拦截 inline 脚本。

## 利用步骤

1. 创建或编辑自己名下的插件，把 `version` 字段填成 HTML/JS payload（如 `<img src=x onerror=...>` 或 `<script>...</script>`）。
2. 等待或诱导目标（插件开发者、审核者、其他维护者）浏览该插件的详情页。
3. 页面渲染 `Version: <strong>payload</strong>` 时执行 JS，攻击者在插件目录域下取得受害者的操作能力（改插件信息、提交更新、读取页面数据等）。
4. 以受害者身份向其名下其他插件注入同样的 `version` payload，循环第 2-3 步实现蠕虫式扩散；也可直接投毒其插件版本，污染下游安装者。

## PoC

无公开 PoC（原文只给出漏洞代码片段与攻击思路，未展示执行截图）。最小验证思路：把自己的插件 `version` 字段设为 `<img src=x onerror=alert(1)>`，打开插件详情页观察版本号位置是否弹窗；依据原文代码该值经 `printf` 原样输出。该验证未实测。

## 变体与关联

- 同类输出点泛化：任何把 post meta、用户资料、统计数字等"看似非富文本"字段直接 `echo`/`printf` 进 HTML 的位置（版本号、作者名、下载量、评分、更新时间格式化输出等），都可能成为存储型 XSS。
- 与同文另一条链呼应：`get_post_meta` 在 WordPress 生态里多处被当作可信数据使用，原文强调其"并不可信"，审计时应把所有 meta 输出点按不可信输入处理。
- 供应链视角：插件市场/主题仓库是高价值 XSS 目标，受害者即供应链上游维护者，横向扩散面远大于普通站点。

## 检测与防御

- 输出按 HTML 上下文转义（`esc_html()`/`esc_attr()`），`printf` 的格式串只放常量，数据走转义后的参数。
- `version` 等业务字段做服务端白名单校验（版本号正则），拒绝含标签/引号的值。
- 插件市场启用 CSP，限制 inline script 与事件属性；开发者账号敏感操作加二次认证。
- 检测思路：静态扫描模板中 `get_post_meta`/`get_user_meta` 直接拼接输出的位置；对版本号字段的写入做审计与异常告警。
