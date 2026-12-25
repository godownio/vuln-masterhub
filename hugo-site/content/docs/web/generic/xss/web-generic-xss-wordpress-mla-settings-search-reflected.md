---
id: web-generic-xss-wordpress-mla-settings-search-reflected
title: WordPress Media Library Assistant <2.82 设置页搜索参数 s 未转义直接拼入结果标题：后台反射型 XSS（2.82 起 esc_attr 过滤）
type: scenario
domain: web
path: web/generic/xss
technique: wordpress-mla-settings-search-reflected-xss
tags:
- wordpress
- php
- plugin
- xss
- reflected-xss
- admin-panel
- esc_attr
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: <2.82
verification:
  verified_by: V1188
  verified_at: '2026-12-13T20:30:57+08:00'
  notes: 已对照原文与全部 7 张图核对：s 参数在 views/uploads 等标签的搜索结果 h2 中未转义回显、需管理员会话、2.82 改用 esc_attr 过滤等均与原文及源码截图一致；affected_versions <2.82 与原文影响版本一致。
url: /docs/web/generic/xss/web-generic-xss-wordpress-mla-settings-search-reflected/
draft: false
kb_aliases:
- Media Library Assistant XSS
- mla-settings 搜索框 XSS
- WordPress 后台反射 XSS
- s 参数反射注入
---

## 一句话结论

Media Library Assistant 2.81 及更早版本的设置页各标签（views、uploads 等）把 `$_REQUEST['s']` 未经任何转义拼进“search results for: "..."”的 `<h2>` 输出，管理员访问带 `<script>` 的构造 URL 即在后台域内触发反射型 XSS；2.82 起改用 `esc_attr(stripslashes(trim(...)))` 修复。

## 原理

- **注入点**：`includes/class-mla-settings-view-tab.php`（uploads 等其它标签同样）在构造页面时先取 `'s' => isset($_REQUEST['s']) ? $_REQUEST['s'] : ''`，随后在生成搜索结果标题时直接把该值拼到 HTML 中，例如 `'<h2 class="alignleft">... search results for: "' . $_REQUEST['s'] . '"</h2>'`，全程没有 `esc_html`/`esc_attr`/`wp_kses` 之类的输出编码。
- **为什么成立**：`s` 来自请求（GET/POST 均可），攻击者完全可控；输出点位于页面正文 HTML 上下文，未编码的 `<script>` 会被浏览器当作标签解析执行，而不是显示为文本。页面本身有随机 nonce 等防护，但 nonce 只保护表单提交，不阻止反射参数回显。
- **前提是管理员会话**：该设置页只有 admin 角色可访问，攻击者需要诱导已登录的管理员访问构造的链接（或让管理员点击带该参数的同站链接）；脚本在管理员会话下执行，可借其权限操作插件页面/后台。
- **修复**：2.82 版在输出处改为 `esc_attr( stripslashes( trim( $_REQUEST['s'] ) ) )`，HTML 实体编码后 `<script>` 不再生效。

## 触发条件

- 目标运行 Media Library Assistant < 2.82 且管理员已登录。
- 管理员在登录状态下访问 MLA 设置页并携带 `s` 参数（任一标签页均可，如 views、uploads）。
- 页面把参数回显到搜索结果标题中；参数内容未被过滤或编码。
- 需要社工诱导管理员访问，属于有交互条件的后台反射 XSS。

## 利用步骤

1. 确认插件版本 < 2.82，构造带恶意 `s` 参数的管理页 URL（如 `.../wp-admin/options-general.php?page=<MLA 设置页>&s=<script>alert(document.cookie)</script>`，具体 page 值取目标插件实际设置页 slug）。
2. 诱导已登录的管理员打开该 URL。
3. 参数原样出现在 `search results for: "..."` 中，脚本在管理员浏览器、后台域内执行。
4. 可替换为更进一步的 payload（如读取 nonce 后伪造后台操作、窃取页面数据），实际利用受同源策略与浏览器限制。

## PoC

```http
GET /wp-admin/options-general.php?page=<MLA设置页slug>&s=<script>alert(1)</script> HTTP/1.1
Host: target
Cookie: <管理员会话>
```

管理员访问后弹窗 `1`（原文截图为 `<script>alert(1)</script>` 触发 alert 对话框）；无独立 PoC 脚本。

## 变体与关联

- 变体：MSO 的 uploads、custom fields 等多个标签共用同一套搜索框渲染代码，注入点一致。
- 关联：[[web-generic-xss-wordpress-cve-2024-4439-avatar-esc-attr-format-order]]（WordPress 插件输出编码类 XSS）；[[web-generic-xss-wordpress-draftlist-kses-before-placeholder]]（WordPress 过滤顺序问题）。

## 检测与防御

- 检测：Web 日志中对 `/wp-admin/options-general.php` 带 `page=` MLA 设置页与 `s=` 中含 `<script`/`onerror` 等标签的请求。
- 检测：管理员浏览器侧出现非预期的弹窗/外联。
- 防御：升级到 2.82+；无法升级时在 WAF 对 `s` 参数做 HTML 标签拦截；管理员不点击来源不明的后台链接。
