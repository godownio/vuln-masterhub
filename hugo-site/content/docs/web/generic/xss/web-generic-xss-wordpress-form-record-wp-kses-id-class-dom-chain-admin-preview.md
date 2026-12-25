---
id: web-generic-xss-wordpress-form-record-wp-kses-id-class-dom-chain-admin-preview
title: 某 WordPress 表单插件表单记录存储型 XSS 链：wp_kses 放行 id/class → 借后台初始化 JS 的 panelInit/toggleAllowedShortcodes 自动点击提交 posts-filter 表单 → 触发预览 POST 反射 XSS 接管管理员
type: scenario
domain: web
path: web/generic/xss
technique: stored-xss-via-form-record-wp-kses-id-class-dom-driven-admin-js-chain
tags:
- web
- xss
- stored-xss
- wordpress
- plugin
- dom-clobbering
- admin
- wp-kses
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
affected_versions: 2.05.02/2.05.03 修复（原文标记，未给受影响区间）
verification:
  verified_by: verifier-V1498
  verified_at: '2026-12-22T01:43:17+08:00'
  notes: 已对照译文核对：wp_kses 放行 id/class、frm_field_list 触发 panelInit、typeof(tinymce) 判断与 form id=tinymce、#frm_dyncontent .wp-editor-wrap 的 mouseover/mouseout handler 调 toggleAllowedShortcodes(this.id.slice(3,-5))、dyn_default_value 触发 frm_dynamic_values_tab click 并经 frm-fid-search-menu click handler 提交 posts-filter 表单、vis1/vis2/vis3 防报错、预览响应执行 JS 并可接编辑器 AJAX 拿服务端代码执行，均与原文及其示例 HTML 一致。affected_versions 按原文修复版本标记设置（2.05.02/2.05.03）。dedup 仅自身命中，其余 related。未复现 PoC。
url: /docs/web/generic/xss/web-generic-xss-wordpress-form-record-wp-kses-id-class-dom-chain-admin-preview/
draft: false
kb_aliases:
- 表单记录 存储型XSS 后台
- wp_kses 放行 id class XSS
- frmAdminBuild panelInit XSS
- toggleAllowedShortcodes 链
- DOM clobbering form id tinymce
---

## 一句话结论

某 WordPress 表单插件把用户提交的表单记录在后台 Dashboard 中预览，HTML 只经 `wp_kses()` 过滤但放行 `id`/`class` 属性（含 `<form>` 等标签）：攻击者向表单记录注入一堆带特定 id/class 的元素，管理员打开记录预览时，插件的后台初始化 JS 会自动 `panelInit()` → `toggleAllowedShortcodes()` → 自动点击 `frm_dynamic_values_tab` → 自动 submit 攻击者预置的 `posts-filter` 表单（指向同插件 frm_forms_preview 的 `before_html=<svg on[entry_key]load=…>`），从而把这条 POST 反射型 XSS 在管理员上下文执行，据原文默认配置下可进一步用插件/主题编辑器 AJAX 拿服务端代码执行。

## 原理

- **入口**：管理员在后台 Dashboard 看表单插件记录预览时，用户填写的表单值（HTML）经 `wp_kses()` 过滤后渲染；因为 wp_kses 允许 `id`/`class` 属性（以及 `<form>` 等标签），攻击者可放置“看起来像数据、实际是 JS 链触发零件”的 DOM。
- **自动触发部件（利用插件自带 admin JS）**：
  1. 记录中出现 `class="frm_field_list"` 的元素 → 初始化脚本执行 `frmAdminBuild.panelInit()`；
  2. `panelInit` 末尾若 `typeof(tinymce)=='object'` 则给 `#frm_dyncontent .wp-editor-wrap` 绑定 `mouseover/mouseout` handler，回调执行 `toggleAllowedShortcodes(this.id.slice(3,-5),'focusin')`；用 `<form id=tinymce>` 制造全局 `tinymce` 对象（DOM clobbering），`<a id=frm_dyncontent>` 包住一个铺满屏幕的 `<b id="xxxdyn_default_valuexxxxx" class="ui-find-overlay wp-editor-wrap">`，鼠标划过即自动触发；`slice(3,-5)` 之后 id 恰好是 `dyn_default_value`；
  3. `toggleAllowedShortcodes('dyn_default_value',…)` 命中 `if(id=='dyn_default_value') jQuery(document.getElementById('frm_dynamic_values_tab')).click();`；
  4. 记录里再放 `<div id=frm-fid-search-menu><a id=frm_dynamic_values_tab>zzz</a></div>`，后台初始化 JS 对 `#frm-fid-search-menu a` 绑定的 click handler 会执行 `jQuery(document.getElementById('posts-filter')).submit();`；
  5. 记录里放 `<form id=posts-filter method=post action=admin-ajax.php?action=frm_forms_preview><textarea name=before_html>&lt;svg on[entry_key]load=alert(/xss/) /&gt;</textarea></form>` → 自动提交 → 预览接口响应 ASCII 还原后的 `<svg onload=…>` → 反射 XSS 在管理员浏览器执行（`[entry_key]` 被服务端删除，见 [[web-generic-xss-wordpress-form-preview-entry-key-filter-bypass-post-xss]]）。
  6. 文中还放了 `vis1/vis2/vis3` 三个元素（`id=post-visibility-display`、`hidden-post-visibility`、`visibility-radio-private`）以在 handler 安装前抑制 JS 报错，保证链不断。
- **为什么成立**：wp_kses 按“标签/属性白名单”做 HTML 安全过滤，不看语义——放行 id/class 就允许任意 DOM 引用；插件自己的 admin JS 用全局 jQuery 选择器 + id 字符串切片读用户页面上可控节点，等价于被攻击者编排成“自动点击/自动提交”的驱动器，管理员只是查看记录就会触发。
- **后续**：原文称默认配置下 XSS 可接插件/主题编辑器 AJAX 等函数实现服务端代码执行。

## 触发条件

- 站点启用该表单插件；存在前台表单提交（或其它写入表单记录的方式）。
- 管理后台会查看该表单记录预览/Dashboard 小工具，且 `wp_kses` 放行 id/class（默认允许）。
- 管理员浏览器加载插件的后台 admin JS（该插件的后台 admin JS，含 panelInit/toggleAllowedShortcodes/frm-fid-search-menu click handler）。

## 利用步骤

1. 向任意站内表单提交一条记录，字段值写成组合 payload（见 PoC）。
2. 等管理员在 Dashboard 打开该表单记录/预览。
3. 页面渲染出注入 DOM → 初始化 JS 安装 handlers → 鼠标划过铺满屏幕的 `<b>` 自动触发 → 自动点击 → 自动提交 posts-filter 表单 → 预览响应执行 `onload=alert(/xss/)`。
4. XSS 后在管理员会话内继续：用插件/主题编辑器 AJAX 写文件取 RCE（原文提示）。

## PoC

```html
<form id=tinymce><textarea name=DOM></textarea></form>
<a class=frm_field_list>panelInit</a>
<a id="frm_dyncontent"><b id="xxxdyn_default_valuexxxxx" class="ui-find-overlay wp-editor-wrap">overlay</b></a>
<a id=post-visibility-display>vis1</a><a id=hidden-post-visibility>vis2</a><a id=visibility-radio-private>vis3</a>
<div id=frm-fid-search-menu><a id=frm_dynamic_values_tab>zzz</a></div>
<form id=posts-filter method=post action=admin-ajax.php?action=frm_forms_preview><textarea name=before_html>&lt;svg on[entry_key]load=alert(/xss/) /&gt;</textarea></form>
```

## 变体与关联

- 链尾的 POST 反射 XSS 与 [entry_key] 过滤绕过见 [[web-generic-xss-wordpress-form-preview-entry-key-filter-bypass-post-xss]]；入口预览机制见 [[web-generic-auth-wordpress-form-plugin-unauth-preview-shortcode-eval]]。
- wp_kses 破坏/白名单被绕过类：[[web-generic-xss-wordpress-draftlist-kses-before-placeholder]]、[[web-generic-xss-wordpress-comment-shortcode-escape-sequence-javascript-href]]。
- 其它 WP 存储型 XSS 打管理员：[[web-generic-xss-wordpress-gutenberg-shortcode-entity-decode-stored-xss]]、[[web-generic-csrf-xss-platform-xhr-wordpress-comment-add-user]]。
- DOM clobbering 类：[[web-generic-xss-dom-clobbering-form-collection-three-level-radionodelist]]。

## 检测与防御

- 检测：表单记录正文出现 `frm_field_list`、`frm_dyncontent`、`posts-filter`、`frm_dynamic_values_tab`、`<form id=tinymce>` 等 id/class 组合；管理后台预览表单记录时产生对 admin-ajax action=frm_forms_preview 的自提交请求；随后管理员会话内异常 AJAX。
- 防御：wp_kses 回调剥离全部 id/class（或表单记录仅以纯文本/转义渲染）；重命名/不再用可预测全局 id 作为 JS 钩子，不给用户可控 DOM 绑定行为；管理后台加 CSP；升级插件（2.05.02/2.05.03+）。
