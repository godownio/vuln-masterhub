---
id: web-generic-csrf-ninja-forms-import-form-stored-xss
title: Ninja Forms 降级导入 AJAX 仅校验权限不校验 nonce：CSRF 用恶意 .nff 覆盖已有表单，前后台均触发存储型 XSS
type: scenario
domain: web
path: web/generic/csrf
technique: csrf-import-form-overwrite-stored-xss
tags:
- csrf
- xss
- wordpress
- plugin
- stored-xss
- no-nonce
- cve-2020-12462
cve:
- CVE-2020-12462
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: <3.4.24.2
verification:
  verified_by: V1182
  verified_at: '2026-12-13T18:52:55+08:00'
  notes: 已对照原文与全部 22 张图片核对：wp_ajax_ninja_forms_ajax_import_form 仅 current_user_can(manage_options) 无 nonce、import/formID 取参与 import_form 覆盖、.nff 导出格式与前后台 XSS 触发截图均一致。affected_versions 按原文标注为 <3.4.24.2（该版本完全修复）。
url: /docs/web/generic/csrf/web-generic-csrf-ninja-forms-import-form-stored-xss/
draft: false
kb_aliases:
- CVE-2020-12462
- Ninja Forms CSRF to XSS
- ninja_forms_ajax_import_form
- nff 表单导入覆盖
- WordPress 插件 CSRF 覆盖表单
---

## 一句话结论

WordPress Ninja Forms < 3.4.24.2 的 `wp_ajax_ninja_forms_ajax_import_form` 只校验 `manage_options` 权限、不校验 CSRF nonce；攻击者构造 CSRF 页面让已登录管理员提交 `import`（恶意导出的 .nff 表单 JSON）与 `formID`，即可覆盖站点指定已有表单，字段描述里的 `<script>` 在访客提交表单与管理员后台编辑表单两处触发存储型 XSS。

## 原理

- **导入功能来源**：Ninja Forms 的“降级到 v2.9.x”会启用 `deprecated/ninja-forms.php`，并在 AJAX 上下文注册 `wp_ajax_ninja_forms_ajax_import_form`，用于把正常模式导出的 `.nff` 表单导入（`NF_Upgrade.php`）。
- **回调缺陷**：`ninja_forms_ajax_import_form()` 先做 `current_user_can(apply_filters('ninja_forms_admin_upgrade_import_form_capabilities','manage_options'))`，不满足则 return；随后 `$import = stripslashes($_POST['import'])`、`$form_id = absint($_POST['formID'])`，再 `Ninja_Forms()->form()->import_form($import, TRUE, $form_id, TRUE)`。全程没有 `check_ajax_referer`/`wp_verify_nonce`，也没有来源校验——权限检查只能挡住未登录者，挡不住跨站请求伪造。
- **覆盖已有表单**：`import_form` 传入的 `formID` 指向已存在表单时，先 `delete_nf_cache($form_id)` 再导入，导入内容覆盖原表单；表单 id 可从页面 shortcode `[ninja_form id=2]` 的源码直接读出。
- **XSS 落点**：`.nff` 是 JSON 结构（`settings`、`fields`、`formContentData` 等），字段对象的 `desc_text`（描述）由后台表单编辑器保存并在前台表单与管理后台编辑页渲染；把 `<script>alert('xsx');</script>` 作为字段描述导入后，前台提交/展示与后台编辑都会执行脚本。
- **为什么是“CSRF to XSS”**：攻击不依赖任何账号，只需要管理员在已登录状态下访问恶意页面；被替换后的表单对站点所有访客生效（持久化），而管理员编辑该表单时同样中招，可进一步窃取会话或借后台身份执行操作。

## 触发条件

- Ninja Forms < 3.4.24.2（该版本完全修复）。
- 站点启用 Ninja Forms 且页面中嵌入了至少一个表单（shortcode 暴露 formID）。
- 受害管理员已登录 WordPress 并访问攻击者页面（或点击构造好的链接）。
- 攻击者能构造/导出 .nff：本地安装同版本插件创建同名表单并导出，或按格式手写 JSON。
- 表单字段描述在前台与后台渲染时未做 HTML 转义（该版本默认行为）。

## 利用步骤

1. 访问前台使用表单的页面，查看源码中的 `[ninja_form id=N]` 得到目标 formID（或从后台表单列表获得）。
2. 本地同版本 Ninja Forms 中创建外观相似的表单，在“单行文本/字段描述”中放入 `<script>alert('xsx');</script>`，导出为恶意 `.nff`。
3. 构造 CSRF 页面：表单 POST 到 `/wp-admin/admin-ajax.php?action=ninja_forms_ajax_import_form`，字段 `import=<恶意 .nff 内容>`、`formID=N`，可用 JS 自动提交。
4. 诱使管理员访问该页面；服务端 `import_form` 覆盖目标表单（响应返回 import/export JSON）。
5. 访客提交或浏览该表单时触发 XSS；管理员进入后台编辑该表单时同样弹窗。
6. 将 payload 换成窃取 cookie/会话或调用后台接口的脚本，扩大影响。

## PoC

恶意 .nff 中的关键字段（结构示意）：

```json
{"settings":{"title":"normal_form"},"fields":[
  {"objectType":"Field","type":"textbox","key":"textbox_1",
   "label":"单行文本","desc_text":"<script>alert('xsx');</script>"}],
 "formContentData":["textbox_1"]}
```

CSRF 页面：

```html
<form action="http://target/wp-admin/admin-ajax.php?action=ninja_forms_ajax_import_form"
      method="POST" id="f">
  <input name="import" value='{"settings":{"title":"normal_form"},"fields":[{"objectType":"Field","type":"textbox","key":"textbox_1","label":"单行文本","desc_text":"<script>alert('xsx');</script>"}],"formContentData":["textbox_1"]}'>
  <input name="formID" value="2">
</form>
<script>document.getElementById('f').submit();</script>
```

原文验证：导入后前台提交表单弹出 `xsx`，管理员在后台编辑该表单时也弹出 `xsx`。

## 变体与关联

- 同类 WordPress 插件 CSRF→XSS：[[web-generic-csrf-wordpress-siteorigin-live-editor-panels-data-csrf-xss]]（编辑器面板数据无 nonce 写入后触发 XSS）。
- 通用入口：[[web-generic-csrf-missing-token-state-changing-endpoint]]（有权限校验但无 token 的状态变更接口）。
- 变体：`.nff` 中其他字段（label、placeholder、success message）如果同样未转义也可注入；若目标版本修复了 nonce，仍可审计其他 admin-ajax import/save 动作是否存在同类缺口；导入接口若未限制 formID 为已存在表单，也可新建恶意表单（shortcode 插件嵌入后生效）。
- 边界：需要管理员受害者访问恶意页面；仅 `manage_options` 角色会触发导入；3.4.24.2 起校验 nonce 后失效。

## 检测与防御

- **修复**：升级到 Ninja Forms >= 3.4.24.2；所有 admin-ajax 状态变更动作同时校验 capability 与 nonce（`check_ajax_referer`），并校验来源/请求方法。
- **渲染**：表单定义的所有字段在前后台输出时做 HTML 转义；导入的 .nff 内容按白名单字段解析。
- **检测**：`admin-ajax.php?action=ninja_forms_ajax_import_form` 出现跨站 Referer/Origin、POST `import` 含 `script`/事件属性；表单标题/字段被批量改写；前台表单页面或后台编辑页出现 unexpected script 弹窗；WordPress 审计日志中对 admin-ajax 的异常调用。
- **加固**：后台会话 SameSite=Lax/Strict、敏感操作二次确认；限制插件导出文件的二次导入权限。
