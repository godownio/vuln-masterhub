---
id: web-generic-csrf-wordpress-rtfr-global-replace-stored-xss
title: WordPress Real-Time Find and Replace 3.9 设置页无 nonce：CSRF 改写全局查找替换规则，向每个页面输出注入脚本形成全站存储型 XSS
type: scenario
domain: web
path: web/generic/csrf
technique: wordpress-rtfr-options-csrf-global-replace-stored-xss
tags:
- web
- csrf
- xss
- wordpress
- plugin
- no-nonce
- stored-xss
- output-buffer
cve: []
severity: high
confidence: high
affected_versions: Real-Time Find and Replace 3.9（原文明确版本）
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1187
  verified_at: '2026-12-13T20:28:03+08:00'
  notes: 已对照原文全文与16张图核验：far_options_page 无 nonce 直接 update_option(far_plugin_settings,$_POST)（图16 请求包无 _wpnonce）、far_template_redirect ob_start(far_ob_call) 对整页 buffer str_replace/preg_replace（图09/11）、替换规则 head→script 持久生效（图12/13/14/15）均与原文一致；affected_versions 3.9 原文明确；原文未给 CVE 编号，cve 保持为空。dedup 与 SiteOrigin CSRF→XSS（当次渲染非持久）、Ninja Forms（表单导入）为 related 非同链。未验证点：未复跑；现代浏览器 SameSite=Lax 边界已在卡内注明。
url: /docs/web/generic/csrf/web-generic-csrf-wordpress-rtfr-global-replace-stored-xss/
draft: false
kb_aliases:
- Real-Time Find and Replace CSRF
- WordPress 插件查找替换 CSRF
- 全局替换规则注入脚本
- 全站存储型 XSS
- far_plugin_settings 注入
---

## 一句话结论

WordPress 插件 Real-Time Find and Replace 3.9 的后台设置页在处理 `$_POST['setup-update']` 时直接 `update_option('far_plugin_settings', $_POST)`，整个过程没有 `check_admin_referer()`/nonce 校验；攻击者构造自动提交表单诱导已登录管理员访问，即可把“查找 `<head>` / 替换为恶意 `<script>`”的规则持久化进选项。插件随后在 `template_redirect` 用 `ob_start('far_ob_call')` 对所有页面输出做 `str_replace`/`preg_replace`，于是每次访问任意页面都会把脚本注入到 `<head>` 位置——形成全站、持久的存储型 XSS，可用于挂马、窃取会话或借管理员会话接管站点。

## 原理

- **无 nonce 的设置写入**：`far_options_page()` 在 `isset($_POST['setup-update'])` 时只做 `stripslashes_deep($_POST)` 与空值清理，然后把整个 `$_POST` 交给 `update_option('far_plugin_settings', $_POST)`；没有 `wp_verify_nonce()`/`check_admin_referer()`，也没有对 `farfind`/`farreplace` 内容做过滤，攻击者可控的键值对原样入库。
- **规则的持久存储**：`far_plugin_settings` 是 WordPress option（存于 options 表），设置一次后长期生效，不是单次请求的反射数据——这正是“存储型”的来源。
- **全站输出替换的执行点**：插件把 `far_template_redirect` 挂到 `template_redirect` 钩子，在模板渲染前 `ob_start('far_ob_call')` 打开输出缓冲；`far_ob_call($buffer)` 读取 `get_option('far_plugin_settings')`，对整页 HTML（`$buffer`）按每条 `farfind` 做 `preg_replace`（勾选正则时）或 `str_replace` 替换为 `farreplace`，最后返回修改后的页面。因此替换作用于**所有**前台页面的最终输出。
- **注入位置与效果**：把 `farfind[]` 设为 `<head>`、`farreplace[]` 设为 `<script>alert('kumamon')</script>`，保存后所有页面响应头部的 `<head>` 被替换为脚本标签，任意访客（含管理员）打开页面即执行 JS；原文在本地 WordPress 5.2.5 + 插件 3.9 环境验证了首页弹窗与页面源码中的 `<script>`。
- **CSRF 为何成立**：请求仅依赖管理员的登录 Cookie（`wordpress_logged_in_*`）与固定 URL `/wp-admin/tools.php?page=real-time-find-and-replace`，无任何一次性令牌；第三方页面可以用隐藏表单自动提交同样的 `setup-update`、`farfind[]`、`farreplace[]` 字段，管理员浏览器带上 Cookie 即完成“授权”写入。
- **为什么比普通反射 XSS 严重**：规则入库后对所有页面、所有访客长期生效，且注入点位于 `<head>`（可替换为远程 JS、键盘记录、挖矿或伪造登录框）；仅删除选项或卸载插件才能清除。

## 触发条件

- WordPress 安装并启用 Real-Time Find and Replace 3.9（原文版本）。
- 受害者具备使用该工具页的权限（管理员/`activate_plugins` 角色）且已登录。
- 管理员访问攻击者控制的页面，浏览器随跨站 POST 携带登录 Cookie（2020 年前后环境；现代浏览器 SameSite=Lax 默认会拦截跨站 POST 携带 Cookie，需站点 Cookie 为 SameSite=None 或使用旧浏览器）。
- 目标前台页面未部署阻止内联脚本的强 CSP。

## 利用步骤

1. 以管理员身份在本地/测试环境打开 `/wp-admin/tools.php?page=real-time-find-and-replace`，添加一条替换并抓包，确认参数名：`setup-update`、`farfind[]`、`farreplace[]`，且请求中无 `_wpnonce` 等令牌。
2. 构造 CSRF 页面：隐藏表单 `action` 指向目标工具页，字段设为 `setup-update=1`、`farfind[]=<head>`、`farreplace[]=<script>alert('kumamon')</script>`（数组字段按 `farfind[]` 命名），页面加载后自动提交。
3. 诱导已登录管理员访问该页面；管理员浏览器带 Cookie 向目标提交 POST，插件把规则写入 `far_plugin_settings`。
4. 之后任何访客访问站点任意页面，`far_ob_call` 把 `<head>` 替换为恶意脚本，JS 在站点源下执行；把 alert 换成窃取 Cookie、创建管理员（`admin-ajax.php`/`user-new.php`）或写入后门插件的载荷即可进一步接管。
5. 若需要长期驻留，可把替换目标设为更隐蔽的字符串（如页面尾部 `<footer>`）或使用正则同时匹配多页面。

## PoC

```html
<form action="http://target/wp-admin/tools.php?page=real-time-find-and-replace" method="POST">
  <input type="hidden" name="setup-update" value="1">
  <input type="hidden" name="farfind[]" value="<head>">
  <input type="hidden" name="farreplace[]" value="<script>alert('kumamon')</script>">
</form>
<script>document.forms[0].submit();</script>
```

保存后首页响应源码（原文截图）：

```html
<!DOCTYPE html>
<html lang="zh-CN" class="no-js">
<head><script>alert('kumamon')</script>
  <meta charset="UTF-8">
  ...
```

原文环境中管理员打开首页即弹出 `kumamon`，页面源码的 `<head>` 被替换为脚本标签。

## 变体与关联

- 变体：替换规则可用正则（`farregex[]` 勾选）实现更隐蔽的注入，如匹配 `</title>` 或页脚注释位置，避开简单源码审查。
- 变体：不只注入 XSS——该功能允许替换任意字符串，也可用于篡改页面内容、删除安全提示或注入钓鱼表单（站点内容完整性攻击）。
- 关联：[[web-generic-csrf-wordpress-siteorigin-live-editor-panels-data-csrf-xss]]（同为 WordPress 插件缺 nonce 的 CSRF→XSS，但那条是非持久请求渲染；本卡把规则入库，形成全站存储型）；[[web-generic-csrf-ninja-forms-import-form-stored-xss]]（CSRF 覆盖表单数据导致存储型 XSS）；[[web-generic-xss-zrlog-admin-otherwebsiteinfo-stored-config]]（后台设置存储型 XSS，但无 CSRF）。
- 边界：现代浏览器默认 SameSite=Lax 会阻止跨站 POST 携带 WordPress 登录 Cookie，需结合站点 Cookie 配置/旧浏览器评估；插件停用或删除 `far_plugin_settings` 选项即失效；CSP 禁止内联脚本时需外链脚本/绕过 CSP。

## 检测与防御

- 检测：options 表中 `far_plugin_settings` 出现含 `<script`、`onerror`、`javascript:` 等内容的替换规则；后台日志中出现对 `/wp-admin/tools.php?page=real-time-find-and-replace` 的 POST 且 `farreplace` 含 HTML 标签、Referer 为站外；前台页面源码出现异常脚本/被替换的 `<head>`。
- 防御：升级/停用存在问题的插件版本；给设置表单加 `wp_nonce_field()` 并在处理函数中 `check_admin_referer()`；对 `farfind`/`farreplace` 做内容白名单与 HTML 过滤（至少禁止 `<script>`/事件属性）；部署 CSP 限制内联脚本；管理员 Cookie 设置 SameSite=Strict/Lax 并避免在登录态访问不可信页面；对 options 关键项做变更审计。
