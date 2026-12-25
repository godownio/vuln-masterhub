---
id: web-php-wordpress-edit-post-meta-attached-file-arbitrary-delete
title: WordPress 作者权限任意文件删除（CVE-2018-12895）：edit_post 直接继承 $_POST 可改任意 meta，wp_delete_attachment 用受控 _wp_attached_file/thumb 拼路径后 unlink
type: scenario
domain: web
path: web/php
technique: wordpress-edit-post-meta-input-attached-file-arbitrary-delete
tags:
- wordpress
- php
- arbitrary-file-delete
- meta-injection
- postmeta
- authenticated
- code-audit
- cve-2018-12895
cve:
- CVE-2018-12895
severity: high
confidence: medium
affected_versions: WordPress 4.9.9 之前、5.0.1 之前（原文标记：该版本之前的 Meta 条目可修改为任意值）
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1244
  verified_at: '2026-12-14T11:12:30+08:00'
  notes: 已对照原文与截图核对：edit_post 的 $postarr=&_POST 与 meta_input 遍历 update_post_meta（img03）、wp_delete_attachment 的 thumb 分支 str_replace+path_join+unlink（img04）均一致；CVE-2018-12895 与原文版本标记（4.9.9/5.0.1 之前）一致，affected_versions 保留。删除 wp-config.php 后重装提权为原文方案。
url: /docs/web/php/web-php-wordpress-edit-post-meta-attached-file-arbitrary-delete/
draft: false
kb_aliases:
- CVE-2018-12895
- WordPress 任意文件删除
- _wp_attached_file 篡改
- meta_input 任意 meta 更新
- wp-config.php 删除重装
- 作者权限提权
---

# 一句话结论

WordPress 的 `edit_post()` 直接以 `$postarr = &$_POST` 继承请求，并遍历 `meta_input` 对每个键值调用 `update_post_meta()`，不校验可修改的 meta 键；拥有作者权限的登录用户可以把附件的 `_wp_attached_file` / `_wp_attachment_metadata`（其中的 `thumb`）改成任意路径，随后删除该附件时 `wp_delete_attachment()` 用这些受控值拼出文件名并 `unlink()`，从而删除服务器上任意文件（如 `wp-config.php`）。删除配置文件后站点回到「未安装」状态，攻击者可重新安装并指定自己的数据库，进而控制站点或执行任意 PHP。

# 原理

- **组件抽象与信任边界**：媒体功能可拆为清理组件（过滤文件名）→文件管理组件（移动到 `wp-content/uploads`）→Meta 组件（在 `wp_postmeta` 记录 `_wp_attached_file`、`_wp_attachment_metadata` 等）→下游组件（删除、裁剪时按 meta 取文件名）。文件名穿越在过滤组件已被拦截，但下游组件默认信任 Meta 组件写入的值。
- **任意 meta 写入**：`edit_post()` 中 `$postarr = &$_POST;` 直接引用请求数组，随后 `foreach ($postarr['meta_input'] as $field => $value) update_post_meta($post_ID, $field, $value);`。作者编辑自己的文章/附件时可提交任意 `meta_input[...]`，把 `_wp_attached_file` 改为 `../../wp-config.php`，或把 `_wp_attachment_metadata`（序列化数组）中的 `thumb` 改为穿越路径。这一步只改数据库，不动文件系统。
- **下游删除使用受控值**：`wp_delete_attachment()` 取 `$meta = wp_get_attachment_metadata($post_id)`，当 `$meta['thumb']` 非空时执行 `$thumbfile = str_replace(basename($file), $meta['thumb'], $file);`，再 `unlink(path_join($uploadpath['basedir'], $thumbfile));`——文件名完全来自可篡改的 meta，`../` 未被过滤，`path_join` 只做拼接不做归一化，unlink 时由文件系统解析穿越路径。
- **为什么能提权**：`wp-config.php` 保存数据库连接凭据；删除后 WordPress 检测不到配置即进入安装向导。攻击者重新安装时可以把数据库指向自己的远程库，写入新的管理员账号，或以管理员身份修改主题/插件代码执行任意 PHP。原站数据会丢失、管理员可察觉，因此该链更适合作为后续组合利用的一环。
- **局限**：需要作者及以上账号；目标文件需对 Web 进程可删（目录/文件权限）；删除 `wp-config.php` 属于破坏性操作。

# 触发条件

- WordPress 版本在原文标记范围内（4.9.9 之前、5.0.1 之前；原文研究环境为 4.9.6）。
- 攻击者拥有作者（Author）权限，能上传媒体并编辑自己的附件（可取得编辑 nonce）。
- Web 进程对目标文件所在目录有写/删权限（`wp-config.php` 通常由站点用户拥有）。
- 站点未额外限制低权用户的 meta 写入或附件删除能力。

# 利用步骤

1. 以作者身份上传一个媒体文件，记录附件 ID（`attachment_id`）。
2. 调用编辑文章/附件的请求（`wp-admin/post.php` 的 `action=editpost` 或等价 REST 请求），带上编辑 nonce，在 `meta_input` 中写入受控 meta：
   - `meta_input[_wp_attached_file]=../../wp-config.php`；或
   - `meta_input[_wp_attachment_metadata][thumb]=../../wp-config.php`（数组会被序列化存入 postmeta）。
3. 触发该附件的删除（媒体库删除 / `wp_delete_attachment`），`unlink` 删除穿越后的目标文件。
4. 访问站点，出现 WordPress 安装向导；用攻击者控制的数据库完成安装并创建管理员，或以管理员身份修改主题/插件代码执行 PHP。

# PoC

无完整利用代码；关键请求形态如下（nonce 从编辑页面获取）：

```http
POST /wp-admin/post.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

action=editpost&post_ID=<attachment_id>&_wpnonce=<nonce>
&meta_input[_wp_attached_file]=../../wp-config.php
```

或使用缩略图字段（对应 `wp_delete_attachment` 中 `$meta['thumb']` 分支）：

```http
POST /wp-admin/post.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

action=editpost&post_ID=<attachment_id>&_wpnonce=<nonce>
&meta_input[_wp_attachment_metadata][thumb]=../../wp-config.php
```

随后删除该附件触发 `unlink(path_join($uploadpath['basedir'], $thumbfile))`。

# 变体与关联

- 同一 meta 注入缺陷的下游利用：图像裁剪路径穿越（[[web-php-wordpress-wp-crop-image-meta-path-traversal-lfi-rce]]），把受控 `_wp_attached_file` 用于写文件而非删文件，并与 LFI 组合成 RCE。
- 变体：覆盖其他被下游拼接进文件路径的 meta（如 `_wp_attachment_metadata` 的 `thumb`、备份/导出插件读取的路径字段），可扩展为任意文件读取或覆盖。
- 关联：其他 CMS 的「后台路径拼接 unlink」类任意文件删除卡（同目录下 beescms、BlueCMS、CmsEasy 等），共同模式是「用户可控文件名 + 未归一化拼接 + unlink」。
- 边界：若站点对作者关闭媒体上传/附件编辑，或 `wp-config.php` 不可被 Web 进程删除，本链不成立。

# 检测与防御

- 防御：升级到修复版本（原文标记 4.9.9 / 5.0.1 及以后）；限制低权角色的媒体与 meta 编辑能力；对 `_wp_attached_file`、`_wp_attachment_metadata` 等关键 meta 做写入校验与白名单。
- 检测：审计 `meta_input` 中出现 `..`、绝对路径或敏感文件名的请求；监控 `wp_postmeta` 中附件路径字段的异常变更；对 `wp-config.php` 做文件完整性/存在性监控，出现安装向导页面告警。
- 加固：`wp-config.php` 移出 Web 根或设为只读；数据库账号最小权限；定期离线备份，避免删除后只能重装。
