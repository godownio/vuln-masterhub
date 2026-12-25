---
id: web-generic-file-upload-mybb-theme-stylesheet-import-filename-truncation-php-write
title: MyBB 后台主题样式表 XML 导入不校验文件名长度：MySQL varchar(30) 截断把 `<26字符>.php.css` 存成 `<26字符>.php` 绕过 .css 后缀检查，生成样式表文件即在 cache 目录落地 PHP shell（<= 1.8.20）
type: scenario
domain: web
path: web/generic/file-upload
technique: mybb-stylesheet-import-varchar-truncation-extension-bypass
tags:
- web
- file-upload
- extension-bypass
- truncation
- mysql
- mybb
- admin-panel
- rce
- php
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
affected_versions: MyBB <= 1.8.20（1.8.21 修复）
verification:
  verified_by: V1307
  verified_at: '2026-12-15T19:58:32+08:00'
  notes: 已对照原文与截图核对：admin/inc/functions_themes.php 的 substr(name,-4)!='.css' 检查（截图 03 line 263-265）、mybb_themestylesheets.name varchar(30) NOT NULL（截图 04 DESC）、XML 导入不校验长度、MySQL 截断 26个a+.php.css 为 26个a+.php、生成样式表在 cache 落 PHP 文件、与 [video] XSS 串成任意账号到 RCE 链均与原文一致；PoC 标注为结构示意。原文明确写 MyBB <= 1.8.20 受影响、1.8.21 修复，已 set-versions。
url: /docs/web/generic/file-upload/web-generic-file-upload-mybb-theme-stylesheet-import-filename-truncation-php-write/
draft: false
kb_aliases:
- MyBB 样式表 XML 导入 RCE
- 主题样式表文件名截断写 shell
- varchar(30) 截断绕过 .css 检查
- 管理面板样式表写文件
- 数据库列截断后缀绕过
- mybb_themestylesheets name 截断
---

## 一句话结论

MyBB 后台管理活动主题样式表时，对样式表文件名只校验以 `.css` 结尾（`admin/inc/functions_themes.php`：`if(substr($name, -4) != ".css") continue;`），但它先把文件名和内容存进 MySQL 表 `mybb_themestylesheets`（`name varchar(30)`）。通过 XML 文件导入样式表时文件名长度未被检查，传入超过 30 字符、末尾仍是 `.css` 的名字（如 26 个 a + `.php.css`，共 34 字符）：校验通过，插入数据库时 MySQL 默认把超长字符串截断到列宽 30，DB 里只剩以 `.php` 结尾的名字；再在后台让 MyBB 生成/写出该样式表文件，文件系统里就在 cache 目录写出一个 `.php` 的 shell（MyBB <= 1.8.20，1.8.21 修复；原文与 bbcode 存储型 XSS 串成任意账号到 RCE 的链）。

## 原理

- **后台功能**：MyBB ACP 中管理员管理活动主题的样式表，可在服务器上创建新的样式表文件并自行选择文件名。
- **扩展名检查很薄**：`admin/inc/functions_themes.php`（原文截图 line 263-265）遍历 `$theme['stylesheets']['stylesheet']`，`if(substr($stylesheet['attributes']['name'], -4) != ".css"){ continue; }`——只判断名字最后 4 个字符是不是 `.css`。
- **先入库、后落盘**：MyBB 不是直接把样式表写盘，而是先把它保存到数据库表 `mybb_themestylesheets`（`name` 列 `varchar(30) NOT NULL`，原文 `DESC` 截图）。
- **XML 导入缺长度校验**：通过 XML 文件导入样式表时，代码没有检查文件名长度，能插入超过 30 字符的 `name`。
- **数据库截断**：MySQL 非严格（默认）模式下对超过列长的字符串截断到列宽并继续写入。`aaaaaaaaaaaaaaaaaaaaaaaaaa.php.css`（26 个 a + `.php.css`，34 字符）以 `.css` 结尾通过检查，入库时被截成 30 字符 `aaaaaaaaaaaaaaaaaaaaaaaaaa.php`，`.css` 被截掉，DB 中名字以 `.php` 结尾。
- **落盘即 webshell**：随后管理员在面板生成/导出新导入的样式表文件，MyBB 按 DB 里的 `name` 在缓存目录写出 `*.php`，内容即攻击者提供的样式表内容（可放 PHP 代码）→ PHP shell。
- **整链（原文）**：攻击者仅需目标论坛一个账号，向管理员发送含恶意 JS 的私信（利用 bbcode `[video]` 存储型 XSS），管理员打开私信即执行 JS 以管理员会话调用上述样式表导入/生成操作完成 RCE；无需进一步用户交互。MyBB 前后台会话分离，管理员读私信时未必有活跃后台会话，可多次尝试。

## 触发条件

- MyBB <= 1.8.20（1.8.21 修复）。
- 能以管理员身份调用 ACP 的样式表导入与生成动作（直接有管理员权限，或借 XSS/CSRF 以管理员会话发请求）。
- MySQL 非严格模式（超长截断而非报错）且 `mybb_themestylesheets.name` 为 varchar(30)。
- XML 导入路径不对 `name` 做长度校验；样式表生成会把 DB 中名字直接作为落盘文件名写到 web 可访问的 cache 目录。

## 利用步骤

1. 准备恶意主题样式表 XML，`<stylesheet>` 的 `name` 设为超长且在 30 字符处恰好以 `.php` 结尾的名字（如 26 个 a + `.php.css`，总长 34，末 4 字符 `.css` 通过检查）。
2. 以管理员身份进 ACP（或借存储型 XSS 发同源请求），导入该 XML 样式表。
3. 校验阶段通过（`.css` 结尾）；数据插入 `mybb_themestylesheets` 时 MySQL 把 `name` 截断为 30 字符的 `aaaa....php`。
4. 在 ACP 触发该样式表生成/写出（主题→样式表→生成并保存），MyBB 以截断后的 `name` 在缓存目录创建 `aaaa....php`，内容为可控的样式表文本（含 PHP 代码）。
5. 访问缓存目录下该 `.php` 文件执行代码 → 接管主机/写持久 shell。

## PoC

结构示意（MyBB 主题 XML 的样式表节点，name 超长）：

```xml
<stylesheet name="aaaaaaaaaaaaaaaaaaaaaaaaaa.php.css" version="1800" lastmodified="1560000000">
  <?php system($_GET['c']); ?>
</stylesheet>
```

## 变体与关联

- 关联：[[web-generic-xss-mybb-video-bbcode-urldecode-order-attribute-injection]]（同篇文章前置：MyBB `[video]` bbcode 存储型 XSS，任意账号发私信给管理员即可在管理员会话执行 JS，用于驱动本条 ACP 操作）；
- 关联：[[web-generic-file-upload-filename-fixed-length-truncation-aspx]]（同为“校验用原串、落盘/存储被截断”导致后缀检查绕过：上传文件名固定长度截断落盘 aspx；本条是 DB 列 varchar(30) 截断再落盘）；
- 关联：[[web-generic-file-inclusion-static-server-suffix-whitelist-snprintf-truncation]]（snprintf 截断绕过后缀白名单的同类截断差异）；
- 变体：表单路径若也限制长度可看复数字节/多字节截断；XML 导入的其它字段（content/version）同样可能被截断滥用；目标不限于 .php，按服务器可执行后缀（.phtml/.php5）调整。

## 检测与防御

- 修复：升级 MyBB 1.8.21+；导入/保存样式表时校验 name 长度 ≤ 列宽且与扩展名检查一致地规范化文件名；写盘前再次校验 `basename`/扩展名为 `.css` 并拒绝含路径分隔符；MySQL 开启 STRICT_TRANS_TABLES 让超长截断报错。
- 检测：ACP 样式表 XML 导入请求的 `name` 长度 > 30 或包含 `.php`+`.css` 双后缀；cache 目录出现 `*.php` 文件、样式表名在 DB 与预期扩展名不一致；管理员短时间内导入样式表并生成文件、伴随来自私信页面的跨端点管理员请求（存储 XSS 链特征）。
- 加固：ACP 关键操作加 CSRF token/二次确认、限制样式表文件名正则（仅 `[A-Za-z0-9_-]+\.css`）；限制 cache 目录的 PHP 解析（web 服务器配置）。
