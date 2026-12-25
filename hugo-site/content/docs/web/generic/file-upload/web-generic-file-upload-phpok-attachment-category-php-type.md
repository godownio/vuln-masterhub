---
id: web-generic-file-upload-phpok-attachment-category-php-type
title: PHPOK 4.8.338 后台附件分类自定义「支持的附件类型」为 php：内容缩略图上传 PHP 文件落 res/ 目录直接执行
type: scenario
domain: web
path: web/generic/file-upload
technique: phpok-attachment-category-allowed-type-php-upload
tags:
- web
- file-upload
- php
- cms
- phpok
- attachment-type
- whitelist
- webshell
affected_versions: 4.8.338
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1268
  verified_at: '2026-12-14T19:38:23+08:00'
  notes: 已对照原文全文与全部图片核对：后台附件分类「支持的附件类型」填 php、存储目录 res/、不创建子文件夹，资讯中心缩略图上传后预览回显 res/7bf3e9d8ada51226.php 并访问执行，与原文图34-39一致；affected_versions 4.8.338 为原文明确标注。原文无独立 exp，PoC 为后台页面操作序列；利用前提为已取得管理员后台会话。
url: /docs/web/generic/file-upload/web-generic-file-upload-phpok-attachment-category-php-type/
draft: false
kb_aliases:
- PHPOK 任意文件上传
- PHPOK 4.8.338
- 附件分类管理
- 支持的附件类型 php
- res 目录 webshell
- 后台白名单配置放行 php
---

## 一句话结论

PHPOK 4.8.338 的后台「附件分类管理」允许管理员创建附件分类并自定义「支持的附件类型」，把类型填成 `php` 后，内容管理→资讯中心上传缩略图时按该分类放行 PHP 文件，文件以随机名落到 Web 根下的 `res/` 目录，访问即执行——后台的上传类型配置是数据而非代码，改配置等价于获得任意脚本上传能力。

## 原理

- **上传白名单来自后台配置**：附件分类把「支持的附件类型」作为分类数据保存（原文在后台表单中直接填入 `php`），上传接口按该分类读取允许的扩展名列表做校验，而不是在代码里硬编码白名单。
- **配置即权限**：能进入后台并修改附件分类的人，可以把任意脚本后缀加入允许列表；此后普通上传点（内容编辑器的缩略图/附件上传）对该分类不再做内容或类型拦截，PHP 文件原样保存。
- **落盘位置可访问**：分类的「存储目录」为 `res/`，位于站点根目录下，文件名由系统随机生成（如 16 位十六进制 + `.php`），上传后预览对话框回显「存储目录 res/ + 文件名」，可直接拼出 URL。
- **解析**：文件位于 Web 可访问目录，服务器按 `.php` 后缀交给 PHP 解释器执行；原文环境为 Windows + phpStudy（PHP 5.3.29），访问 `/phpok/res/<随机名>.php` 返回 phpinfo/木马执行结果。
- **版本边界**：原文标注 4.8.338 存在该问题，高版本修复（当时最新 5.2.116），修复方向即限制危险后缀。

## 触发条件

- 目标为 PHPOK 4.8.338（或存在同类可自定义附件类型的版本）。
- 攻击者已获得管理员后台会话（弱口令、默认口令或其它漏洞）。
- 后台「附件分类管理」可创建分类并编辑「支持的附件类型」，且 `res/` 目录位于 Web 根内、允许 PHP 解析。
- 内容管理存在缩略图/附件上传点，上传时可选择该新建分类。

## 利用步骤

1. 登录后台 `/admin.php?c=login`，进入「工具 → 附件分类管理」。
2. 点击「创建资源分类」：分类名称任意，存储目录保持 `res/`，创建子文件夹方式选「不创建文件夹」，在「支持的附件类型」中填入 `php`，保存。
3. 进入「内容管理 → 资讯中心 → 行业管理」，打开「添加内容」页面。
4. 在缩略图处点击「选择图片 → 上传附件」，选择新建的附件分类，上传内容为 PHP 代码（phpinfo 或一句话木马）的 `.php` 文件。
5. 上传成功后点击预览，在「附件信息」中读取存储目录 `res/` 与随机文件名。
6. 访问 `http://target/phpok/res/<随机名>.php`，确认代码执行；用一句话木马连接获取服务器权限。

## PoC

```text
# 后台操作序列（无独立 exp，按原文页面操作）
1) /admin.php?c=login 管理员登录
2) 工具 -> 附件分类管理 -> 创建资源分类
   存储目录: res/    创建子文件夹: 不创建
   支持的附件类型: php
3) 内容管理 -> 资讯中心 -> 添加内容 -> 缩略图 -> 选择图片 -> 上传附件
   选择上面的分类，上传 shell.php（内容: <?php phpinfo(); ?>）
4) 预览附件信息得到: 存储目录 res/  文件名 7bf3e9d8ada51226.php
5) GET http://target/phpok/res/7bf3e9d8ada51226.php   -> 代码执行
```

## 变体与关联

- **同模式产品实例**：[[web-generic-file-upload-admin-upload-type-setting-append-php]]（后台附件设置文本框追加 `|php`）、[[web-generic-file-upload-bosscms-ueditor-upload-extension-code-php]]（upload_extension 加入 `.php`）、[[web-generic-file-upload-eyoucms-ueditor-downfileupmd5-php3]]（附件设置允许 php3）——都是「后台可编辑扩展名白名单即任意上传」的不同产品路径。
- **无后台权限时**：退回代码层绕过（尾空格、`::$DATA`、大小写、双写、内容检测绕过等），见 [[web-generic-file-upload-save-name-pathinfo-trailing-space]]、[[web-generic-file-upload-windows-ntfs-data-stream-extension-bypass]]。
- **其它上传点**：分类建立后，除缩略图外所有引用该分类的附件上传点都可能复用同一放行配置。

## 检测与防御

- **检测**：审计后台附件分类配置的变更记录，出现 `php/jsp/asp` 等脚本后缀即告警；监控 `res/` 等上传目录新增 `.php` 文件；检查内容缩略图上传点的文件类型与实际内容是否一致。
- **防御**：上传类型白名单在代码层固定为图片/文档后缀，后台配置不得包含可执行脚本后缀；上传目录禁止脚本解析（`php_flag engine off`/RemoveHandler）；后台强制强口令与二次认证；及时升级到修复版本。
