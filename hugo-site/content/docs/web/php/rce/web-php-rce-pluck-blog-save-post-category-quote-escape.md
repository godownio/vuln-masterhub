---
id: web-php-rce-pluck-blog-save-post-category-quote-escape
title: Pluck CMS blog_save_post 分类字段未过滤：单引号逃逸写入文章 PHP 文件导致后台代码执行
type: scenario
domain: web
path: web/php/rce
technique: pluck-blog-category-quote-escape-php-write
tags:
- pluck
- cms
- php
- rce
- backend
- quote-escape
- file-write
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1249
  verified_at: '2026-12-14T13:02:12+08:00'
  notes: 已对照原文核对：blog_save_post() 中 title/content 有 sanitize、category 未过滤， 经 save_file 写入 posts/<number>.<seoname>.php，原文明确'过滤不严导致单引号逃逸'并以截图演示；但原文正文未给出 save_file 实现与完整 payload（3 张演示图均为站外外链，抓取时未本地留存，无法逐图核对），卡片 confidence=low 且已注明 payload 语法需按目标版本源码确认，如实反映原文。第二处主题 info.php 被 get_themes() include_once 执行写 webshell，与既有卡 web-generic-file-upload-pluck-cve-2022-26965-theme-zip-info-php-rce 同链（仅触发时机略有差异），作者已 dedup merge 不建卡，核对合理。dedup：top 候选为自身，其余 DedeCMS/SeaCMS 后台写 PHP 与 Pluck 主题卡均为其他入口，保留。无 sources/source/source_url 字段，domain=web 与 path 首段一致，标题/别名/正文无比赛名。原文未标注受影响版本（4.7.x 为测试环境），affected_versions 留空。出处：先知社区《Pluck CMS后台另两处任意代码执行》。未执行任何 PoC。
url: /docs/web/php/rce/web-php-rce-pluck-blog-save-post-category-quote-escape/
draft: false
kb_aliases:
- Pluck 博客分类 RCE
- blog_save_post 单引号逃逸
- Pluck 后台代码执行
- save_file 写 PHP 文章文件
- 分类名注入 PHP
---

## 一句话结论

Pluck CMS 后台保存博客文章时，`blog_save_post()` 只对 `$title`、`$content` 做过滤，`$category` 原样进入 `$data` 并交给 `save_file()` 写成 `posts/<编号>.<seoname>.php` 文章文件；在分类名中放入单引号即可逃逸生成文件里的字符串字面量、注入 PHP 代码，访问或包含该文章文件时执行。

## 原理

- **入口与过滤**：`blog_save_post($title, $category, $content, ...)` 中 `$title = sanitize($title, true)`、`$content = sanitizePageContent($content, false)`，但 `$category` 未经过任何清洗，直接赋给 `$data['post_category']`。
- **落盘为可执行 PHP**：函数最后调用 `save_file(BLOG_POSTS_DIR.'/'.$number.'.'.$seoname.'.php', $data)`，把文章数据写进 `posts/` 目录下的 `.php` 文件（Pluck 的文章存储格式）。该文件位于 Web 可访问目录，被博客页面读取/包含。
- **单引号逃逸**：`save_file()` 把各字段拼进生成文件的字符串字面量时未对 `$category` 中的单引号做转义（原文称“过滤不严导致单引号逃逸”）；分类名中的 `'` 提前闭合字符串，后续内容作为 PHP 代码写入文件，从而在文章文件被加载时执行。
- **为什么需要后台**：保存文章属于后台功能（需管理员口令/会话），因此该漏洞是“后台 → 代码执行”的权限提升面；配合弱口令或后台入口泄露可完整利用。

## 触发条件

- 目标为存在 `blog_save_post()` 的 Pluck CMS 版本（原文测试环境为 4.7.x 系列），且后台保存文章时 `$category` 未过滤。
- 攻击者拥有后台管理权限（口令或会话）。
- 生成的文章 PHP 文件可被 Web 访问或经博客页面包含执行。
- 具体 payload 语法取决于 `save_file()` 生成文件的模板（单引号字符串的拼接格式）。

## 利用步骤

1. 登录后台，进入博客文章编辑/新建功能。
2. 在分类字段填入带单引号的注入值，使生成的 `posts/<编号>.<seoname>.php` 中字符串闭合并写入 PHP 代码（原文通过截图中演示，具体拼接格式需按目标版本 `save_file()` 实现确认）。
3. 保存文章，访问生成的 `.php` 文件（或打开对应博客页面触发包含）执行代码。

## PoC

```text
分类字段示例（具体闭合语法取决于 save_file 模板）：
x'; phpinfo(); //

生成文件：posts/<number>.<seoname>.php
访问该文件或对应博客页面即执行。
```

原文未在正文给出完整 payload 与 `save_file()` 实现（相关截图为其站外图片，抓取时未本地留存），payload 需按目标版本源码确认。

## 变体与关联

- **同类“后台设置写 PHP 文件 + 引号逃逸”**：[[web-php-taocms-config-write-safeword-quote-escape-getshell]]、[[web-php-rce-var-export-stripslashes-config-injection]]。
- **Pluck 主题/模块上传 RCE**：[[web-generic-file-upload-pluck-cve-2022-26965-theme-zip-info-php-rce]]、[[web-generic-file-upload-pluck-installmodule-zip-webshell]]（不同入口，同一 CMS）。
- **前提**：后台权限可通过弱口令、口令泄露或 CSRF 获得。

## 检测与防御

- 检测：后台文章保存请求中分类字段含单引号/PHP 标签；`posts/` 目录出现含可疑代码的 `.php` 文件。
- 防御：对所有写入 PHP 文件的字段使用 `var_export`/`addslashes` 等正确转义或统一序列化；文章数据改为非可执行格式（如 JSON/数据库）存储；`posts/` 目录禁止 PHP 解析。
