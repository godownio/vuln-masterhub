---
id: web-generic-xss-wordpress-jupiter-wysiwyg-post-meta-stored
title: WordPress 主题 WYSIWYG 页面元素把文章元数据原样拼进前端输出：作者把 post meta 设为 payload 的存储型 XSS（Jupiter）
type: scenario
domain: web
path: web/generic/xss
technique: wordpress-jupiter-wysiwyg-post-meta-stored-xss
tags:
- wordpress
- theme
- xss
- stored
- post-meta
- wysiwyg
- php
cve: []
severity: medium
confidence: low
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1438
  verified_at: '2026-12-20T19:33:53+08:00'
  notes: 已对照原文核对：主题 WYSIWYG 页面元素把 POST 元数据回显、在显示博客帖子时执行 JS 且不在管理界面显示，与原文一致；原文未给变量名/payload，post meta 存储型为基于原文字面（元数据持久化）的合理归纳，confidence low 已如实标注，未运行 PoC
url: /docs/web/generic/xss/web-generic-xss-wordpress-jupiter-wysiwyg-post-meta-stored/
draft: false
kb_aliases:
- Jupiter 主题 XSS
- WordPress post meta 存储型 XSS
- WYSIWYG 元素 XSS
- 文章元数据 XSS
- echo 字符串连接 grep
---

## 一句话结论

WordPress 主题 Jupiter 的 WYSIWYG 编辑器「页面元素」会把文章元数据（post meta）未经转义地拼进前端 HTML 输出（`echo '字符串' . $变量` 形式）；能编辑文章的用户把某条 metadata 设为 XSS payload，前台展示该文章时脚本执行——存储型 XSS，且不在管理界面中显示（更隐蔽）。

## 原理

- **审计方法**：`grep -rain "echo \(\(['][^']*[']\|[\"][^\"]*[\"]\)[ ]*.[ ]*\)*\\$"` 匹配「echo + 字符串与变量连接」的行，可找出把 POST 请求里的元数据回显出来的位置（原文称「多行输出 POST 请求的元数据的行为是可以被识别的」）。
- **源头**：文章/页面的 WYSIWYG 页面元素（编辑器）提交的 post metadata 被保存为 post meta；输出时与字符串拼接 `echo` 出来（无 `esc_html`/`esc_attr`）。
- **为什么是存储型 XSS**：payload 随 metadata 持久化在 postmeta，文章每次被查看都会输出；原文：`在显示博客帖子时执行JavaScript代码，而不会在管理界面中显示` —— 后台编辑界面不显示 payload，不易被管理员发现。
- **影响面**：能编辑文章（作者/投稿者级别）的账号即可注入，前台访客与管理员浏览文章时中招。

## 触发条件

- WordPress 安装 Jupiter 主题（含 WYSIWYG 页面元素）并实际使用该元素；
- 攻击者拥有可编辑文章/页面并设置相关 metadata 的权限（如投稿者/作者）；
- 主题输出 metadata 时无转义。

## 利用步骤

1. `grep -rain "echo \(\(['][^']*[']\|[\"][^\"]*[\"]\)[ ]*.[ ]*\)*\\$"` 找 echo + 字符串拼接的变量回显。
2. 追变量来源（POST 请求里的 metadata / post meta）。
3. 在文章编辑器中把该 metadata 设为 payload 并保存。
4. 前台访问该文章，展示时未转义输出 payload → JS 执行。

## PoC

无 PoC（原文未给出 payload、变量名与具体命中的代码行；需按目标主题源码定位）。

## 变体与关联

- 变体：其它把 post meta 直接 echo 的主题/插件同型（参见插件目录版本号 post meta 存储型 XSS 卡）。
- 关联卡：[[web-generic-xss-wordpress-plugin-directory-version-meta-unescaped-stored]]（post meta 未转义存储型 XSS）、[[web-generic-xss-wordpress-cve-2024-4439-avatar-esc-attr-format-order]] 等 WordPress 存储型 XSS 卡。
- 边界：需要文章编辑权限；若输出转义或 metadata 过滤则不成立；原文未给具体字段/位置，confidence low。

## 检测与防御

- 检测：postmeta 中出现 `<script`、`onerror`、`onload` 等特征；前台文章响应出现异常标签/事件属性。
- 防御：输出到 HTML 一律 `esc_html`/`esc_attr`；升级主题；限制低权限角色写元数据；内容安全扫描。
