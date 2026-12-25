---
title: PHP open_basedir 绕过
weight: 1
---

# PHP open_basedir 绕过

## 这层是什么

open_basedir 限制绕过、伪协议、symlink、报错 oracle 与竞态。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Apache 2.4.13+ ErrorDocument 表达式 %{file:} 读取任意文件（无视 PHP open_basedir）](web-php-open-basedir-bypass-apache-errordocument-file-read/) | verified | high | 2026-11-05 |
| [Apache mod_vhost_alias + Host 头操纵 DOCUMENT_ROOT：auto_prepend_file 的 ini_set(open_basedir) 被放宽，逃逸每用户 PHP 沙盒](web-php-open-basedir-mod-vhost-alias-host-document-root-escape/) | verified | medium | 2026-12-21 |
| [Caddy Admin API 127.0.0.1:2019 未授权配置改写：新增 file_server route 读任意文件绕过 PHP open_basedir](web-php-open-basedir-bypass-caddy-admin-api-file-server-read/) | verified | high | 2026-11-06 |
| [getimagesize() 报错侧信道读取任意文件：借助宽高/类型回显逐字节推断文件内容](web-php-getimagesize-sidechannel-file-read/) | verified | medium | 2026-11-08 |
| [PHP .user.ini 覆盖 open_basedir：FastCGI 逐目录 INI 解析把限制放宽到根目录](web-php-open-basedir-bypass-user-ini-override/) | verified | medium | 2026-11-15 |
| [PHP 8.3 curl 扩展 open_basedir 绕过：CURLOPT_PROTOCOLS_STR 设为 all 读取任意文件](web-php-open-basedir-bypass-curl-protocols-all/) | verified | high | 2026-11-05 |
| [PHP getcwd() 失败竞态绕过 open_basedir（MAXPATHLEN 溢出 + 目录重命名）](web-php-open-basedir-bypass-getcwd-race/) | verified | high | 2026-11-05 |
| [PHP open_basedir 经典绕过：命令函数、glob://、symlink、ini_set 与报错 oracle](web-php-open-basedir-bypass-classic-methods/) | verified | high | 2026-11-05 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
