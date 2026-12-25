---
id: web-php-file-inclusion-kindeditor-file-manager-json-root-traversal
title: KindEditor file_manager_json.php 目录遍历：attached 目录缺失时 realpath 为空导致从 / 浏览全盘，绕过 ../ 过滤
type: scenario
domain: web
path: web/php/file-inclusion
technique: kindeditor-file-manager-json-realpath-root-traversal
tags:
- kindeditor
- php
- path-traversal
- arbitrary-file-read
- file-manager
- web
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V903
  verified_at: '2026-11-17T12:29:53+08:00'
  notes: 已对照原文+图核对：原文引用的 file_manager_json.php 代码（$root_path=$php_path.'../attached/'；empty($_GET['path']) 时 $current_path=realpath($root_path).'/'）与 realpath 为空（false）退化为 / 的推理一致；图02 /public 下 kindeditor 目录、图03 file_manager_json.php?path=... 返回 JSON 文件列表（含约 139MB 备份 .zip）与原文『遍历找到备份源码并下载审计』一致。dedup 无同链候选（UEditor listfile/BossCMS 等为不同编辑器/不同代码；库内无其他 file_manager_json 卡）；相关编辑器遍历卡列为关联恰当。原文未标受影响版本（KindEditor 部署为实测环境），不设。PoC 未在本机复跑。
url: /docs/web/php/file-inclusion/web-php-file-inclusion-kindeditor-file-manager-json-root-traversal/
draft: false
kb_aliases:
- KindEditor 目录遍历
- file_manager_json.php 任意目录浏览
- attached 目录缺失 realpath
- KindEditor 备份源码泄露
---

## 一句话结论

KindEditor 的 `php/file_manager_json.php` 在计算根路径时使用 `realpath($root_path)`：当服务器上 `attached` 目录不存在时 `realpath` 返回 false，与 `'/'` 拼接后 `$current_path` 变成 `/`，文件浏览器从系统根目录开始列出 `/etc`、`/tmp`、`/var` 等；虽然代码过滤了 `../`，但从 `/` 起步无需上跳即可遍历全盘，可用于翻配置、下载备份源码。

## 原理

- 代码逻辑：`$php_path = dirname(__FILE__) . '/';`、`$root_path = $php_path . '../attached/';`；当请求未带 `path` 参数时执行 `$current_path = realpath($root_path) . '/';`。
- `realpath()` 对不存在的路径返回 `false`，在 PHP 中与字符串 `'/'` 拼接得到 `'/'`；于是文件管理器的"根目录"变成文件系统根，浏览接口从 `/` 开始列目录。
- 虽然代码会在 `path` 中禁止 `../` 上跳，但既然起点已是 `/`，攻击者可直接逐级进入 `/etc`、`/var`、`/tmp`、Web 目录等，过滤形同虚设。
- 接口以 JSON 返回目录内容（文件名、大小、时间、是否图片等），可据此定位备份源码 zip、配置文件、日志等敏感文件并通过 Web 路径下载。
- 常见成因：部署时只拷贝了 KindEditor 代码而没有创建 `attached` 上传目录，或该目录被清理。

## 触发条件

- 目标部署了 KindEditor 且 `php/file_manager_json.php` 可直接访问。
- 服务器上 `attached` 目录不存在（`realpath` 失败），使根路径退化为 `/`。
- 文件管理器接口未做登录校验或语言/路径白名单。
- Web 进程对目标目录有读权限（决定能浏览哪些路径）。

## 利用步骤

1. 确认 KindEditor 路径（如 `/public/kindeditor/php/file_manager_json.php`）。
2. 请求 `file_manager_json.php?path=/`（或不带 path）观察 JSON 返回的根目录内容；若出现 `etc`、`var`、`tmp` 等即确认遍历。
3. 逐级提交 `path=/etc`、`path=/var/www` 等（按接口要求 URL 编码），根据返回的文件名/大小定位备份源码、配置与日志。
4. 对位于 Web 目录内的文件直接通过 HTTP 下载；Web 目录外的文件可结合其它读取点或继续遍历寻找 Web 可访问副本。

## PoC

```http
GET /public/kindeditor/php/file_manager_json.php?path=/ HTTP/1.1
Host: target
```

响应为 JSON 数组，包含类似：

```json
{"file":"true","filesize":1290089,"is_photo":false,"filetype":"","filename":"backup.zip","datetime":"2019-09-03 02:05:12"}
```

原文用该遍历列出并下载了站点备份源码 zip，进一步审计出日志写马 getshell；PoC 未在本机复跑。

## 变体与关联

- 关联：[[web-php-file-inclusion-editor-file-get-contents-uploads-prefix-traversal]]（编辑器前缀拼接 + ../ 读取）、[[web-generic-file-inclusion-bosscms-ueditor-listfile-folder-traversal]]（UEditor listfile 目录遍历）。
- 变体：若 `attached` 存在但可控 `path` 过滤不严，仍可用编码 `..`、多重斜杠等绕过；其它 KindEditor 文件接口（上传/删除）也可能存在类似路径问题。
- 边界：`attached` 目录存在时根路径正常，遍历失效；Web 进程权限低时只能浏览有限目录。

## 检测与防御

- 检测：访问 `file_manager_json.php` 且 `path` 指向 Web 根外目录；JSON 响应中出现系统目录。
- 防御：创建并固定 `attached` 目录；对 `realpath` 结果做非空与"必须在根目录内"校验；禁用或删除 KindEditor 的 file_manager 接口；升级 KindEditor。
