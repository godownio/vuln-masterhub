---
id: web-php-file-inclusion-pbootcms-tag-tagstpl-parser-doublewrite
title: PbootCMS 2.07 前台 Tag 控制器 tagstpl 路径穿越：parser 单次替换 ../ 可双写还原，模板编译后 include 任意文件读取/包含
type: scenario
domain: web
path: web/php/file-inclusion
technique: pbootcms-tag-tagstpl-parser-doublewrite-include
tags:
- php
- pbootcms
- file-inclusion
- path-traversal
- doublewrite
- template-parser
- unauth
cve: []
severity: high
confidence: high
affected_versions: PbootCMS 2.07（2.08 修复：tagstpl 强制 .html 后缀）
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1184
  verified_at: '2026-12-13T19:49:25+08:00'
  notes: 已对照原文与图 01-06 核对：parser 对 theme/file 各做一次 preg_replace 剔除 ../、tagstpl 仅受 ^[\w\-\.\/]+$ 约束、compile+file_put_contents+include 链成立；图 03 POST tagstpl=..../ 八级穿越读 test.txt 回显 success、图 04 同法包含 test.php 出 phpinfo，图 05/06 为 2.08 强制 .html 与 2.07 正则对比；affected_versions 按原文 2.07 且 2.08 修复；未实际复现
url: /docs/web/php/file-inclusion/web-php-file-inclusion-pbootcms-tag-tagstpl-parser-doublewrite/
draft: false
kb_aliases:
- PbootCMS 前台文件包含
- PbootCMS tagstpl
- TagController 文件包含
- PbootCMS 2.07 任意文件读取
- parser 双写穿越
- tpl_parser_cache include
---

## 一句话结论

PbootCMS 2.07 前台 Tag 控制器的 `index()` 把请求参数 `tagstpl`（仅受 `^[\w\-\.\/]+$` 约束）拼进模板路径交给内核 `Parser::parser()`；`parser()` 只用 `preg_replace('/\.\.(\/|\\\)/', '', ...)` 单次剔除 `../`，把穿越序列写成 `..../`、`..././` 即可还原出 `../`，随后该文件被当作模板编译、写入缓存 PHP 并 `include`——匿名攻击者由此实现任意文件读取（文本原样输出）与任意文件包含（目标为 PHP 时直接执行），前台即可拿 WebShell。

## 原理

- **入口可控**：`apps/home/controller/TagController.php` 的 `index()` 中 `$tagstpl = request('tagstpl')`，正则 `/^[\w\-\.\/]+$/` 允许字母数字、下划线、连字符、点和斜杠（即允许 `..` 与 `/`），不限制后缀；随后 `parent::parser($this->htmldir . $tagstpl)`。
- **内核过滤可双写绕过**：`Parser::parser($file)` 对 `$theme` 与 `$file` 各做一次 `preg_replace('/\.\.(\/|\\\)/', '', ...)` 删除相对路径片段。单次替换只看字面量 `../`：输入 `....//`（或 `..././`）被吃掉一个 `../` 后剩下的字符重新拼成 `../`，多级穿越逐级双写即可稳定还原。
- **编译+包含的链式行为**：`parser()` 拼出 `$tpl_file` 后检查存在性；当编译缓存不存在/过期时，`Parser::compile($this->tplPath, $tpl_file)` 读取目标文件内容生成编译产物，`file_put_contents($tpl_c_file, $content)` 写缓存，然后 `include $tpl_c_file`。因此：
  - 目标是普通文本文件时，内容经模板编译（多为原样输出）回到响应 → **任意文件读取**；
  - 目标是含 `<?php ...?>` 的文件（如站点内任意 phpinfo.php 或上传的图片马）时，编译产物被 include → **任意代码执行**。
- **为什么前台可打**：Tag 控制器是前台标签页功能，无需登录；路由可直接访问 `/index.php/Tag`（或非兼容模式的 tag 入口）。
- **官方修复**：2.08 没有修内核的过滤缺陷，而是把 TagController 的正则改为 `^[\w\-]+\.html$`，强制模板只能是当前目录下的 html 文件——从入口掐断而非修复根因。

## 触发条件

- 目标为 PbootCMS 2.07（2.08 起 tagstpl 后缀受限，不再可用）。
- 前台可访问 Tag 控制器（默认路由 `/index.php/Tag`）。
- `tpl_parser_cache` 未关闭到完全不编译，或目标文件路径可触发一次编译（缓存不存在/源文件更新）。
- 站点目录外存在可读文件（读文件用）或已知路径的 PHP 文件（代码执行用）；Windows/Linux 路径按现场调整穿越级数。

## 利用步骤

1. 访问 `/index.php/Tag` 确认前台标签页可达（正常返回页面）。
2. 构造 `tagstpl`：用 `..../`（等价 `../`）逐级向上，指向目标文件；级数按模板目录深度估算，偏多也无妨（多余级数到达根后无法继续向上，调整即可）。
3. 读文件验证：POST `tagstpl=..../..../..../..../test.txt`（Windows 盘根或 Linux 根目录下预先可知的文件），响应回显文件内容即读文件成立。
4. 代码执行验证：指向站点内已知的 PHP 文件（如安装自带的 `phpinfo.php`/`test.php`），响应出现 phpinfo 等执行结果即包含成功。
5. 若无现成 PHP 文件，可先读配置/日志获取路径，或结合站内上传把含 PHP 代码的文件落到可预测路径后再包含。

## PoC

```http
POST /index.php/Tag HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

tagstpl=..../..../..../..../..../..../..../..../test.txt
```

Windows 环境等价于从 `PbootCMS/template/default/` 逐级跳回盘根，读取 `D:/test.txt`；把文件名换成已知 PHP 文件（如 `test.php`）即触发包含执行。

```http
tagstpl=..../..../..../..../..../..../..../..../test.php
```

## 变体与关联

- 变体：双写形态可换 `..././`、`..%2f` 等编码形式（取决于参数解码时机）；也可利用 `$file` 以 `/` 开头的绝对路径分支（`ROOT_PATH . $file`）尝试直接定位文件。
- 关联：[[web-generic-file-inclusion-singlepass-dotdot-replace-doublewrite-deldir]]、[[web-generic-file-inclusion-go-newreplacer-dotdot-doublewrite-bypass]]（单次替换 + 双写还原的通用手法）
- 关联：[[web-php-rce-pbootcms-require-avatar-upload-log-inclusion]]（同 CMS 的另一条包含链，需先落文件）
- 边界：2.08 起 tagstpl 强制 `^[\w\-]+\.html$` 且其他可控 parser 调用点被清理后失效；若部署关闭了模板编译缓存（如 `tpl_parser_cache` 全关），编译落盘环节可能变化，但 include 编译文件的行为仍在。

## 检测与防御

- 检测：Tag 请求的 `tagstpl` 含 `..../`、`..././`、`../` 等穿越序列；模板缓存目录出现异常 md5 命名的 PHP 文件；请求响应中出现非模板内容（系统文件内容、phpinfo）。
- 防御：修复入口参数——模板名只允许固定白名单/强制 `.html` 后缀且不含 `/`、`..`；内核层用 `realpath` 归一化并校验最终路径必须位于模板目录内（从根因修复，不要只依赖单次字符串替换）；模板缓存目录移出 Web 根；对前台模板参数做 WAF 规则与日志告警。
