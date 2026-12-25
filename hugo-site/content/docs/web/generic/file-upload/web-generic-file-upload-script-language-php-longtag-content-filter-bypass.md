---
id: web-generic-file-upload-script-language-php-longtag-content-filter-bypass
title: 上传内容检测只拦 <?php 时用 <script language="php"> 长标签绕过：PHP5 下上传 .php 直接解析执行
type: scenario
domain: web
path: web/generic/file-upload
technique: upload-content-filter-script-language-longtag-bypass
tags:
- php
- file-upload
- waf-bypass
- webshell
- content-filter
- script-tag
- php5
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1032
  verified_at: '2026-12-10T07:50:51+08:00'
  notes: 已对照原文与图21/24/26/32核对：常规 <?php 载荷上传被内容检测拦下并提示 图片文件不能包含PHP代码（图21）；改用 <script language=php> echo date(Y-m-d h:m:s); </script>（图24/32，filename cs.php、Content-Type image/png）后提示 文件上传成功（图26），落地 .php 由 Web 直接解析（图34 输出 2025-03-30 07:03:31）。卡片对 PHP5 长标签版本边界（PHP7 移除）说明正确，触发条件与步骤与原文一致。dedup 将 web-php-file-inclusion-upload-jpg-script-tag-lfi 列为 likely_duplicate（0.9332），核对 dedup_review 成立：该卡为 .php.jpg + admin.php?file= LFI 包含执行，本卡为 filename 直改 .php、Web 服务器直接解析、无 LFI 依赖，PoC 与触发条件不同，force 保留合理。原文未标版本，affected_versions 未设置正确。未验证点：未实测上传。无 sources/source_url。
url: /docs/web/generic/file-upload/web-generic-file-upload-script-language-php-longtag-content-filter-bypass/
draft: false
kb_aliases:
- script language=php 长标签
- PHP 长标签绕过上传检测
- 图片文件不能包含PHP代码绕过
- 上传内容黑名单绕过
- PHP5 script 标签 webshell
---

## 一句话结论

后台图片上传点只对文件内容做字符串黑名单（命中 `<?php` 即报"图片文件不能包含PHP代码"），但服务端并不强制图片后缀、抓包把 filename 改成 `.php` 即可落地；把代码改用 PHP 5 支持的长标签 `<script language="php"> ... </script>` 提交，检测放行，访问落地文件由 PHP 解析执行，直接获得 WebShell。

## 原理

- PHP 解析器历史上接受多种"开标签"：常规 `<?php`、短标签 `<?` / `<?=`、以及 `script` 长标签 `<script language="php"> ... </script>`（另有 `<% %>` 的 ASP 风格标签）。它们对解释器等价，都是合法 PHP 代码入口。
- 内容检测是字面字符串黑名单：规则只匹配 `<?php`（以及可能的关键字），不含该子串的 `<script language="php">` 完全绕过匹配；但 PHP 解析器看到长标签仍会执行其中的代码。
- 版本边界：`<script language="php">` 从 PHP 7.0 起被移除，只在 PHP 5.x（含 5.6）可用；因此该手法成立本身就说明目标是 PHP 5 系（原文未标版本，由长标签载荷执行成功反推）。
- 后缀层面：上传点前端/后端只校验图片类型（Content-Type/image），但保存时沿用请求中的 filename；抓包把 `time.php` / `cs.php` 作为文件名提交，后端按原名保存，未被"必须图片后缀"拦截。第一次用常规标签被内容规则拦下，说明真正起作用的只有内容黑名单。
- 为什么用 `image/*` 类型和 GIF89a 前缀：绕过只看 Content-Type 的类型判断；但内容检测看到的是整个文件体，`GIF89a` 前缀并不能让 `<?php` 逃过字符串匹配，所以必须换标签格式。

## 触发条件

- 存在后台/任意文件上传点，上传目录可 Web 访问并由 PHP 解析；
- 服务端内容检测是字符串/正则黑名单，只覆盖 `<?php`（不覆盖 `script language` 长标签与短标签）；
- 文件名可由请求控制或后缀校验可绕过（前端校验、Content-Type 信任、未强制图片后缀）；
- 目标为 PHP 5.x（长标签有效；PHP 7.0+ 已移除）。

## 利用步骤

1. 正常上传一张图片，Burp 抓包，把 `filename` 改为 `time.php`，内容换成常规写法 `<?php echo date('Y-m-d h:m:s'); ?>` 提交。
2. 响应报错"图片文件不能包含PHP代码"，确认存在内容黑名单且匹配的是 `<?php`。
3. 保持 `filename=cs.php`，内容换成长标签 `<script language="php"> echo date('Y-m-d h:m:s'); </script>`，Content-Type 用 `image/png`（配合图片类型校验）重新提交，上传成功。
4. 按服务器返回/推算的落地路径访问该文件，页面输出当前时间，证明代码被执行；随后可换一句话木马或 Godzilla/冰蝎载荷按同样方式上传并连接。

## PoC

```http
POST /upload.php HTTP/1.1
Content-Type: multipart/form-data; boundary=----boundary

------boundary
Content-Disposition: form-data; name="image_file"; filename="cs.php"
Content-Type: image/png

<script language="php">echo date('Y-m-d h:m:s');</script>
------boundary--
```

```text
访问: http://target/uploads/<落地名>.php
回显: 2025-03-30 07:03:31   （date() 执行成功）
```

## 变体与关联

- 同一思路的其他标签：`<?=`（PHP 5.4+ 恒可用，最常用）、`<?`（需 short_open_tag=On）、`<% %>`（需 asp_tags=On，PHP 7.0 移除）。
- 若内容规则同时覆盖所有开标签，可转向字符串拼接/注释打断/编码混淆等变形（见关联卡）。
- 与其他短标签绕过卡的区别：本卡载荷是 `script language="php"` 长标签，且仅在 PHP 5.x 有效，PHP 7+ 环境应改用其它逃逸路径。
- 上传定位与后续路径计算见本文章同批的路径预测卡。

## 检测与防御

- 防御：上传后缀白名单 + 服务端随机重命名，不信任客户端 filename 与 Content-Type；上传目录关闭 PHP 解析（`php_admin_flag engine off` / 独立静态域）；
- 内容检测不要用 `<?php` 字符串黑名单，应基于 PHP tokenizer 或直接禁止上传目录内的脚本解析；确保 PHP >= 7.0 以移除长标签与 ASP 标签；
- 检测：上传接口响应中出现"包含PHP代码"类拦截后仍出现 `.php` 落地文件、访问新落地 .php 的请求。
