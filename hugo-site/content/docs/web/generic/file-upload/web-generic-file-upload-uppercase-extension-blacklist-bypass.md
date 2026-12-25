---
id: web-generic-file-upload-uppercase-extension-blacklist-bypass
title: 头像上传黑名单后缀大小写敏感：文件名改成 x.PHP 即以 image/jpeg 通过并落盘 .PHP
type: scenario
domain: web
path: web/generic/file-upload
technique: upload-uppercase-extension-blacklist-bypass
tags:
- web
- file-upload
- php
- blacklist
- extension
- case-sensitivity
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V888
  verified_at: '2026-11-17T03:42:01+08:00'
  notes: 已对照原文与图片核对：img/13 定义全小写 deniedExt，img/21-23 check/checkExt 未归一化；img/29 抓包 filename=x.PHP、Content-Type image/jpeg，img/30 上传成功且头像路径 /yd/Upload/1626462612.PHP。已修正原稿“业务层 trim(strtolower(...)) 复查”表述：img/12、img/24 实际为 trim($info[0]['extension']) 未转小写（img/18 另一处同文案代码带 strtolower），按成功回显与 img/12/24 为准。原文仅证明上传成功，未展示 .PHP 执行，卡内已注明。
url: /docs/web/generic/file-upload/web-generic-file-upload-uppercase-extension-blacklist-bypass/
draft: false
kb_aliases:
- 大写 PHP 后缀绕过
- 后缀黑名单未转小写
- x.PHP 上传
- in_array 大小写绕过
- 头像上传 getshell
---

## 一句话结论

PHP 后台头像上传用 `in_array` 对后缀做黑名单比对但未统一大小写（原文分析 checkExt 未转小写），把文件名改成 `x.PHP`、Content-Type 保持 `image/jpeg`，即通过全部检查并保存为 `/yd/Upload/1626462612.PHP` 这类 Web 目录下的 PHP 文件。

## 原理

- 上传入口 `/yd/index.php?Member/member/Upload/...` 先实例化 `UploadFile` 类，`upload()` 内按 `getExt($file['name'])` 取后缀并调用 `check()`；`check()` 依次做文件名正则、大小、MIME、后缀、临时文件合法性检查，其中后缀检查 `checkExt($file['extension'])` 使用大小写敏感的比对（原文判断“并没有转变成小写，可以大写绕过”）。
- 上传完成后业务层又用 `in_array($ext, $deniedExt)` 对 `getUploadFileInfo()` 返回的 `extension` 复查一次；原文截图（img/12、img/24）中该行为 `$ext = trim($info[0]['extension'])`，未做 `strtolower`（另一张同文案代码截图 img/18 带 `trim(strtolower(...))`，但实际头像上传成功路径对应的检查未归一化），`$deniedExt` 仍为全小写字面量，`PHP` 匹配不上，复查放行。
- 黑名单为 `asa/asp/aspx/cdx/ascx/vbs/jsp/ashx/js/reg/cgi/html/htm/shtml/cfm/cfc/pl/bat/exe/com/dll/htaccess/cer/php5/php4/php3/php2/php/pht/phtm`，但都是小写字面量；`PHP` 不等于 `php`，`in_array` 精确匹配失效。
- Web 服务器对扩展名大小写不敏感（Apache/Apache·mod_php 下 `.PHP` 同样交给 PHP 解析），因此落盘的大写后缀文件可直接作为 webshell 执行——原文只展示到上传成功与文件路径，未演示执行。
- 根因：后缀安全判断依赖字符串精确匹配，没有先规范化（strtolower）再比较；业务层复查同样使用小写黑名单字面量，保存时（saveRule=time）又保留原始后缀，大写后缀直接落盘。

## 触发条件

- 上传功能使用黑名单（或白名单）后缀比对，且比对前未做大小写规范化。
- 保存文件名保留原始后缀，Web 服务器按文件名后缀解析脚本（大小写不敏感）。
- 攻击者能登录并访问上传点（本例为会员头像上传），能抓包改文件名。

## 利用步骤

1. 登录后进入个人资料/头像修改，正常选一张 jpg 上传并抓包。
2. 识别上传接口与文件字段：
   ```http
   POST /yd/index.php?Member/member/Upload/currentFile/MemberAvatarFile/isthumb/0/addwater/no HTTP/1.1
   Content-Type: multipart/form-data; boundary=----...
   ```
3. 把 multipart 中文件字段的 `filename` 改为 `x.PHP`，`Content-Type` 保持 `image/jpeg`，放行。
4. 上传成功，界面头像路径变为 `/yd/Upload/1626462612.PHP`，确认大写后缀未被黑名单拦截。
5. 访问该路径（或将内容替换为 PHP 代码）验证解析执行；若服务器配置按后缀大小写区分则此路不通。

## PoC

```http
POST /yd/index.php?Member/member/Upload/currentFile/MemberAvatarFile/isthumb/0/addwater/no HTTP/1.1
Host: target
Cookie: PHPSESSID=<session>
Content-Type: multipart/form-data; boundary=----22212136309891

------22212136309891
Content-Disposition: form-data; name="MemberID"

2
------22212136309891
Content-Disposition: form-data; name="MemberAvatarFile"; filename="x.PHP"
Content-Type: image/jpeg

<?php ... ?>
------22212136309891--
```

```text
上传成功，头像字段回显：/yd/Upload/1626462612.PHP
```

## 变体与关联

- 变体：黑名单用 `in_array` 且未 `strtolower` 时，`.PHP`、`.Php`、`.PHTML` 等大小写混写均可尝试；白名单同样可能因未规范化放过非预期后缀。
- 变体：Content-Type 只做简单比对（如仅检查 `image/` 前缀）时可保持 `image/jpeg` 配合脚本内容上传。
- 关联：[[web-generic-file-upload-apache-alternate-php-extension]]——黑名单漏掉 phtml/pht/php3 等可解析后缀。
- 关联：[[web-generic-file-upload-multi-suffix-php-htaccess-right-strip]]——多后缀从右剥离后仍保存 .php。
- 边界：比对前统一小写、保存名由服务端重新生成且不带原后缀、上传目录禁止脚本解析时失效。

## 检测与防御

- 后缀判断前统一 `strtolower` 并按扩展名白名单严格匹配；保存名由服务端生成，不复用客户端文件名及其大小写。
- 上传目录禁止脚本执行（`php_admin_flag engine off`、独立存储域）；解析层与校验层使用同一份规范化规则。
- 检测：上传请求中文件名后缀出现大小写混写（`.PHP`、`.Php`）、MIME 与内容不符；Web 目录出现非预期的脚本后缀文件。
