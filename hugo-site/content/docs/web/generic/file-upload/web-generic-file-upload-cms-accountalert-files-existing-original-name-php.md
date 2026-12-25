---
id: web-generic-file-upload-cms-accountalert-files-existing-original-name-php
title: 某 CMS 后台 accountalert.php 任意上传：仅判 $_FILES 存在，原文件名直写 common/feng_img/ 后 PHP 执行
type: scenario
domain: web
path: web/generic/file-upload
technique: cms-accountalert-files-existing-original-name-upload
tags:
- web
- php
- file-upload
- webshell
- unrestricted-upload
- source-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1002
  verified_at: '2026-11-22T02:27:32+08:00'
  notes: '复核修复：knowledge 与 staging 均已补 admin_check(action)（源码截图 05 的管理员验证）前置鉴权，标题/一句话结论/漏洞代码段/触发条件/利用步骤/边界均改为后台管理员会话才能利用；PoC 已加 Cookie: <后台管理员会话>；其余机制（仅判 $_FILES、原名直写 common/feng_img/、33.php phpinfo 5.4.45、uploadfile 白名单、x.php 过滤）仍与原文一致；未复现，PoC 未执行'
url: /docs/web/generic/file-upload/web-generic-file-upload-cms-accountalert-files-existing-original-name-php/
draft: false
kb_aliases:
- accountalert.php 上传
- feng_img 上传
- 某cms任意上传
- 无后缀校验原文件名上传
---

## 一句话结论

某未使用框架的 PHP CMS 在后台 `manage/action/accountalert.php`（`if($_FILES)` 前先执行 `admin_check('action')` 管理员校验）中只判断 `$_FILES` 是否存在，随后把 `alert_img` 的原始文件名直接拼进 `manage/common/feng_img/` 并 `move_uploaded_file` 落盘：不做扩展名/内容校验、不重命名、不返回路径；上传 `33.php`（内容 `<?php phpinfo();?>`）后访问 `/manage/common/feng_img/33.php` 即执行 PHP，原文以 phpinfo 证明可 RCE。

## 原理

- **源码定位**：CMS 未用框架；全局 `x.php` 只对 GET/POST/COOKIE 做正则过滤（WAF 式），不涉及上传。全局搜索 `$_FILES` 发现多数上传点走白名单类（`uploadfile` 类按 image/flash/media/file 扩展名数组校验），而 `accountalert.php` 是遗漏点。
- **漏洞代码**：`admin_check('action'); //管理员验证` 通过后，`if ($_FILES) { $path = dirname(dirname(__FILE__))."/common/feng_img/"; $name = $_FILES["alert_img"]["name"]; $newpath = $path.$name; move_uploaded_file($_FILES["alert_img"]["tmp_name"], $newpath); }`——只要求 multipart 中存在文件，保存文件名完全取自客户端的 `filename="..."`，目录固定为站点内 `common/feng_img/`；上传能力本身无扩展名校验，但入口在后台管理员鉴权之后。
- **为什么能执行**：落点位于 Web 根下（`/manage/common/feng_img/`），Web 服务器对 `.php` 正常解析；上传内容原样写入，`<?php phpinfo();?>` 被访问即执行。文件不重命名意味着攻击者自己掌控落地文件名，无需猜测路径（原文黑盒利用的难点正是"无源码时找到上传点并确定返回路径"）。
- **原文验证**：Burp 抓包改 `filename="33.php"`、Content-Type `application/octet-stream`、body 为 `<?php phpinfo();?>`，服务端返回"修改成功！"页面；访问 `/manage/common/feng_img/33.php` 得到 PHP 5.4.45 的 phpinfo。
- **附带线索**：作者称前台还存在 SQL 注入，`x.php` 只过滤部分语句，替换 `and`/`or`/`form` 等关键字即可绕过；原文明确"具体就不分析了"，无 PoC、未验证，本卡不作为独立场景。

## 触发条件

- 目标部署该 CMS（未具名；特征是 `manage/action/accountalert.php`、`common/feng_img/`、全局 `x.php` 过滤文件）。
- `manage/action/accountalert.php` 可从外部访问，但源码在 `if($_FILES)` 前调用 `admin_check('action')`——需要**后台管理员会话**（原文即后台操作），不是未授权上传点。
- `common/feng_img/` 目录可写且位于 Web 可访问路径、允许 PHP 解析。
- 无 WAF 对 multipart 文件名中的 `.php` 拦截。

## 利用步骤

1. 全局搜索 `$_FILES`/`move_uploaded_file`，对比白名单上传点，锁定未校验的 `manage/action/accountalert.php`，并注意其前置 `admin_check` 鉴权。
2. 取得后台管理员会话（该上传点位于 `admin_check('action')` 之后；弱口令/越权/其它漏洞取得后台权限后使用）。
3. 带管理员 Cookie 构造 multipart POST，字段名 `alert_img`，`filename="33.php"`，内容为 `<?php phpinfo();?>`（Content-Type 任意，原文用 application/octet-stream）。
4. 响应返回"修改成功"即落盘成功。
5. 访问 `/manage/common/feng_img/33.php` 验证执行；替换为命令执行/文件管理 webshell。

## PoC

```http
POST /manage/action/accountalert.php HTTP/1.1
Host: target
Cookie: <后台管理员会话>
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryRnLsW3RcESBtiyB

------WebKitFormBoundaryRnLsW3RcESBtiyB
Content-Disposition: form-data; name="alert_img"; filename="33.php"
Content-Type: application/octet-stream

<?php phpinfo();?>
------WebKitFormBoundaryRnLsW3RcESBtiyB--
```

```text
# 成功后访问（原文实测返回 PHP Version 5.4.45 的 phpinfo）
GET /manage/common/feng_img/33.php
```

## 变体与关联

- 与 [[web-generic-file-upload-extension-zero-check]]（扩展名零校验上传通用模式）同属一类，本卡是该模式在一个未具名 PHP CMS 上的具体源码位置与 PoC。
- 同类产品级案例：[[web-generic-file-upload-car-rental-save-car-unauth-upload-php]]（时间戳_原文件名直落 cars_img）、[[web-generic-file-upload-dongsheng-logistics-extension-no-check]]（.NET 只取客户端扩展名）。
- 变体：若目标禁止 `common/feng_img/` 解析 PHP，可改传 `.htaccess`（Apache）覆盖解析或利用文件覆盖写配置；无回显时按固定目录 + 原名直接构造 URL。
- 边界：CMS 未具名、原文未给版本；上传点要求后台管理员会话（`admin_check`），只有先拿到后台权限才能利用，不能当作未授权上传。

## 检测与防御

- 检测：对 `accountalert.php` 的 multipart 请求且 `filename` 含 `.php`；`common/feng_img/` 目录出现脚本扩展名新文件；上传后紧跟对同目录脚本的 GET。
- 防御：上传扩展名白名单 + 服务端随机重命名；上传目录关闭脚本解析（Apache RemoveHandler / Nginx location 禁执行）并与 Web 根分离；上传接口加鉴权；`x.php` 式关键字过滤不能替代参数化与上传校验。
