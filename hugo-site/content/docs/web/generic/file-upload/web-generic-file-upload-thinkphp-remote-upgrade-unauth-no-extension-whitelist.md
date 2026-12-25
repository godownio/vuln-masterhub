---
id: web-generic-file-upload-thinkphp-remote-upgrade-unauth-no-extension-whitelist
title: ThinkPHP 平台 remote-upgrade 路由组 upload 未授权任意文件上传：无扩展名白名单，md5 重命名后落 Web 目录
type: scenario
domain: web
path: web/generic/file-upload
technique: thinkphp-remote-upgrade-unauth-upload-no-extension-whitelist
tags:
- php
- thinkphp
- file-upload
- unauth
- arbitrary-file-write
- webshell
- code-audit
- cms
severity: high
confidence: high
cve: []
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1080
  verified_at: '2026-12-12T15:42:11+08:00'
  notes: 已对照原文17张图核对；upload无鉴权、仅取最后点后后缀小写、md5重命名、响应link均与截图一致；原文仅上传内容123未实证PHP执行，卡片已如实注明getshell取决于目录解析；delete/all跳过理由成立
url: /docs/web/generic/file-upload/web-generic-file-upload-thinkphp-remote-upgrade-unauth-no-extension-whitelist/
draft: false
kb_aliases:
- remote-upgrade upload
- /api/v2/remote-upgrade/upload
- 未授权上传 1.php
- IpwebException 上传
- md5 重命名任意文件上传
---

## 一句话结论

该 ThinkPHP 平台的 `remote-upgrade` 路由组中，`POST /api/v2/remote-upgrade/upload` 的 `upload()` 没有登录/RBAC 校验，也不做扩展名白名单——仅取原始文件名最后一个 `.` 后的部分小写作为后缀，用文件内容 md5 重命名后 `move` 到配置的 `default.remote_upgrade_file_path`（响应 link 为 `/uploads/remote_upgrade/<md5>.<ext>`）；直接提交 `filename=1.php` 即可未授权把 PHP 文件写入 Web 可访问目录，若该目录允许 PHP 解析即 getshell。同路由组的 `all()` 调用了 `new RbacController()` 鉴权，说明 upload/delete 是鉴权遗漏。

## 原理

- **路由入口**：`application/route.php` 的 `remote-upgrade` 路由组（约 510 行）把 `POST upload`、`GET all`、`DELETE :id`/`DELETE /` 映射到 `v2/controller/remoteUpgrade/RemoteUpgradeController`；外层还有 `Route::group('api/v2', ...)` 前缀，因此实际接口为 `/api/v2/remote-upgrade/*`。
- **upload 处理逻辑**：`$file = request()->file('file')`；取原始文件名后 `$extensionArr = explode('.', $upload_name); $extension = strtolower($extensionArr[count($extensionArr)-1])`，只校验文件名长度 1~250；然后 `$md5_hash = md5_file($file->getPathname())`、`$save_name = $md5_hash . '.' . $extension`、`$save_path = Config::get('default.remote_upgrade_file_path')`，`$file->validate(['size' => ...])->move($save_path, $save_name)`，最后返回 `relative_path`、`name`、`size`、`md5_hash`、`id`、`link`。
- **缺失的三道防线**：没有 `in_array($extension, 白名单)`、没有 MIME/文件内容校验、没有 `RbacController` 或登录中间件检查；后缀完全由客户端文件名决定且被保留。
- **落地位置 Web 可访问**：upload 响应与 `all()` 中的 `link` 都按 `Tool::getHost() . '/uploads/remote_upgrade/' . $v->relative_path` 拼接，说明文件位于 Web 根下的 `uploads/remote_upgrade/`，HTTP 可直接访问；脚本内容按 md5 命名不影响 PHP 解析。
- **为什么上传即可利用**：服务端把"客户端可控后缀 + 文件内容"原样写入 Web 目录，等价于一个未授权的任意文件写入原语；目标为 nginx 1.12.2 + ThinkPHP（PHP-FPM），上传目录默认随站点解析 PHP，因此把一句话写到 `<md5>.php` 即可执行。本文仅上传内容为 `123` 的 `1.php` 验证了上传与访问，未实际提交 PHP 代码执行。

## 触发条件

- 目标部署该平台且 `/api/v2/remote-upgrade/upload` 可访问（无需登录，实测请求不带 Cookie/Authorization 即返回 200）。
- `default.remote_upgrade_file_path` 指向 Web 可访问目录（默认即 `/uploads/remote_upgrade/`），且该目录允许 PHP 解析。
- 若上传目录被配置为禁止脚本执行，则只能得到任意文件写入，需要另找解析点。

## 利用步骤

1. 直接发送 multipart 请求，表单字段名 `file`，文件名设为 `1.php`，内容为 PHP 代码（如 `<?php phpinfo();?>`），不需要任何会话。
2. 从响应 `result.link` 取得落地 URL（形如 `/uploads/remote_upgrade/<md5>.php`），GET 访问验证是否执行。
3. 若 `.php` 不解析，按目标配置尝试 `.phtml`、`.php5` 等可执行后缀，或结合其它包含点。
4. 如需持久化，上传文件管理/大马；同时可用同组 `all` 接口（需 JWT）或响应中的 id 枚举已上传文件。

## PoC

```http
POST /api/v2/remote-upgrade/upload HTTP/1.1
Host: target
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW

------WebKitFormBoundary7MA4YWxkTrZu0gW
Content-Disposition: form-data; name="file"; filename="1.php"
Content-Type: image/jpeg

<?php phpinfo();?>
------WebKitFormBoundary7MA4YWxkTrZu0gW--
```

```json
{
  "result": {
    "relative_path": "202cb962ac59075b964b07152d234b70.php",
    "name": "1.php",
    "size": 3,
    "md5_hash": "202cb962ac59075b964b07152d234b70",
    "id": "87",
    "link": "http://target/uploads/remote_upgrade/202cb962ac59075b964b07152d234b70.php"
  }
}
```

说明：请求字段、响应结构与 link 取自本例抓包（原文内容为 `123`，md5 随内容变化）；未在本机复跑。

## 变体与关联

- [[web-generic-file-upload-thinkphp-get-image-no-check-uploads-php]]：同为 ThinkPHP5 上传不校验扩展名并落 public/uploads 的形态，本卡是无鉴权 + 客户端后缀 + md5 命名。
- [[web-generic-file-upload-likeshop-formimage-unauth-extensionless-php-webshell]]：未授权上传接口落地 PHP webshell 的同类链。
- [[web-generic-file-upload-thinkphp5-admin-setup-editconf-no-extension-filter]]：ThinkPHP5 后台上传无后缀校验的另一入口，可对照鉴权差异。
- 同路由变体：`DELETE /api/v2/remote-upgrade/<id>` 也未鉴权，可按自增 id 删除已上传记录（本例 result 1/0 验证），但删除路径固定为 `remote_upgrade_file_path/relative_path` 且来自数据库，未证明可删除任意系统文件；`GET all` 需要 JWT（`new RbacController()`），不可未授权访问。
- 边界：上传目录禁止 PHP 或文件落盘目录不在 Web 根时，仅剩任意文件写入；服务端若开启严格 MIME/内容检测则失效。

## 检测与防御

- 检测：`/api/v2/remote-upgrade/upload` 的 multipart 文件名含 `.php`、`.phtml` 等可执行后缀；响应中出现 `/uploads/remote_upgrade/<32位hex>.<可执行后缀>`；随后对该路径的 GET 访问与异常 PHP 响应。
- 修复：upload 入口补上与 `all()` 一致的鉴权/RBAC；扩展名白名单 + MIME/内容校验；保存名完全由服务端生成（不带客户端后缀）或强制改后缀；上传目录禁止脚本执行并限制直接访问。
- 加固：`remote_upgrade_file_path` 指到 Web 根外；对上传记录做归属校验，delete 也补鉴权防止越权删除他人文件。
