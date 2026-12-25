---
id: web-generic-file-upload-ucms-admin-fileedit-arbitrary-write-php
title: UCMS 后台文件管理编辑器任意文件写入 getshell：sadmin/fileedit 的 dir/file 只查 “..”，扩展名白名单含 php
type: scenario
domain: web
path: web/generic/file-upload
technique: ucms-admin-fileedit-fopen-arbitrary-file-write-webshell
tags:
- php
- file-upload
- arbitrary-file-write
- cms
- ucms
- admin
- webshell
- post-auth
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1236
  verified_at: '2026-12-14T09:13:37+08:00'
  notes: '已对照原文与全部3张图核对：图01 后台文件管理列表与编辑入口、图02 原始请求 POST /ucms/index.php?do=sadmin_fileedit&dir=/&file=phpinfo.php&pos=69（co=<?php phpinfo();?> 与 token，响应头 X-Powered-By: PHP/7.3.4）、图03 访问 phpinfo.php 执行（PHP 7.3.4），与卡片 PoC 一致；index.php 的 do 分发、fileedit.php 的 power(''alevel'')!=3、stripos ''..'' 检查、isedit 扩展名白名单 php/css/js/htm/html/txt、fopen(...,"w")+fwrite、checktoken 均与原文代码一致。图02 响应中 cmsversion="1.4.7" 为目标环境版本，原文正文未声明受影响版本，故未设 affected_versions。dedup 仅自身 duplicate，其余后台编辑器/文件管理写文件卡均为 related/new；dup-scan 无涉及本卡 pair。未验证点：未本地复现。'
url: /docs/web/generic/file-upload/web-generic-file-upload-ucms-admin-fileedit-arbitrary-write-php/
draft: false
kb_aliases:
- UCMS 后台代码执行
- sadmin_fileedit
- UCMS 文件管理 getshell
- 后台文件编辑器任意写
- fileedit.php fopen w
- ucms 后台漏洞
---

## 一句话结论

UCMS 后台“文件管理”的编辑保存功能 `sadmin/fileedit.php` 接收 `dir` 与 `file` 两个请求参数：`dir` 直接拼进 `$_SERVER['DOCUMENT_ROOT'].dir.'/'`，`file` 只校验扩展名是否属于 `php/css/js/htm/html/txt` 白名单，两者都仅用 `stripos(...,'..')` 挡目录穿越；POST 的 `co` 内容则通过 `fopen(...,"w")+fwrite` 原样写入，因此拥有后台超级管理员权限的攻击者可以把 `<?php ...?>` 写到 Web 根下的任意 `.php` 文件名（文件不存在会自动创建），访问即代码执行。

## 原理

- **入口分发**：`index.php` 取 `?do=`，按 `_` 拆成 `$thisdo[0]/$thisdo[1]` 后 `check_admin_file()` 并 `require($thisdo[0].'/'.$thisdo[1].'.php')`；`do=sadmin_fileedit` 即加载 `sadmin/fileedit.php`。
- **权限与前置**：`fileedit.php` 要求 `power('alevel')==3`（超级管理员）且后台开启 `AdminFileedit`，保存时还要通过 `checktoken()` 校验 CSRF token——所以这是后台管理员到 RCE 的利用，而非未授权漏洞。
- **路径校验形同虚设**：`dir` 参数拼成 `$alldir = $_SERVER['DOCUMENT_ROOT'] . $_GET['dir'] . '/'`；`file` 参数作为 `$filename`。两者都只做 `stripos($value,'..')===false` 检查，不含 `..` 就放行；不需要穿越即可把文件写到 Web 根（`dir=/`），`fopen($alldir.$filename,"w")` 在文件不存在时自动创建。
- **扩展名白名单包含 php**：`isedit()` 允许 `php/css/js/htm/html/txt`，本意是编辑静态/模板文件，但 `php` 在列意味着可创建 PHP 脚本；内容 `co` 不做任何过滤，直接 `fwrite`。
- **危害**：写入 `phpinfo.php` 或一句话木马后直接访问执行；也可覆盖 `index.php`、配置文件等既有文件，造成篡改或持久化后门。根因是“后台文件编辑器把文件系统写能力暴露给 Web 请求，且路径/内容没有白名单和编码”。

## 触发条件

- 目标为使用该 `sadmin/fileedit.php` 实现的 UCMS 版本（原文未标版本号）。
- 攻击者已取得 UCMS 超级管理员会话（`alevel=3`），后台“文件管理”功能未关闭。
- Web 进程对目标目录有写权限（Web 根通常满足）；请求需带有效 CSRF token。
- Web 服务器会解析目标扩展名（`.php` 默认解析）。

## 利用步骤

1. 登录后台，进入“文件管理”，对任意文件点“编辑”，抓取保存请求。
2. 记录 `do=sadmin_fileedit`、`dir`、`file`、`pos` 与 token 参数；将 `dir` 设为 `/`（Web 根），`file` 设为 `phpinfo.php`（不存在会自动创建）。
3. 把 POST 的 `co` 改为 PHP 代码（如 `<?php phpinfo();?>`），连同 token 提交。
4. 访问 `http://target/phpinfo.php` 确认执行；实战替换为一句话/加密 webshell。
5. 也可覆盖既有 `.php`/`.js`/`.htm` 文件做篡改或植入后门，注意授权范围。

## PoC

```http
POST /ucms/index.php?do=sadmin_fileedit&dir=/&file=phpinfo.php&pos=69 HTTP/1.1
Host: target
Cookie: <后台会话>
Content-Type: application/x-www-form-urlencoded

co=%3C%3Fphp%20phpinfo%28%29%3B%3F%3E&token=<csrf token>
```

```text
# 访问 http://target/phpinfo.php -> PHP Version 页面（原文实测 PHP 7.3.4）
```

## 变体与关联

- 变体：`file` 用 `subdir/x.php` 时 `dir` 负责目录部分；虽然 `..` 被挡，但 Web 根内任意目录均可写（`dir=/uploadfile` 等）。
- 变体：覆盖 `index.php` 或模板文件可做持久化/钓鱼；写入 `.js` 可用于前端投毒。
- 关联：[[web-generic-file-upload-jhsoft-uploadfileeditorsave-path-traversal-asp]]（编辑器保存接口路径穿越写 webshell）；[[web-php-rce-dedecms-filemanage-apache-request-headers-require-once-data]]（另一 CMS 文件管理功能被用于代码执行）；后台模板编辑类 RCE 见 `web-php-rce-smarty-php-tag-template-edit-rce`。
- 边界：非超级管理员、功能关闭、目录不可写、token 校验失败或 `.php` 不被解析时不可用。

## 检测与防御

- 检测：后台 `do=sadmin_fileedit` 的保存请求中 `file` 为新建 `.php`、`co` 含 `<?php`/`eval`/`system` 等特征；Web 根出现新增或近期被修改的 PHP 文件；文件管理操作日志与文件 mtime 异常。
- 防御：文件编辑器只允许编辑白名单目录与静态扩展名，明确禁止 `php`/`phtml` 等可执行后缀；保存前校验规范化路径必须落在允许目录内（`realpath` 前缀比较，而非只查 `..`）；内容按文本处理并限制长度。
- 加固：后台文件管理功能默认关闭、按需开启；管理员账号强口令+MFA；Web 目录最小写权限；部署文件完整性监控与 WAF 对后台文件写入接口的审计。
