---
id: web-generic-file-inclusion-download-php-suffix-strpos-case-bypass
title: 下载接口的 .php 后缀黑名单区分大小写：Windows 不敏感文件系统下 DownName=download.Php 绕过并读出 PHP 源码
type: scenario
domain: web
path: web/generic/file-inclusion
technique: download-php-suffix-case-sensitive-blacklist-bypass
tags:
- php
- file-download
- arbitrary-file-read
- source-disclosure
- blacklist-bypass
- case-sensitivity
- windows
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1386
  verified_at: '2026-12-19T12:46:04+08:00'
  notes: 已对照原文与图片01-02核对：admin/download.php 的 strpos($DownName,'.php')!==false 区分大小写黑名单、DownName=download.Php 绕过、cookie user=%;pass=% 走 LIKE 通配符认证绕过、downtemplateAction fopen/fread 以 octet-stream 输出源码均与原文一致。修正两处小错并同步staging草稿：原卡把含 .php 子串的 config.php.bak/*.php.bak 写成不受限（实际 strpos 仍会拦截），已改为不含 .php 子串的文件并注明备份名需同样大小写变体；移除与 file_exists 前置检查不符的 php://filter 建议。dedup仅自身命中，其余候选为不同 sink/绕过点（related/new）；原文未给受影响版本/CVE，未设affected_versions。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-download-php-suffix-strpos-case-bypass/
draft: false
kb_aliases:
- .php 后缀大小写绕过
- DownName=download.Php
- 禁止下载PHP格式文件 绕过
- 任意文件下载后缀过滤绕过
- strpos .php 大小写敏感
- download.Php 源码泄露
---

## 一句话结论

下载接口若用区分大小写的判断拦截 PHP 源码（如 S-CMS `admin/download.php` 的 `if(strpos($DownName,".php")!==false) die("禁止下载PHP格式文件！");`），在 Windows 这类大小写不敏感的文件系统上，把参数改成 `download.Php`（或 `.PHP`/`.pHp`）即可通过检查，`fopen`/`fread` 仍打开同一文件，以 `application/octet-stream` 原样吐出 PHP 源码；接口认证若同时存在 LIKE 通配符等缺陷，可无口令直接读源码。

## 原理

- **过滤与文件系统语义错位**：`strpos($DownName, ".php")` 是区分大小写的字节子串匹配；`download.Php` 不含小写 `.php`，检查通过。随后代码把 `$DownName` 直接当路径交给 `fopen($file_path,"r")`、`filesize()`、`fread()`——这些调用由操作系统解析路径；Windows NTFS/FAT 大小写不敏感，`download.Php` 打开的就是 `download.php`。
- **读源码而非执行**：`downtemplateAction()` 以 `Content-type: application/octet-stream` + `Content-Disposition: attachment` 把文件字节流式 `echo` 出来，不进入 PHP 解释器；所以拿到的是 `<?php ...` 源码而不是执行结果，可直接用于后续代码审计。
- **参数是无限制路径**：`$DownName=$_GET["DownName"]; $file_path=$file_name;` 没有任何目录白名单、`realpath` 前缀校验或扩展名白名单；黑名单只拦 `.php` 一个精确小写写法，其它不含 `.php` 子串的文件（`.inc`、`.ini`、日志等）本就不受限制，路径穿越（`../`）同样缺少约束。
- **认证绕过作为前置（本例）**：该接口先查 `select * from SL_admin where A_login like '<cookie user>' and A_pwd like '<cookie pass>'`；`filter_keyword()` 挡住了引号注入，但未转义 LIKE 元字符 `%`/`_`。把 cookie 设为 `user=%;pass=%` 时条件变成 `LIKE '%' AND LIKE '%'`，命中任意管理员行走过校验——参数化/引号过滤不能阻止 LIKE 模式语义（该手法另有通用卡）。
- **为什么成立**：黑名单只按字符串字面量匹配一次，没有做 `strtolower()` 归一化，也没有意识到同一文件在大小写不敏感文件系统上有多个等价路径名；过滤器与真正打开文件的语义不一致。

## 触发条件

- 下载/导出/附件接口对参数做后缀黑名单或 `strpos`/`substr`/`==` 比较，并且比较区分大小写、只匹配小写 `.php`。
- 目标文件系统大小写不敏感（Windows 服务器，如 Apache Win32 + PHP），或存在大小写别名（8.3 短文件名等）能解析到目标文件。
- 参数直接进入 `fopen`/`readfile` 等读取函数，无白名单或 `realpath` 前缀校验。
- 接口需要登录态时，存在可绕过或已知的凭据（本例为 cookie LIKE `%` 通配符绕过）。

## 利用步骤

1. 找到下载接口与参数名（如 `download.php?DownName=`），观察是否存在「禁止下载 PHP 格式文件」之类黑名单提示。
2. 若需认证，先构造认证绕过（本例 cookie `user=%;pass=%`；SQL 语句中的字段比较必须是 LIKE 才成立）。
3. 把目标 PHP 文件名后缀改成大小写混合形式请求：`download.Php`、`download.PHP`、`config.pHp` 等。
4. 看响应：状态 200、`Content-Type: application/octet-stream`、`Content-Disposition: attachment; filename=download.Php`，正文为 `<?php ...` 即读出源码。
5. 对读出的源码继续审计（SQL 注入、上传、包含等），并可用同样手法读同目录其它 PHP 文件。

## PoC

```http
GET /admin/download.php?DownName=download.Php HTTP/1.1
Host: target
Cookie: user=%;pass=%
```

响应关键头与正文（示意）：

```http
HTTP/1.1 200 OK
Content-Type: application/octet-stream
Content-Disposition: attachment; filename=download.Php
Accept-Ranges: bytes

<?php
require '../conn/conn2.php';
require '../conn/function.php';
...
```

## 变体与关联

- **大小写变体**：`.Php`、`.PHP`、`.pHp`、`.pHP` 均可；Linux 大小写敏感文件系统上需磁盘上确实存在该大小写写法的文件（如首字母大写的类文件），否则 `fopen` 找不到文件，可改用 `../` 读非 PHP 文件；注意 `*.php.bak` 这类仍含 `.php` 子串的备份名同样会被拦截，需同样做大小写变体（如 `*.Php.bak`）。
- **同类黑名单绕过**：只检查 `strpos($f,'../')` 等其它字符串黑名单的下载接口，可用绝对路径、编码、服务端自拼前缀等方式绕过（见 [[web-generic-file-inclusion-download-strstr-dotdot-blacklist-absolute-path-bypass]]）。
- **关联**：[[web-generic-sqli-like-wildcard-login-password-bypass]]（本例接口认证绕过：`user=%;pass=%` 使 LIKE 条件恒真）；[[web-generic-file-inclusion-download-param-source-disclosure]]（下载接口原样读文件导致源码泄露的通用形态）；[[web-generic-file-upload-uppercase-extension-blacklist-bypass]]（上传侧同一「黑名单区分大小写 + Windows 不敏感」根因）。
- **边界**：过滤前做了 `strtolower()`、用白名单扩展名、用 `realpath` 校验目录前缀，或目标为大小写敏感文件系统且文件名无大小写变体时，该绕过不成立。

## 检测与防御

- **防御**：后缀判断前统一 `strtolower()` 或改用白名单（只允许 `zip/png/pdf` 等下载）；下载按文件 ID 映射到固定路径，不接受任意路径；`realpath()` 规范化后校验前缀；PHP 源码与配置移出可下载目录；认证比较改等值（`=`/哈希比对），必须用 LIKE 时转义 `%`/`_` 并加 `ESCAPE`。
- **检测**：下载参数出现大小写混合的 `.Php`/`.PHP`、`../`、`php://` 等特征；同 IP 连续请求同一 admin 下载接口；登录 cookie 取值为单独的 `%`/`_`；Web 访问日志中下载 PHP 文件后紧跟对源码路径的探测。
- **响应**：发现后立即修补过滤与认证，轮换接口泄露的数据库/管理员凭据，并审计被下载源码暴露的其它漏洞入口。
