---
id: web-generic-file-inclusion-download-handler-path-readfile-traversal
title: download_handler.php 的 path 参数直接进 readfile()：str_replace 逗号→斜杠后目录遍历读 /etc/passwd、/var/log/*、/etc/php.ini、/proc/net/tcp 等任意文件
type: scenario
domain: web
path: web/generic/file-inclusion
technique: download-handler-path-readfile-traversal
tags:
- php
- file-inclusion
- lfi
- path-traversal
- readfile
- download-handler
- arbitrary-file-read
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1353
  verified_at: '2026-12-17T10:00:01+08:00'
  notes: 已对照原文全文与img/01-16逐图核对：download_handler.php 源码（$file_path=$_GET['path']、含逗号才 str_replace(',','/')、$file_name、Content-disposition/Content-Type 头、readfile、echo 回显）、path=../../../../etc/passwd 响应（Content-Length 1341）、Burp Intruder 文件列表（/var/log/lastlog、/var/log/httpd/error_log、/etc/php.ini、/proc/net/tcp 等 200）、页面 JS 的 URL 拼法（B_PDF→split('/')→encodeURIComponent）均与原文/截图一致；未设affected_versions正确（原文未给版本区间）；无CVE。已把正文一处『作者用 Burp Intruder』改为『原文用 Burp Intruder』。dedup 重跑仅命中自身+8 related（不同产品/sink），其余new；路径 web/generic/file-inclusion 合法、domain==path 首段；正文无 sources/source_url/作者名/文章ID/比赛名；wikilink 均存在。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-download-handler-path-readfile-traversal/
draft: false
kb_aliases:
- download_handler.php 任意文件读取
- download_handler.php path 目录遍历
- readfile path 参数 任意文件读取
- downloadcallback 下载接口 LFI
- 逗号替换斜杠 路径穿越
---

## 一句话结论

下载回调处理器 `download_handler.php` 把 `$_GET['path']` 直接赋给 `$file_path`，只做「含逗号则 `str_replace(',', '/')`」的格式化就 `readfile($file_path)` 把文件内容输出到响应（还 `echo $file_path; echo $file_name;`）；没有基准目录、白名单或 `realpath` 校验，`path=../../../../etc/passwd` 即可目录遍历读取服务器上 PHP 进程可读的任意文件（原文用 Burp Intruder 批量读到 `/etc/passwd`、`/var/log/lastlog`、`/var/log/httpd/error_log`、`/etc/php.ini`、`/proc/net/tcp` 等），并由读到的日志/配置继续扩大战果。

## 原理

- 漏洞源码（`download_handler.php` 响应原样回显，原文截图）：

  ```php
  <?php
    $file_path = $_GET['path'];
    if (strpos($file_path, ',') !== false) {
      $file_path = str_replace(',', '/', $file_path);
    }
    $file_name = $_GET['name'];
    header('Content-disposition: attachment; filename='.$file_name);
    header('Content-Type: application/pdfapplication/x-www-form-urlencoded');
    readfile($file_path);
    echo $file_path;
    echo $file_name;
  ?>
  ```

- `$file_path` 完全来自用户输入，唯一处理是逗号→斜杠：这是给前端准备的格式化——页面 JS 把 `localPdf[0].split('/')` 得到的数组经 `encodeURIComponent(finalDownloadLink)` 拼进 `download_handler.php?path='+encodeURIComponent(finalDownloadLink)+'&name='+nameURL`，JS 数组转字符串用逗号分隔，所以后端把逗号还原成 `/`。它不是安全过滤：`../` 可以直接穿越，逗号写法（`..,..,..,..,etc,passwd`）同样能穿越。
- `readfile()` 读文件并直接写到输出（回显），`echo $file_path` 还会回显解析后的路径；无目录限制、无后缀限制、无 realpath 前缀检查。
- `$name` 也会被拼进 `Content-disposition: attachment; filename=` 响应头（原文未继续利用）。

## 触发条件

- 能访问 `download_handler.php`（页面「Download App」/下载回调链接 `downloadcallback/download_handler.php?path=...&name=...`）。
- `path` 参数可控；PHP 进程对目标文件有读权限（原文 `/etc/passwd` 可读）。
- PHP 未启用 `open_basedir` 限制，或限制范围仍包含目标文件。

## 利用步骤

1. 从页面下载功能的 JS 里找到 URL 拼法：`download_handler.php?path=<路径>&name=<文件名>`。
2. 直接 `path=../../../../etc/passwd` 验证目录遍历；响应 `root:x:0:0:root:/root:/bin/bash` 等（200，`Content-Length: 1341`）。
3. 用 Burp Intruder 批量枚举敏感文件（原文 payload 列表含 `/var/log/lastlog`、`/var/log/httpd/error_log`、`/etc/php.ini`、`/proc/net/tcp` 等，返回 200 且长度可见）。
4. 从读到的访问日志/错误日志（含 User-Agent 等）、配置文件中继续找凭据与内网信息。
5. 同一个 handler 的 `path` 还能传 URL：`path=http://...` 变成回显型 SSRF（见关联卡）。

## PoC

```http
GET /downloadcallback/download_handler.php?path=../../../../etc/passwd HTTP/1.1
Host: <target>
```

```text
HTTP/1.1 200 OK
Content-Type: application/pdfapplication/x-www-form-urlencoded
...
root:x:0:0:root:/root:/bin/bash
bin:x:1:1:bin:/bin:/sbin/nologin
...
```

逗号等价写法：`path=..,..,..,..,etc,passwd`（服务端 `str_replace(',', '/')` 后与上同）。

## 变体与关联

- 同一 handler 的 SSRF 用法与后续云上链：[[cloud-metadata-ssrf-readfile-elasticbeanstalk-role-s3-config-mongodb]]。
- 同类下载接口任意文件读取：[[web-generic-file-inclusion-download-param-source-disclosure]]、[[web-generic-file-inclusion-download-traversal-aws-credentials]]。
- 模式：下载/预览接口只要把用户参数交给 `readfile`/`file_get_contents`/`fpassthru` 且不做 `realpath` 前缀校验即形成 LFI；无 `://` 过滤时同参数往往兼作 SSRF。

## 检测与防御

- **修复**：`path` 只接受白名单文件名（或 `basename` 后拼固定目录）；`realpath()` 后校验仍在允许目录前缀内；不要把 `$file_path`/`$file_name` 直接回显/拼响应头。
- **加固**：`open_basedir` 限定目录；关闭不需要的 `allow_url_fopen`（同时消除同参数的 SSRF）；下载目录与配置/日志分离，Web 进程降权。
- **检测**：访问日志里 `path=` 出现 `../`、`..,`、`%2e%2e`、`/etc/`、`/proc/`、`/var/log/` 的请求；短时间大量 `download_handler.php` 请求（Intruder 枚举特征）。
