---
id: web-php-write-read-realpath-unlink-delete-bypass
title: PHP 读写函数经 tsrm_realpath 规范化而 file_exists/unlink 不规范化：用 xxxxx/../test.php（Linux）、test.php:test / test.ph<（Windows）或 php://filter 让写入成功但删除失败，绕过清理逻辑让文件残留
type: scenario
domain: web
path: web/php
technique: php-write-delete-realpath-normalization-mismatch
tags:
- php
- file-operation
- unlink
- file-exists
- realpath
- path-normalization
- delete-bypass
- tsrm-realpath
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1469
  verified_at: '2026-12-21T10:38:06+08:00'
  notes: 已对照原文核对；tsrm_realpath 规范化与 file_exists/unlink 不规范化差异、原文示例代码、Linux/Windows 绕过形态与 php://filter 伪协议均与原文一致（已补记原文所列 Linux 形态 test.php/.）；原文为审计要点清单，无版本；dedup 复核无同手法卡，PhpOffice phar unlink、strip_tags 段错误驻留等仅为相关
url: /docs/web/php/web-php-write-read-realpath-unlink-delete-bypass/
draft: false
kb_aliases:
- PHP 删除绕过 路径规范化
- tsrm_realpath unlink 差异
- file_exists unlink 绕过
- xxxxx/../test.php 删除绕过
- test.php:test 绕过
- test.ph< 删除绕过
- php://filter 绕过 unlink
---

## 一句话结论

PHP 的读/写文件函数（`file_put_contents`、`file_get_contents`、`copy` 等）内部走 `php_stream_open_wrapper_ex`，会用 `tsrm_realpath` 把路径标准化成绝对路径（折叠 `../`）；而 `file_exists`、`unlink`、`rename` 等判断/删除操作不开文件流、不做这份规范化。若业务是「写入后判断存在就 unlink」的清理逻辑（临时文件、上传临时文件自动删除等），传入「写入时能被规范化、删除时无法解析」的路径，写入照样成功而 `file_exists`/`unlink` 报 No such file or directory，文件被保留下来，删除逻辑被绕过。

## 原理

- 原文示例代码：

  ```php
  <?php
  $filename = __DIR__ . '/tmp/' . $user['name'];
  $data = $user['info'];
  file_put_contents($filename, $data);
  if (file_exists($filename)) {
      unlink($filename);
  }
  ?>
  ```

- 写入侧：`file_put_contents` 等读/写操作都会调用 `php_stream_open_wrapper_ex` 打开流，过程中用 `tsrm_realpath` 把 filename 标准化成绝对路径——相对段（`../`）会被处理掉，所以即使路径里带了不存在的中间目录，写入也能成功落到规范化后的真实文件。
- 判断/删除侧：`file_exists`、`unlink`、`rename` 等不打开文件流，不做 `tsrm_realpath` 规范化，原样把路径交给系统调用；路径中含不存在的中间目录（或系统特异的非法形态）时内核解析失败，得到「No such file or directory」，删除不生效。
- 结果：本该被清理掉的文件残留（例如上传后被自动 unlink 的临时文件、以用户可控名写入的脚本文件）；`if (file_exists(...)) unlink(...)` 的清理逻辑被绕过。
- 原文给出的绕过形态：
  - Linux：`xxxxx/../test.php`（`xxxxx` 是不存在的目录）、`test.php/.`；
  - Windows：`test.php:test`、`test.ph<`（原文未展开 Windows 侧机理，属路径规范化/非法字符处理差异）；
  - 伪协议：`php://filter/resource=1.php` 可以被 `file_get_contents`、`copy` 等读取，但删除操作对其无效，同样能绕过文件删除。
- 为什么判断也失效：判断（file_exists）与删除（unlink）用的都是未规范化的同一份路径，所以 file_exists 返回 false、unlink 报 No such file or directory，代码通常继续往下走而不会中断。

## 触发条件

- 代码把用户可控的名字拼进「基目录 + 文件名」路径，先写入/读取，再对该路径做 `file_exists`/`unlink` 等判断或删除（临时文件清理、上传临时文件处理、缓存/导出文件清理等）。
- 用户可控部分能带入 `../`（且中间目录不存在）、`:`、`<` 等让「规范化后有效 / 原样无效」的字符；或可控名能写成 `php://filter/...` 伪协议。
- 文件系统与 PHP 行为符合原文所述（Linux 上 `不存在目录/../文件` 写入时被 PHP 规范化后成功；Windows 上 `:x`、`<` 等让删除失败）。

## 利用步骤

1. 找「先写文件、后按同一路径删除/判断」的逻辑（上传临时文件、缓存/导出、日志清理等）。
2. 在可控名中插入让「写入可规范化、删除不可解析」的片段：
   - Linux：`xxxxx/../<name>.php`（`xxxxx` 不存在）；
   - Windows：`test.php:test`、`test.ph<`；
   - 读/复制场景用 `php://filter/resource=1.php`（但删除仍失败）。
3. 观察：`file_put_contents` 成功；`file_exists` 返回 false 或 `unlink` 报 No such file or directory；文件留在磁盘。
4. 落 webshell 的场景：可控名写成 `.php`，删除失败即被保留，随后访问该文件。

## PoC

```php
<?php
$filename = __DIR__ . '/tmp/' . $_GET['name'];
$data = $_GET['info'];
file_put_contents($filename, $data);
if (file_exists($filename)) {
    unlink($filename);
}
```

```text
# Linux：中间目录 xxxxx 不存在，写入时被 tsrm_realpath 规范化 -> 写入成功；
# file_exists/unlink 用原路径 -> No such file or directory，文件保留
name=xxxxx/../test.php
name=test.php/.

# Windows：原文给出的形态
name=test.php:test
name=test.ph<

# 伪协议：file_get_contents / copy 可读，unlink 无效
php://filter/resource=1.php
```

## 变体与关联

- 相关卡：[[web-php-var-overwrite-files-tmpname-unlink-arbitrary-delete]]（变量覆盖 `$_FILES` tmp_name 删任意文件，方向相反）；[[web-php-var-overwrite-extract-get-file-get-contents-empty-loose-compare]]（`php://filter` 读文件）。
- 与「路径穿越删除」类卡（如 [[web-php-cmseasy-image-deleteimg-dir-traversal-file-delete]] 等）区别：那些是利用未过滤的 `../` 删除任意文件；本卡是利用删除函数不做路径规范化，让删除失败、文件残留。
- 同类「路径处理差异」思路：删除用相对路径而写入用绝对路径、symlink、大小写/尾点等 Windows 文件名差异。

## 检测与防御

- 检测：文件名参数含 `xxxxx/../`、`:x`、`<`、`php://` 等；日志里 `file_exists` 为 false 但文件实际存在、`unlink` 报 No such file or directory；目录中出现本应被清理的文件。
- 防御：对用户可控文件名做 basename 白名单，拒绝 `..` 与非法字符；判断/删除前先 `realpath` 规范化并校验前缀，用同一份规范化路径做 file_exists 与 unlink；临时文件名用服务端随机名而非用户输入；检查 unlink 返回值并告警。
