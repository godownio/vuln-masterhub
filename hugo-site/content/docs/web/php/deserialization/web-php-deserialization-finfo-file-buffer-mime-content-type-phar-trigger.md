---
id: web-php-deserialization-finfo-file-buffer-mime-content-type-phar-trigger
title: PHAR 触发面：finfo_file / finfo_buffer / mime_content_type 经 _php_finfo_get_type 调 php_stream_open_wrapper_ex，传 phar://（或 php://filter 包裹）即触发元数据反序列化
type: scenario
domain: web
path: web/php/deserialization
technique: phar-trigger-finfo-file-buffer-mime-content-type
tags:
- php
- deserialization
- phar
- fileinfo
- finfo-file
- mime-content-type
- file-upload
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-15'
verification:
  verified_by: V1279
  verified_at: '2026-12-15T00:59:21+08:00'
  notes: 已对照原文与6张图片核对：finfo_file/finfo_buffer/mime_content_type 经 _php_finfo_get_type→php_stream_open_wrapper_ex、mime_content_type(php://filter/read=convert.base64-encode/resource=phar://./zedd.phar) 先输出 ok! 再回显 base64、include ['f'] 与 XXE ENTITY phar:// 触发均与原文/截图一致；原文未提受影响版本，未标注；未本机复跑。
url: /docs/web/php/deserialization/web-php-deserialization-finfo-file-buffer-mime-content-type-phar-trigger/
draft: false
kb_aliases:
- finfo_file 触发 phar
- mime_content_type 触发反序列化
- _php_finfo_get_type
- fileinfo phar 反序列化
- phar:// 触发点 fileinfo
---

## 一句话结论

PHP 的 fileinfo 扩展里 `finfo_file()`、`finfo_buffer()`、`mime_content_type()` 都经 `_php_finfo_get_type`（fileinfo.c）间接调用 `php_stream_open_wrapper_ex` 打开路径；在文件类型检查/上传校验等把用户可控路径交给这三个函数的地方，传入 `phar://` 路径（或 `php://filter/read=.../resource=phar://...` 包裹绕过只查 `phar://` 前缀的过滤）就会进入 phar wrapper、解析 manifest 并对 metadata 反序列化（PHP < 8.0 自动），触发 `__wakeup`/`__destruct` 等 gadget。

## 原理

- **phar 反序列化原语**：PHP 打开 `phar://` 路径时会解析 PHAR manifest，并对其中 metadata 执行 `php_var_unserialize()`（PHP < 8.0 自动），因此任何最终调用 `php_stream_open_wrapper_ex` 且路径可控的函数都是 phar 触发点。
- **fileinfo 三函数的调用链**：原文指出 `finfo_file` / `finfo_buffer` / `mime_content_type` 三个函数在 `ext/fileinfo/fileinfo.c`（原文链接 599 行）通过 `_php_finfo_get_type` 定义/实现，并在 fileinfo.c 552 行由 `_php_finfo_get_types` 间接调用 `php_stream_open_wrapper_ex`，因此三者都能用 `phar://` 触发 phar 反序列化（原文选 `finfo_file`/`mime_content_type` 作演示）。
- **实测触发**：测试页定义 `class A { public $s = ''; public function __wakeup(){ echo "ok!"; } }`，执行 `mime_content_type("php://filter/read=convert.base64-encode/resource=phar://./zedd.phar")` 时页面先输出 `ok!`（说明 `__wakeup` 被调用、phar metadata 反序列化成功），随后输出 base64 内容。
- **php://filter 包裹**：`php://filter/read=convert.base64-encode/resource=phar://./zedd.phar` 外层开头不是 `phar://`，可绕过只匹配 `phar://` 前缀的过滤，并让页面把 phar 内容以 base64 回显；`include $_GET['f']` 传入同样字符串也能触发（先 `ok!` 再 base64）。
- **常见入口**：`mime_content_type($path)` / `finfo_file($finfo, $path)` 是上传校验、附件类型判定里的常用“检查真实类型”写法；当 `$path` 可被用户影响（如直接取参数、拼接可控文件名）时即可触发。
- **版本边界**：PHP 8.0 起 phar metadata 不再自动反序列化。

## 触发条件

- 应用中用户可影响传给 `finfo_file` / `finfo_buffer` / `mime_content_type` 的路径（如 `mime_content_type($_GET['file'])`、对可控路径做类型检测）。
- PHP < 8.0（phar metadata 自动反序列化）；phar wrapper 未被禁用。
- 存在可被 phar 触发的 gadget（`__wakeup`/`__destruct` 等）。
- 能放置/上传含恶意 metadata 的 phar 文件（可用 GIF89a/图片头伪装），或 phar 已在服务器上。

## 利用步骤

1. 构造含 gadget metadata 的 phar（stub 可用 `GIF89a` 头 + `<?php __HALT_COMPILER(); ?>`，metadata 为带 `__wakeup`/`__destruct` 的对象）。
2. 把 phar 上传或写到目标服务器已知路径。
3. 找到调用 `finfo_file`/`finfo_buffer`/`mime_content_type` 且路径可控的点（文件类型检测、上传校验、mime 判定），把路径设为 `phar://<phar 路径>/x`，或 `php://filter/read=convert.base64-encode/resource=phar://...` 包裹绕前缀过滤。
4. 触发后 `php_stream_open_wrapper_ex` 打开 phar wrapper，metadata 反序列化，gadget 执行。
5. 若响应会回显读取内容（如 mime 检测回显 base64），可同时读出 phar 内容辅助判断。

## PoC

```php
<?php
class A {
    public $s = '';
    public function __wakeup() { echo "ok!"; }   // __wakeup 触发标志
}
// 带 metadata 的 phar（./zedd.phar）：
mime_content_type("php://filter/read=convert.base64-encode/resource=phar://./zedd.phar");
// 页面先输出 ok!（__wakeup 被调用），再输出 phar 的 base64 内容

// include 变体（$_GET['f']=php://filter/read=convert.base64-encode/resource=phar://./zedd.phar）
include $_GET['f'];
```

## 变体与关联

- **变体**：路径过滤 `phar://` 前缀时用 `php://filter/.../resource=phar://...`、`compress.zlib://phar://...` 包裹；同样的函数也可出现在 XXE 实体里（`SYSTEM "phar://..."` 或 `SYSTEM "php://filter/resource=phar://..."`）。
- **关联卡片**：[[web-php-deserialization-phar-sourcechain-zip-pgsql-sinks]]（php_stream_open_wrapper 通用判定法与 ZipArchive/PDO sink）、[[web-php-deserialization-phar-prefix-wrapper-bypass]]（php://filter 包裹绕前缀）、[[web-php-deserialization-xxe-entity-phar-thinkphp50-webshell]]、[[web-php-deserialization-mysql-local-infile-phar-trigger-rogue-server]]。
- **边界**：是否每个函数在所有 PHP 版本都走到 `php_stream_open_wrapper_ex` 取决于 fileinfo.c 实现与参数形式；原文以 `mime_content_type` 实测（按文件名打开流），`finfo_file` 同属按文件名；`finfo_buffer` 按 buffer 解析的路径以具体版本源码为准。

## 检测与防御

- **修复**：对传给文件函数的路径做白名单/realpath 校验并拒绝 `phar://` 等非本地 scheme；禁用 phar wrapper（`stream_wrapper_unregister('phar')`）；升级 PHP 8.0+（metadata 不再自动反序列化）。
- **审计**：grep `mime_content_type(`、`finfo_file(`、`finfo_buffer(` 调用点并追踪参数来源。
- **检测**：请求参数/日志出现 `phar://`、`php://filter`、`compress.` 等 scheme；上传目录出现含 PHAR 头（`__HALT_COMPILER`）的文件。
