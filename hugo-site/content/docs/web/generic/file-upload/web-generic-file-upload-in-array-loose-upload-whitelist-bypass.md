---
id: web-generic-file-upload-in-array-loose-upload-whitelist-bypass
title: 上传白名单用 in_array 未开 strict：文件名以数字开头（6php/6.php）松散等于数字 6，通过 range(1,24) 白名单后落盘
type: scenario
domain: web
path: web/generic/file-upload
technique: in-array-loose-compare-numeric-prefix-filename-upload-whitelist-bypass
tags:
- php
- file-upload
- in-array
- loose-comparison
- type-juggling
- whitelist-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:54:37+08:00'
  notes: 已对照原文与图片核对 in_array 松散比较与 range(1,24) 上传逻辑；未实际复现上传
url: /docs/web/generic/file-upload/web-generic-file-upload-in-array-loose-upload-whitelist-bypass/
draft: false
kb_aliases:
- in_array 弱类型上传
- 文件名数字前缀绕过白名单
- in_array 第三参数 true
- 6php
- 上传文件名弱比较
---

## 一句话结论

上传逻辑用 `in_array($file['name'], range(1, 24))` 校验文件名却未传第三个参数 `true` 时，PHP 7 及更早版本会把非纯数字字符串按前导数字转成数值比较：`6php`、`6.php`、`6.phtml` 都会松散等于整数 6，从而通过「只允许 1–24 号文件」的白名单，把任意内容按攻击者指定的文件名（含可执行扩展名）保存到目标目录。

## 原理

- `in_array($needle, $haystack)` 默认松散比较（`strict=false`）。当 `$needle` 是字符串、`$haystack` 是整数数组时，比较前会把字符串转为数值。
- PHP 7 及更早：字符串转数值取前导数字部分。`"6php"` → 6，`"6.php"` → 6.0，二者与数组中的 6 比较均为 true；于是文件名只要数字部分是 1–24，后缀内容随意。
- 目的地是 `move_uploaded_file($tmp_name, UPLOAD_DIR . $name)` 这类「白名单文件名直接拼接」的写法时，攻击者用 `6.php` 即可让上传后的文件带 PHP 扩展名；若服务器对 `.phar`/`.phtml` 等有解析配置，对应扩展同样可用。
- 边界：PHP 8 修改了数字与非数字字符串的比较规则（`6 == "6php"` 为 false），该绕过只在 PHP < 8 生效；白名单为字符串数组或加了 `true` 时也失效。

## 触发条件

- 存在文件上传点，文件名来自用户且直接用于保存路径。
- 白名单/黑名单使用 `in_array` 且未设置 strict 模式，且比较对象是数值数组（如 `range(1,24)`）。
- 运行在 PHP < 8（PHP 5.x/7.x 常见于此写法）。
- 上传目录可被 Web 解析（或有可执行扩展名）。

## 利用步骤

1. 构造上传请求，filename 设为 `6.php`（或 `6.phtml`、`6phar` 等，数字前缀落在白名单区间）。
2. 文件内容为任意 PHP 代码（如 `<?php phpinfo(); ?>`）。
3. 服务端 `in_array("6.php", range(1,24))` 松散比较为真，`move_uploaded_file` 把文件保存为 `./solutions/6.php`。
4. 访问落盘文件路径触发执行。

## PoC

```php
// 触发代码形态
$this->whitelist = range(1, 24);
if (in_array($this->file['name'], $this->whitelist)) {   // 缺少第三个参数 true
    move_uploaded_file($this->file['tmp_name'], './solutions/' . $this->file['name']);
}
```

```http
POST /upload.php HTTP/1.1
Content-Type: multipart/form-data; boundary=----x

------x
Content-Disposition: form-data; name="solution"; filename="6.php"
Content-Type: application/octet-stream

<?php phpinfo(); ?>
------x--
```

## 变体与关联

- 变体：数字前缀换成 `1.0.php`、`24abc.php`；如果白名单是 `array("1","2",...)` 字符串数组，则纯数字字符串比较不受影响，但混合类型数组仍可能被绕过。
- 同族：`in_array` 松散比较也常出现在权限/评分/状态校验中（见 Piwigo 评分注入、抽奖号码比较等场景），根因同为未用 `===`/strict。
- 防御侧注意：`in_array` 的第三个参数、`array_search` 的 strict 参数是这类问题的统一修复点。

## 检测与防御

- 检测：上传文件名形如 `<数字>.php`、`<数字>xxx` 且与白名单编号一致；审计代码里搜索 `in_array(` 且第三个参数缺失。
- 防御：`in_array($name, $whitelist, true)`；白名单改为固定字符串集合与扩展名白名单双重校验；保存文件名由服务端重新生成（哈希/UUID），不使用用户文件名；上传目录禁止脚本执行。
