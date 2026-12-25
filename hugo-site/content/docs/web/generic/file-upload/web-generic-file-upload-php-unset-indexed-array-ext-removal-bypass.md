---
id: web-generic-file-upload-php-unset-indexed-array-ext-removal-bypass
title: PHP 上传白名单的代码层剔除失效：foreach(['php','html','htm','js'] as $vo) unset($ext_limit[$vo]) 把值当键，对索引数组删不掉任何元素 → 后台把 php 加回允许类型仍可上传 .php getshell
type: scenario
domain: web
path: web/generic/file-upload
technique: php-unset-indexed-array-by-value-ext-removal-bypass
tags:
- php
- file-upload
- unset
- indexed-array
- whitelist-bypass
- code-audit
- filter-bypass
- webshell
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1451
  verified_at: '2026-12-21T03:16:19+08:00'
  notes: '已对照原文核对：缺陷代码  =  != '''' ? parse_attr() : ''''; foreach ([''php'',''html'',''htm'',''js''] as ) { unset([]); }、var_dump 前后均为 size=6 且 5 => ''php'' 仍在（unset 按 key 不按值）、修复写法枚举 key=>value 后 unset([])（size 变 5）均与原文一致。原文全文为代码审计+本地 var_dump 实验，未给出真实站点 getshell 截图；后台追加 php 后上传 .php getshell 为原文前言明确表述。原文无版本号/无 CVE，affected_versions 留空正确；domain=web 等于 path 第一段 web/generic/file-upload；非 DoS、无『未打通』。dedup：与 web-generic-file-upload-admin-upload-type-setting-append-php 等 related 卡差异成立（其他卡是配置追加/参数覆盖，本卡为索引数组 unset 按值当键导致代码层兜底失效），并列保留。'
url: /docs/web/generic/file-upload/web-generic-file-upload-php-unset-indexed-array-ext-removal-bypass/
draft: false
kb_aliases:
- unset 索引数组 按值删除 无效
- unset($ext_limit[$vo]) 过滤失效
- PHP 索引数组 unset 上传后缀 过滤
- parse_attr 上传类型数组 unset
- 上传白名单 代码层 剔除 失效
- unset 把值当键 删不掉 php
---

## 一句话结论

PHP 应用想「无论后台怎么配，都在代码层强制把 php/html/htm/js 从允许上传类型里剔掉」，却写成 `foreach (['php','html','htm','js'] as $vo) { unset($ext_limit[$vo]); }`，而 `$ext_limit` 是 `parse_attr()` 解析出来的**索引数组**（`['gif','jpg','jpeg','bmp','png','php']`，键为 0..n）：`unset($ext_limit['php'])` 是按**键**删除，键 `'php'` 不存在，什么也没删——php 仍留在白名单里，后台把 php 加入允许类型后照常能上传 `.php` 落盘执行。

## 原理

- 缺陷代码（原文某 CMS 后台限制上传类型）：
  ```php
  $ext_limit = $ext_limit != '' ? parse_attr($ext_limit) : '';
  foreach (['php', 'html', 'htm', 'js'] as $vo) {
      unset($ext_limit[$vo]);
  }
  ```
  意图：`$ext_limit` 来自后台配置的允许上传后缀串，`parse_attr` 把它解析成数组后，无论后台有没有把 php 等加进去，都强制删掉。
- `unset($arr[$key])` 按**键**删元素，不是按值搜索。索引数组的键是 `0,1,2,…`，值是 `'gif','jpg',…,'php'`；`$ext_limit['php']` 这个键不存在，`unset` 既不报错也不删任何元素。
- 原文对照实验（var_dump 前后各一次）输出 `array (size=6) … 5 => string 'php' (length=3)`——`unset` 之后数组大小、元素完全没变，php 还在。
- 后果：这道「代码层兜底」形同虚设。登录后台把 `php` 加入允许上传类型后，上传校验读到的 `$ext_limit` 仍含 `php`，`.php` 文件通过校验落到 Web 目录 → 可被 PHP 解析执行（getshell）。
- 反过来看：只有 `$ext_limit` 是以扩展名为键的关联数组（如 `['php' => 1]`）时 `unset($ext_limit['php'])` 才会生效；索引数组必须按值找到 key 再删（原文修复：枚举 `$key => $value`，`$value === $vo` 时 `unset($ext_limit[$key])`）。

## 触发条件

- PHP 应用的后台可配置「允许上传的文件类型」（字符串存配置，`parse_attr`/`explode` 等转成**索引数组**）；
- 代码层加了「危险后缀强制剔除」的兜底，但写成 `unset($ext_limit[$vo])` 且数组是索引数组（值列表）而非扩展名为键的关联数组；
- 攻击者可改该配置（后台管理员会话、配置写接口等）或配置里本来就允许 php；
- 上传目录可被 Web 服务器按 PHP 解析。

## 利用步骤

1. 审计源码确认三点：`$ext_limit` 由 `parse_attr(...)` 得到的是索引数组；剔除循环是 `unset($ext_limit[$vo])` 用值当下标；没有任何「按 value 比对再删 key」的等价逻辑。
2. 本地用 var_dump 复现（见 PoC）：`unset($ext_limit['php'])` 后数组仍含 php，证明兜底无效。
3. 登录后台，把 `php` 加入「允许上传的文件类型」，保存。
4. 上传内容为最小 webshell 的 `x.php`：上传校验读到的 `$ext_limit` 仍含 php → 通过 → 落盘。
5. 访问该 `.php` 执行命令 / 读文件。
6. 若同时存在大小写、多后缀、内容头等其它检查，按对应变体处理；兜底若还有 `in_array` 等二次判断，注意是否也未开 strict。

## PoC

```php
// 原文对照实验：索引数组 + unset 按值当键 —— php 删不掉
$ext_limit = array('gif','jpg','jpeg','bmp','png','php');
foreach (array('php','html','htm','js') as $vo) { unset($ext_limit[$vo]); }
var_dump($ext_limit);   // 仍为 size=6，5 => 'php' 还在

// 原文修复写法：按 value 找到 key 再 unset
foreach (array('php','html','htm','js') as $vo) {
    foreach ($ext_limit as $key => $value) {
        if ($value === $vo) { unset($ext_limit[$key]); }
    }
}
// 等价：$ext_limit = array_values(array_diff($ext_limit, ['php','html','htm','js']));
```

## 变体与关联

- 关联 [[web-generic-file-upload-admin-upload-type-setting-append-php]]：同一起点——后台可编辑上传类型白名单，追加 php 即 getshell；本卡是其上多了一层「代码层强制剔除」的兜底但兜底因 unset 用法错误而失效。
- 关联 [[web-generic-file-upload-in-array-loose-upload-whitelist-bypass]]：同为「白名单校验代码写错」的绕过，那张是 `in_array` 未开 strict 的松散比较，这张是 `unset` 按值当键。
- 关联 [[code-analysis-vuln-discovery-php-upload-condition-precedence-whitelist]]：同为上传校验逻辑错误导致扩展名白名单名存实亡的代码审计模式。
- 变体：`$ext_limit` 若真的是 `['php' => ...]` 键即扩展名的关联数组，则 `unset($ext_limit['php'])` 生效、本 bug 不成立；若用 `array_search` 找到 key 后 `unset` 才对。代码写对了兜底后，还可尝试大小写（`pHp`）、多后缀（`x.php.jpg`）、`phtml/php5` 等常规上传绕过。
- 边界：`parse_attr` 若返回的是 `扩展名 => 权重` 形式则不受影响；上传落盘目录不可执行或禁用脚本解析时降级为任意文件上传。

## 检测与防御

- 防御：按 `key => value` 枚举并比对 value 后再 `unset($ext_limit[$key])`，或 `array_diff` + `array_values`；危险后缀黑名单在「保存配置时」强制剔除（写时），不要只在读时偷偷删；上传白名单最好硬编码在代码里。
- 检测：代码审计中搜索 `unset($...[$...])`（尤其是上传/权限/黑名单数组）确认数组形态与键语义；对剔除逻辑写单测（`var_dump` 确认剔除后确无 php）；后台配置变更留审计日志并对其后紧邻的文件上传告警。
