---
id: ctf-web-php-include-whitelist-question-truncation-path-normalization
title: PHP 文件包含白名单截断绕过：checkFile 用 mb_substr 截取 ? 前内容与白名单比对，include 相对路径规范化把 source.php?../.. 抵消为 flag.php
type: scenario
domain: ctf
path: ctf/web
technique: php-include-whitelist-question-truncation-path-normalization
tags:
- ctf
- web
- php
- file-inclusion
- lfi
- whitelist-bypass
- path-normalization
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T10:59:46+08:00'
  notes: 已对照原文核对；checkFile 的 mb_substr/mb_strpos 截断、urldecode 二次截断与 payload source.php?../../flag.php 与原文源码一致；猜密码页 session pwd=time() 逻辑与原文注释一致，空 pwd 通过为原帖实测；dedup 与 fileguard hash 截断卡(0.9227)差异理由成立；非组件类无版本字段。
url: /docs/ctf/web/ctf-web-php-include-whitelist-question-truncation-path-normalization/
draft: false
kb_aliases:
- PHP 文件包含白名单绕过
- checkFile 截断绕过
- source.php?../../flag.php
- mb_substr mb_strpos 白名单
- include 路径 .. 抵消
- 问号截断白名单
---

## 一句话结论

PHP 文件包含的白名单校验只把参数用 `mb_substr($page, 0, mb_strpos($page.'?', '?'))` 截到 `?` 之前再与白名单（如 source.php/aa.php）比对——提交 `file=source.php?../../flag.php` 时校验看到 `source.php` 放行；随后 `include $_REQUEST['file']` 做相对路径规范化时，`..` 按词法把前一组件 `source.php?..` 抵消掉，实际包含的是 `flag.php`。

## 原理

- **校验端**：`checkFile(&$page)` 先精确 `in_array`；失败后截 `?` 前内容再 `in_array` 白名单；再 `urldecode` 后同样截断比对一次。三次检查都只看 `?` 之前的字符串，`?` 之后的任何内容被忽略。
- **执行端**：`include $_REQUEST['file']`。字符串 `source.php?../../flag.php` 没有 scheme（不是 URL），按普通文件路径做规范化：PHP 的路径展开（virtual_file_ex/expand_filepath 一类）会把 `..` 与前一组件按**词法**抵消——组件 `source.php?..` 被紧跟的 `..` 去掉，剩下 `flag.php`，于是包含的是同目录的 flag.php。
- **为什么两层能同时成立**：`?` 在校验层是“截断符”，在执行的路径字符串里只是文件系统组件名的一部分；`source.php?..` 这个假组件恰好被后面的 `..` 吃掉。
- **urldecode 分支变体**：把 `?` 写成 `%3f`（或 `%253f`，被 urldecode 还原成 `%3f` 再到 `?`）同样能过 checkFile 的 urldecode 截断检查，include 时 `..` 抵消照旧。
- 原题后续：包含 `flag.php` 得到「猜密码」页——`session_start(); $_SESSION['pwd']=time();`，若 `isset($_POST['password'])` 且 `$_POST['pwd'] == $_SESSION['pwd']` 则输出 Flag，否则重置 `$_SESSION['pwd']=time().time()`；时间戳可按当前 `time()` 猜（或按原帖作者实测：`pwd` 传空值即可通过，推测该次请求 `$_SESSION['pwd']` 未成功初始化、松散比较 `"" == null` 为真）。

## 触发条件

- 应用有 `include $_REQUEST['file']` 一类文件包含，且白名单校验用「截断到参数分隔符前再比对」的字符串逻辑。
- 校验与包含之间未做 `realpath` 白名单/映射校验（原样把参数交给 include）。
- 白名单里的文件名（如 source.php）存在，且目标文件与它同目录（或可用 `../` 调整层级）。

## 利用步骤

1. 访问 `source.php` 看源码拿到 checkFile 逻辑与白名单（如 `["source"=>"source.php","aa"=>"aa.php"]`）；`click.php` 提示 flag 在 flag.php。
2. 构造 `?file=source.php?../../flag.php`：截断检查看到 `source.php` 在白名单 → 返回 true。
3. `include "source.php?../../flag.php"` → 路径规范化抵消掉 `source.php?..` → 包含 `flag.php`（得到猜密码页面）。
4. 按 flag.php 页面逻辑提交 `password=任意&pwd=<当前 time()>`（或按原帖经验 `pwd` 传空值）拿 flag。

## PoC

```text
GET /index.php?file=source.php?../../flag.php HTTP/1.1
Host: target

# 校验逻辑
if (!empty($_REQUEST['file']) && is_string($_REQUEST['file']) && kind::checkFile($_REQUEST['file'])) {
    include $_REQUEST['file'];
}
# checkFile 关键片段
$_page = mb_substr($page, 0, mb_strpos($page . '?', '?'));
if (in_array($_page, $whitelist)) return true;
$_page = urldecode($page);
$_page = mb_substr($_page, 0, mb_strpos($_page . '?', '?'));
if (in_array($_page, $whitelist)) return true;

# 变体（%3f / %253f 过 urldecode 分支）
GET /index.php?file=source.php%253f../../flag.php
```

## 变体与关联

- 变体：`hint.php?../../flag.php` 等白名单内任意文件名均可；目标层级不同时多补 `../`（`source.php?../../../flag.php`）；`?` 可编码为 `%3f`/`%253f`。
- 变体：另一条类同思路是把白名单文件路径与 `../` 拼接后靠 `..` 抵消（如 `source.php/../../flag.php` 形式，是否成立取决于截断点）。
- 关联：[[ctf-web-php-switch-loose-compare-numeric-prefix-require-traversal]]（同族 PHP 路径/类型比较绕过）；通用文件包含手法见 web/generic/file-inclusion 与 web/php/file-inclusion 目录。
- 边界：校验若在截断后还做 `realpath`/白名单映射，或 include 不接受含 `?` 的字符串（如先 `basename`），本绕过失效。

## 检测与防御

- 防御：不要用字符串截断式白名单；对 `include` 的对象做映射表（id → 固定文件）或 `realpath()` 后与允许目录前缀比对；拒绝参数含 `..`、`?` 及编码形式。
- 检测：请求参数含 `?`/`%3f`/`%253f` 且带 `../` 的 include 参数；日志中 `file=source.php?..` 形态的后缀。
