---
id: web-php-array-gt-int-empty-array-param-gate-bypass
title: PHP 数组与整数比较恒为真：把数值参数传成空数组（?n[]=）绕过“不能太小、也不能太长”的门禁校验
type: scenario
domain: web
path: web/php
technique: php-array-gt-int-loose-compare-gate-bypass
tags:
- web
- php
- type-juggling
- loose-comparison
- array
- bypass
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1394
  verified_at: '2026-12-19T20:50:21+08:00'
  notes: 已对照原文对应 writeup 核对：首页参数提示“数值太小/输入数字太长(>2)”双门禁、9999999999999999 与 9e9 报 too long、PHP 数组恒大于整数、以参数空数组形式（[]）提交即可绕过均与原文一致（原文参数名在卡内通用化为 n）；卡内关于 strlen(array) 在 PHP 7.x 返回 NULL、PHP 8 抛 TypeError 的边界说明正确；未把题面提示语或题目名写入卡内。卡内无比赛名/题目名/队伍名/作者名/来源 URL/文章 ID/靶机 IP/flag 值；domain=web 与 path 首段一致；原文未声明受影响版本（PHP 版本仅为类型行为边界），未填 affected_versions 正确；dedup duplicate 仅自身，related 的 md5 数组比较与科学计数法门禁卡非同链。
url: /docs/web/php/web-php-array-gt-int-empty-array-param-gate-bypass/
draft: false
kb_aliases:
- PHP 数组恒大于整数
- array > int 绕过比较
- 参数传数组绕过数值校验
- x[]= 空数组绕过
- PHP 弱类型 数组 比较
---

## 一句话结论

PHP 里 `array` 与整数比较时**数组永远“更大”**（`[] > 9999999999` 为 true），并且 `strlen()`/`is_numeric()` 这类字符串函数对数组也不会返回“正常超长”的结果；当入口只是把一个查询参数当字符串做「数值要够大」+「长度不能超过 N」的弱类型校验、又没有 `is_string`/`is_array` 检查时，把参数写成数组形式（`?n[]=`，即 `$_GET['n']` 变成空数组）就能同时骗过“太小”和“太长”两个分支，进入后续逻辑。

## 原理

- **PHP 比较规则**：不同类型之间比较时 PHP 先比类型（`array` 与标量比较时 array 视为更大）：`[] > 任何 int/float/string` 恒为 `true`，`[] < 任何标量` 恒为 `false`。因此 `if ($n < 最小的数) die('too small')` 对空数组永不成立。
- **长度校验被类型混淆绕过**：原题面还限制“输入数字太长（>2）就拒绝”（试 `9999999999999999`、`9e9` 都报 too long）；PHP 7.x 及以下 `strlen($arr)` 会 `Warning: expects parameter 1 to be string, array given` 并返回 `NULL`，`NULL > 2` 为 false，于是“过长”分支也不触发。`is_numeric($arr)` 返回 false。
- **参数形态怎么来的**：`?n[]=`（或 `?n[0]=1`、POST 数组）时 PHP 自动把 `$_GET['n']` 解析为 `array` 而非 `string`；变量被原样传入校验函数即可。原文即利用“PHP 中数组恒大于整数”，把数值参数以 `xx[]=` 的空数组形态提交而通过验证。
- **为何能过**：校验代码把外部输入当可信标量用弱比较（`<`、`>`、`strlen`、`is_numeric`）而不做 `is_string`/`is_int` 强类型检查；一旦输入是数组，这些判断的语义全变。
- **边界**：PHP 8 起 `strlen(array)` 直接抛 `TypeError`（500）；纯 `if (!is_numeric($n))` 的判断仍会拦下数组（返回 false）；若代码用 `intval($n)` 数组得 0/1 也不一定过，要看具体分支。

## 触发条件

- PHP 7.x 及以下（或代码未在 PHP 8 下运行）；
- 接口接收查询/POST 参数后直接做 `$x < N` 之类的数值大小比较 / `strlen($x)` 长度比较，没有 `is_string`、`is_numeric` 严格校验；
- 参数可通过 `[]` 形式传成数组（`$_GET`/`$_POST`/`$_REQUEST` 直接取）；
- 校验通过后进入下一阶段（如进入密码输入、查询等）。

## 利用步骤

1. 观察提示：不带参数或传小数字 → “数值太小”；传长数字/科学计数法 → “长度太长(>2)”。
2. 判断限制逻辑是「值比较 + 长度比较」的弱类型门禁。
3. 把参数追加 `[]` 传成数组：`GET /?n[]=`（参数名照题面，值为空即可；也可 `?n[0]=1`）。
4. `$_GET['n']` 为 `array`：大小比较恒真、`strlen()` 为 NULL 不判长 → 两个分支都被绕过，进入下一阶段。
5. 后续同样存在弱类型的密码判断时，可继续用数组/弱比较手法（见关联卡）。

## PoC

```text
# 传数组（参数名换成题目要求的那一个）
GET /?n[]= HTTP/1.1
Host: TARGET
```

```php
<?php
// 本地复现 PHP 7.x
var_dump([] > 9999999999);          // bool(true)   —— “太小”分支不触发
var_dump([] < 9999999999);          // bool(false)
var_dump(strlen([]) > 2);           // NULL > 2 → bool(false) —— “太长”分支不触发（有 warning）
var_dump(is_numeric([]));           // bool(false)
// 原始门禁示意：若 ($n < 门槛) die(too small); if (strlen($n) > 2) die(too long);
// $n = $_GET['n'] 为 array 时上述两行都不成立
```

## 变体与关联

- 关联：[[web-generic-auth-php-md5-array-strict-comparison-bypass]]（`a[]=1&b[]=2` 让 `md5(array)` 返回 null 绕过 `===`）、[[web-php-1e9-scientific-intval-length-gate-bypass]]、[[web-php-scientific-notation-numeric-gate-bypass]]（用 `1e9` 之类科学计数法同时过 `is_numeric`/`intval`/`strlen` 门禁）——同属“PHP 弱类型数字门禁绕过”，本卡靠数组类型。
- 关联：[[web-php-deserialization-array-int-max-append-return-null-bypass]]（数组整数键上限）、[[web-generic-auth-php-loose-comparison-token-0e-bypass]]（0e 弱比较）。
- 变体：`?n[0]=1`、`n[]=1` 数组元素非空；POST 体 `n[]=`；若参数经过 `json_decode` 可传 `{"n":[]}`。
- 边界：PHP 8 `strlen(array)` TypeError；代码若先 `is_string($n) && strlen($n)>2` 或 `is_numeric($n)` 强校验则不成立；若用 `filter_var` 等过滤也会被拦。

## 检测与防御

- 检测：代码审计里找对外部参数直接做 `<`/`>`/`strlen`/`strcmp` 的位置，看是否有 `is_string`/`is_int` 检查；动态上抓带 `[]` 的参数看是否走到非预期分支；开启错误日志时 `strlen() expects parameter 1 to be string, array given` 是明显信号。
- 防御：入参先 `is_string($x)`/`filter_var($x, FILTER_VALIDATE_INT)` 强校验并用 `===`；`intval` 后重新判断长度；升级到 PHP 8+（`strlen(array)` 会抛 TypeError）；对 `$_GET/$_POST` 中期望标量的字段做类型白名单。
