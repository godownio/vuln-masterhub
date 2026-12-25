---
id: web-php-query-string-param-normalization-array-compare-bypass
title: PHP 源码级 QUERY_STRING 检查绕过：用 A.A[] / A+A[] 让参数名规范化为 A_A 避开原始串匹配，再用数组比较跳过数值与字符串判断
type: scenario
domain: web
path: web/php
technique: php-query-string-check-param-normalization-array-compare-bypass
tags:
- php
- code-audit
- parser-differential
- parameter-name
- type-juggling
- array
- loose-comparison
- query-string
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1410
  verified_at: '2026-12-20T06:47:10+08:00'
  notes: 已对照原文与截图核对：原文代码 strpos($_SERVER['QUERY_STRING'], "A_A") !== false 拦截、$str<9999999999、(string)$str>0 三重判断与卡片 PoC 一致；图01（PHP 参数名点/空格/[ 规范化为下划线的特性说明）、图02（php -r "var_dump([]>233333);" 输出 bool(true)）与卡片引用一致；原文 payload ?A.A[]=admin 与 ?A+A[]=admin 与卡片一致；原文作者对第三重的解释已如实转述并注明实际关键是数组形态（PHP 5/7 下 "Array">0 为 false，文章环境为 2018 年 PHP 7 时代）；原文未给受影响版本，未设 affected_versions
url: /docs/web/php/web-php-query-string-param-normalization-array-compare-bypass/
draft: false
kb_aliases:
- A.A 参数名绕过
- QUERY_STRING 检查绕过
- 点号转下划线 传参
- PHP 参数名规范化 代码审计
- 数组绕过数值比较
- A+A 传参
---

## 一句话结论

当 PHP 代码用 `strpos($_SERVER['QUERY_STRING'], "A_A")` 之类对原始查询串做禁用参数名/子串检查，而业务取值走 `$_GET['A_A']` 时，可以发 `?A.A[]=admin`（或 `?A+A[]=admin`）：PHP 注册变量时把参数名里的 `.`、`+`（URL 解码为空格）和未闭合 `[` 转成 `_`，于是 `$_GET['A_A']` 照样有值，而 QUERY_STRING 原文里没有 `A_A` 子串，检查被绕过；随后两重弱类型比较也一并被数组形态跳过——`数组 < 9999999999` 恒为 false（PHP 里数组恒大于整数），`(string)数组` 得 `"Array"` 再与 0 比较也为 false，落入 else 读到 flag。

## 原理

- **原始串检查与变量注册的输入形态不一致**：`$_SERVER['QUERY_STRING']` 是未规范化的原始查询串；`$_GET`/`$_REQUEST` 由 PHP 变量注册流程（`php_register_variable_ex`）解析——参数名中的 `.` 与空格（`+` 经 URL 解码为空格）会被转换成 `_`，未闭合的 `[` 也会被替换为 `_`（PHP 参数名规范化特性）。
  - `A.A[]=admin`、`A+A[]=admin` 在 PHP 侧都注册为 `$_GET['A_A'] = array('admin')`；
  - 但 `$_SERVER['QUERY_STRING']` 仍是 `A.A[]=admin`，`strpos($qs, "A_A")` 找不到子串 → `!== false` 为 false，第一道拦截不成立。
- **数组与整数比较**：不同类型比较时 array 与标量比较，array 视为更大：`array() < 9999999999` 为 false（本机 `php -r "var_dump([]>233333);"` 输出 `bool(true)`），因此 `elseif ($str < 9999999999)`（"too small"）不触发。
- **数组转字符串再比较**：`(string)$str` 得到 `"Array"`（Notice: Array to string conversion）；非数字字符串与整数 0 比较时按 0 处理，`0 > 0` 为 false，`elseif ((string)$str > 0)`（"too big"）也不触发，进入 `else` 执行 `file_get_contents('flag.php')`。
- **原文作者的解释**：第三重是 `(string)` 后与数字比较的常见弱类型（`"admin" == 0` 为 true），让参数等于 admin 即可绕过——实际关键是把 `$str` 变成数组进入比较。
- **为什么有效**：拦截逻辑看的是原始 QUERY_STRING，取值逻辑看的是规范化后的 `$_GET`，两边对参数名解析不同；且后续比较没有 `is_string`/`is_array` 类型约束。
- **修复**：在规范化后的同一数据源上做检查（直接检查 `$str` 或 `$_GET` 的键），并对期望字符串的参数做 `is_string` 校验/强类型比较。

## 触发条件

- PHP 后端存在对 `$_SERVER['QUERY_STRING']`（或 `REQUEST_URI` 原文）的 `strpos`/正则检查，检查目标是参数名或带下划线的关键字；而其取值来自 `$_GET`/`$_REQUEST` 的规范化键。
- 后续判断只用弱比较（`<`、`>` 等）且未做 `is_string`/`is_array` 校验。
- 攻击者可构造任意 GET/POST 请求（含参数名）。

## 利用步骤

1. 确认拦截：直接发 `?A_A=1` 会命中 `strpos($_SERVER['QUERY_STRING'], "A_A")`，返回 `A_A,have fun`。
2. 变换参数名绕过原始串检查：`?A.A[]=admin`（点号）或 `?A+A[]=admin`（`+` 解码为空格）——QUERY_STRING 中无 `A_A` 子串，PHP 仍注册 `$_GET['A_A']`（数组）。
3. 数组恒大于整数：`$str < 9999999999` 为 false，跳过 "too small"。
4. `(string)$str` 为 "Array"：`"Array" > 0` 为 false，跳过 "too big"；落入 else 输出 `flag.php` 内容。
5. 最终 payload：`http://target/?A.A[]=admin` 或 `http://target/?A+A[]=admin`。

## PoC

```php
<?php
$str = isset($_GET['A_A'])?$_GET['A_A']:'A_A';
if (strpos($_SERVER['QUERY_STRING'], "A_A") !== false) {
    echo 'A_A,have fun';
} elseif ($str < 9999999999) {
    echo 'A_A,too small';
} elseif ((string)$str > 0) {
    echo 'A_A,too big';
} else {
    echo file_get_contents('flag.php');
}
```

```text
GET /?A.A[]=admin HTTP/1.1
或
GET /?A+A[]=admin HTTP/1.1
```

```bash
# 本机验证类型行为
php -r 'var_dump([] > 233333);'            # bool(true)：数组恒大于整数
php -r 'parse_str("A.A[]=admin", $a); var_dump($a);'   # ["A_A"]=> array(1){ [0]=> string(5) "admin" }
```

## 变体与关联

- **参数名规范化系列**：`web-php-variable-name-normalization-waf-bypass`（空格/点/未闭合 `[` → `_`、`%00` 截断、键值 URL 解码）、`web-php-parse-str-param-name-normalization-ids-waf-bypass`、`web-php-param-name-leading-space-parser-differential`、`web-php-param-name-unclosed-bracket-dotted-key`。
- **数组恒大于整数**：`web-php-array-gt-int-empty-array-param-gate-bypass`（`?n[]=` 空数组绕过数值门禁）。
- **相邻思路**：`web-php-request-uri-rewrite-dot-param-hpp-dual-waf-sqli-bypass`（`REQUEST_URI` 原文与 PHP 解析参数名差异，HPP+点号）。
- **变体**：`A+A`、`A A`（%20）、`A.A` 都可注册为 `A_A`；同一逻辑名的两种写法（`user_id` 与 `user.id`）还可在 HPP/覆盖场景让 WAF 与业务读到不同值。
- **修复方向**：检查 `$_GET` 键而非原始 QUERY_STRING；`is_string($str)` 后再比较。

## 检测与防御

- **防御**：不要在原始 QUERY_STRING/REQUEST_URI 上做参数名安全判定；统一用 PHP 解析后的 `$_GET`/`$_REQUEST` 并做 `is_string`/`is_array` 校验与强类型比较；`in_array` 用严格模式。
- **检测**：WAF/访问日志中出现参数名含 `.`、`+`、未闭合 `[`、`[]` 的请求；对同一参数名的点/空格/下划线变体做归一化告警。
- **响应**：排查源码中所有 `$_SERVER['QUERY_STRING']` / `REQUEST_URI` 上的 strpos/preg_match 校验。
