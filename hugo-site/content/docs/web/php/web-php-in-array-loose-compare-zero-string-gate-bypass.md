---
id: web-php-in-array-loose-compare-zero-string-gate-bypass
title: PHP 7 in_array 未开 strict 且数组含 0：提交非数字字符串（0a）与 0 松散相等，绕过三个 rand 随机数的门禁直接进 flag 分支
type: scenario
domain: web
path: web/php
technique: php-in-array-loose-compare-zero-string-gate
tags:
- php
- loose-comparison
- in-array
- type-juggling
- weak-comparison
- input-validation
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T02:04:45+08:00'
  notes: 已对照原文源码与请求示例核对：三次 rand 随机数 + REQUEST_URI→parse_url(PHP_URL_QUERY) 后 /_/i、/0/i、/\w+/i 三连正则 + 三次 in_array(array(0,numberN)) 未传 strict，///?_=0a 绕过并进入输出分支，均与原文一致；PHP 7 非数字字符串==0 的语义准确（PHP 8 行为不同已在卡内注明）；原文为 CTF 源码题未给组件版本区间，未设 affected_versions；dedup 除自身外同 sink 类候选（上传白名单 in_array 0.8796 等）触发/过程不同，--force 与 dedup_review 成立；未本地复测。
url: /docs/web/php/web-php-in-array-loose-compare-zero-string-gate-bypass/
draft: false
kb_aliases:
- in_array 弱比较绕过
- in_array 未 strict 0a
- 0a 绕过随机数校验
- PHP in_array 松散比较
- in_array array(0, rand) bypass
- 非数字字符串 == 0
---

## 一句话结论

PHP 7 里 `in_array($control, array(0, $rand))` 未传第三个参数 `strict=true` 时按松散比较：数组里的整数 `0` 与任意**非数字字符串**（如 `0a`）比较会把字符串转成 0 而相等。源码对三个 `rand()` 随机数的校验因此被 `?_=0a` 一次全过（随机数形同虚设），直接进入输出 flag 的分支。

## 原理

- 目标代码（对 `$_GET['_']` 做三次 in_array 校验）：

  ```php
  $number1 = rand(1, 100000000000000);
  $number2 = rand(1, 100000000000);
  $number3 = rand(1, 100000000);
  ...
  $control = $_GET['_'];
  if (!in_array($control, array(0, $number1))) die("fail1");
  if (!in_array($control, array(0, $number2))) die("fail2");
  if (!in_array($control, array(0, $number3))) die("fail3");
  echo $flag;
  ```

- `in_array()` 默认 `strict=false`，对每个元素按 `==` 比较。PHP 7 的规则是「数字与字符串比较时字符串先转数字」：`"0a"` 不是合法数字字符串，转成 `0`（`intval("0a") === 0`），于是 `"0a" == 0` 为 true。
- 数组里恰好有字面量 `0`（`array(0, $number)`）：三次 `in_array("0a", array(0, $numberN))` 都在第一个元素处短路为 true，`!in_array(...)` 为 false，三个 die 都不触发；随机数具体是多少无关紧要。
- 对比：`"0a" == $number1` 本身为 false（0 不等于随机数）——成立的关键是 haystack 中的 `0` 占位，是典型的弱比较审计点。
- 同应用还有查询串过滤：对 `urldecode($_SERVER['REQUEST_URI'])` 再 `parse_url(..., PHP_URL_QUERY)` 的结果做 `/_/i`、`/0/i`、`/\w+/i` 三连正则，正常 `?_=0a` 会被拦；用 `///?_=0a` 让 `parse_url` 对整串返回 false（`$url` 为 null，三个 `preg_match` 都不命中），而 `$_GET['_']` 仍由 SAPI 正常解析成 `0a`（该差分手法另有专卡：[[web-php-request-uri-leading-slash-parse-url-false-waf-bypass]]）。

## 触发条件

- PHP 7.x（PHP 8 起 `0 == "0a"` 为 false：数字与非数字字符串改为按字符串比较）。
- 代码用 `in_array($x, ...)` 且未传 `strict=true`，haystack 含整数 `0`（或其它已知目标数字）。
- 有额外输入过滤时需先绕过（如上述 `///` parse_url 差分）使 `$_GET['_'] = '0a'` 能到达 in_array。

## 利用步骤

1. 审源码：看到 `in_array($input, array(0, $random))` 无 strict → 判定 PHP 7 下任意非数字字符串松散等于 0。
2. 构造请求：`GET ///?_=0a`（`///` 让基于 `parse_url(REQUEST_URI, PHP_URL_QUERY)` 的 `_`/`0`/`\w` 正则过滤整体失效，`$_GET['_']` 仍为 `0a`）。
3. 三个 `!in_array($control, array(0, $numberN))` 全部为 false → 输出 flag。

## PoC

```text
GET ///?_=0a HTTP/1.1
Host: <target>
```

```php
// 判定依据（PHP 7）
var_dump(in_array("0a", array(0, 123456)));        // bool(true)： "0a" 被转成 0，与字面量 0 相等
var_dump(in_array("0a", array(0, 123456), true));  // bool(false)： strict 失效该手法
```

```python
# PHP 7 下任意非数字开头的字符串都可以：a、abc、0a ……
```

## 变体与关联

- 同应用的解析差分：[[web-php-request-uri-leading-slash-parse-url-false-waf-bypass]]（`///` 让 parse_url 返回 false）。
- 同根因（in_array 未 strict）：[[web-generic-file-upload-in-array-loose-upload-whitelist-bypass]]（range(1,24) 数字前缀绕过）、[[web-generic-auth-php-loose-comparison-token-0e-bypass]]（0e 哈希与 ==/in_array 松散比较）、[[web-php-scientific-notation-numeric-gate-bypass]]、[[web-php-intval-base0-octal-numeric-gate-bypass]]、[[ctf-web-php-switch-loose-compare-numeric-prefix-require-traversal]]。
- 变体：haystack 含其它数字（如 1、2）时用 `1a`、`2xxx` 等数字前缀串或该数字本身；数组元素是布尔值时 `true == 任意非空字符串`；haystack 含字符串 `"0"` 时 `0 == "0"` 恒真。
- 边界：PHP 8 不再把非数字字符串转 0（`0 == "0a"` 为 false），需换成合法数字字符串或其它松散面；`in_array(..., true)` 后失效。

## 检测与防御

- 审计所有 `in_array(` / `array_search(` 调用，统一加第三个参数 `true`；比较一律 `===`。
- 参数先做正则白名单（如 `^\d+$`）并转 `int`。
- 检测：请求参数出现 `0a` 等「数字+字母」混合值、`///` 前缀路径等异常；对同一端点密集 fuzz 数字/字符串混合值告警。
