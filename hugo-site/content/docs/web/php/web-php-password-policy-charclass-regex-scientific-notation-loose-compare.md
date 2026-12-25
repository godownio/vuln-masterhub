---
id: web-php-password-policy-charclass-regex-scientific-notation-loose-compare
title: PHP 密码策略正则（graph≥12、分段≥6、字符类≥3）叠加弱比较 "42" == $password：科学计数法 42.00e+00000 同时通过复杂度与数值比较
type: scenario
domain: web
path: web/php
technique: php-password-policy-charclass-regex-scientific-notation-loose-compare
tags:
- php
- password-policy
- regex
- character-class
- loose-comparison
- scientific-notation
- type-juggling
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1442
  verified_at: '2026-12-20T22:34:23+08:00'
  notes: 已对照原文与截图核对：/^[[:graph:]]{12,}$/、preg_match_all 四分支 >=6 段、punct/digit/upper/lower 至少 3 类、"42" == $password 及 42.00e+00000/420.00000e-1 两解、\x34\x32\x2E 不可行的原因均与原文一致；本卡无 cve 字段（已 validate 通过），无 affected_versions。
url: /docs/web/php/web-php-password-policy-charclass-regex-scientific-notation-loose-compare/
draft: false
kb_aliases:
- 密码策略科学计数法绕过
- 42.0
- '[:graph:] 密码策略弱比较'
- 密码复杂度正则 弱比较
- PHP 密码策略 字符类分段
- 科学计数法过密码校验
---

## 一句话结论

密码校验用三道正则做复杂度检查：整串须满足 `/^[[:graph:]]{12,}$/`（≥12 个可打印非空白字符）、`preg_match_all('/([[:punct:]]+|[[:digit:]]+|[[:upper:]]+|[[:lower:]]+)/', $password)` 切出 ≥6 段、且符号/数字/大写/小写四类中至少覆盖 3 类；最后 `"42" == $password` 判通过。提交 `42.00e+00000`（或 `420.00000e-1`）：长度 12、切成 `42|.|00|e|+|00000` 共 6 段、覆盖 digit/punct/lower 三类，而作为数字字符串与 `"42"` 松散比较按数值 42.0 == 42 成立，通过后拿 flag。

## 原理

- 入口代码（原文 index.php 核心逻辑）：

```php
$password = $_GET['password'];   // 或 $_POST
if (preg_match('/^[[:graph:]]{12,}$/', $password) !== 1) { die('...'); }

$reg = '/([[:punct:]]+|[[:digit:]]+|[[:upper:]]+|[[:lower:]]+)/';
if (preg_match_all($reg, $password, $arr) < 6) { die('...'); }

$ps = array('punct', 'digit', 'upper', 'lower');
$c = 0;
foreach ($ps as $pt) {
    if (preg_match("/[[:$pt:]]+/", $password)) $c++;
}
if ($c < 3) { die('...'); }

if ("42" == $password) { /* flag */ }
```

- **`[:graph:]` 长度**：`graph` = 可打印字符中去除空格的部分；`^...{12,}$` 要求整串 ≥12 个 graph 字符（无空格）。
- **分段正则**：四个分支分别是连续的符号、数字、大写、小写；`preg_match_all` 统计任意类别连续段的总数，≥6 才算「够复杂」。
- **字符类计数**：`punct`/`digit`/`upper`/`lower` 至少 3 类出现。
- **松散比较**：`"42" == $password`——两边都是数字字符串时 PHP 按数值比较；科学计数法字符串（`42.00e+00000`）数值为 42.0，与 42 相等。
- **构造思路**：把目标整数 T 写成带长尾数的科学计数法——`T.00e+00000` 或 `T0.00000e-1`。小数点、指数符号是 punctuation，`e` 是 lower，尾数数字是 digit，一次凑齐 12 长度、6 段、3 类。
  - `42.00e+00000`：`42`|`.`|`00`|`e`|`+`|`00000` → 6 段；digit/punct/lower → 3 类；长 12；数值 42。
  - `420.00000e-1`：`420`|`.`|`00000`|`e`|`-`|`1` → 6 段；同上；420×10^-1 = 42。
- **为什么成立**：复杂度策略要求「有符号/有数字/有字母」，却用 `==` 把它和数字 42 比较；科学计数法字符串恰好同时满足「看起来复杂」与「数值相等」。
- **`\x` 转义陷阱**（原文实测）：`var_dump("\x34\x32\x2E" == 42)` 为 true，因为 `\x34\x32\x2E` 写在 PHP 源码双引号里是字符串 `"42."`；但 HTTP 传入的 `password=\x34\x32\x2E` 不会被解释，PHP 收到 12 个普通字符，`== 42` 为 false。`\x` 转义只在 PHP 源码编译期生效，请求参数里不生效。

## 触发条件

- 密码校验用字符类正则（graph/punct/digit/upper/lower 等）组合成复杂度策略；
- 最终用松散 `==`（或 `!=`）把密码与数字/数字字符串常量比较（如 `"42" == $password`）；
- 目标常量能写成科学计数法的长形式（整数/有限小数）；
- 输入经 `$_GET`/`$_POST` 以字符串形式参与比较。

## 利用步骤

1. 读规则，记下：长度下限（12）、分段数下限（6）、字符类下限（3）、目标值（42）。
2. 给目标值套科学计数法长形式：`T.00e+00000`、`T0.00000e-1` 等，按需增删尾零以满足长度与分段。
3. 手算：`42.00e+00000` → 6 段、3 类、12 字符、数值 42 ✓。
4. 提交 `password=42.00e+00000`；通过后页面回显 flag。
5. 别用 `\x34\x32\x2E` 之类试图让 PHP 把它当 "42."——HTTP 参数不做 `\x` 转义。

## PoC

```http
POST /index.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

password=42.00e+00000
```

等价 GET：`?password=420.00000e-1`

```php
// 本地验证三道正则与弱比较
var_dump("42.00e+00000" == "42");  // true
var_dump(preg_match('/^[[:graph:]]{12,}$/', "42.00e+00000"));  // 1
var_dump(preg_match_all('/([[:punct:]]+|[[:digit:]]+|[[:upper:]]+|[[:lower:]]+)/', "42.00e+00000", $m)); // 6
// 而请求里的 "\x34\x32\x2E" 是字面 12 个字符，== 42 为 false
```

## 变体与关联

- [[web-php-scientific-notation-numeric-gate-bypass]]：同族「科学计数法 + 松散比较」（is_numeric 入口 + 黑名单禁用数字，PoC `6.669…e2 == 667`）；本卡是密码复杂度策略场景。
- [[web-php-1e9-scientific-intval-length-gate-bypass]]：科学计数法 + intval/长度网关的同类绕过。
- [[web-php-intval-prefix-arithmetic-scientific-gate-bypass]]：intval 前缀/算术/科学计数法混合过网关。
- 变体：`T.0…e±k`、`T0…e-1` 等多种长度/分段组合；若规则强制 `upper` 类，可把指数写成大写 `E`（分段数变化需重算）；四类全要求时用 `T.0E+0` 类形式再补段。
- 边界：`===` 严格比较、`ctype_digit`/`is_numeric` 前置、或先 `intval()` 后校验则失效；PHP 8 对「数字字符串」比较语义保持一致（数字字符串按数值比较）。

## 检测与防御

- 修复：密码不接受数字比较——用 `hash_equals` 或严格 `===` 比较哈希；密码策略与「等于某数值」的校验不应共存。
- 审计：grep `[[:graph:]]`、`[[:punct:]]`、`preg_match_all` 与 `== $password`/`== $pwd` 的组合；弱比较一律列为缺陷。
- 检测：对密码字段出现 `e+`/`e-`、`0x` 等字样的提交告警。
