---
id: web-php-intval-strict-inequality-numeric-string-gate-bypass
title: PHP `intval($k) !== $n || $k === $n` 门禁绕过：提交对应数字字符串，intval 数值相等而 `===` 因类型不同为假
type: scenario
domain: web
path: web/php
technique: php-intval-strict-mismatch-numeric-string-gate-bypass
tags:
- web
- php
- type-juggling
- intval
- strict-comparison
- numeric-string
- gate-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1412
  verified_at: '2026-12-20T07:29:39+08:00'
  notes: 已对照原文核对：if(intval($k1) !== $cc || $k1 === $cc)、$cc=1337 及 PHP 5.6 var_dump 输出 bool(false) 与原文一致；已验证者已把 PoC 参数名修正为原文的 key1（原文 $k1=$_GET['key1']）；无比赛名。
url: /docs/web/php/web-php-intval-strict-inequality-numeric-string-gate-bypass/
draft: false
kb_aliases:
- intval 与 === 混用门禁绕过
- 数字字符串绕过 intval !== || ===
- intval($k1) !== $cc || $k1 === $cc
- PHP 数值口径不一致绕过
- 类型不同但数值相等绕过
---

## 一句话结论

当门禁把用户输入 `$k1` 与整数 `$cc`（如 1337）这样判断：`if(intval($k1) !== $cc || $k1 === $cc) die()`——即同时要求"经 intval 转成整数后严格等于 `$cc`"且"原值不能与整数 `$cc` 严格相等"——提交对应数字字符串（原文参数 `key1=1337`）即可通过：`intval("1337") === 1337` 为真（前半不触发），`"1337" === 1337` 因类型不同为 false（后半不触发），整个 `||` 为 false 放行。

## 原理

- **请求参数天然是字符串**：GET/POST 参数（非 `[]` 形式）在 `$_GET`/`$_POST` 中都是 `string`，如 `"1337"`。
- **两个条件的口径互斥**：`intval("1337")` 返回 `int(1337)`，与 int 变量 `$cc = 1337` 做 `!==` 比较为 false；而 `"1337" === 1337` 是"字符串 vs 整数"的严格比较，类型不同必为 false（`===` 不转换类型）。于是 `false || false` → 不 `die`。
- **为什么门禁写反了**：作者大概想用"`intval` 判数值 + `===` 判类型"双重加固，但 `===` 那一侧本意可能是想禁止"整数等于 `$cc`"，反而让所有字符串输入都自动满足；对来自请求的字符串，除非 `intval` 结果不等于 `$cc`，否则条件永远不成立。
- **为什么成立**：`intval` 返回 int，`===` 才是判类型；只有同一个变量与同一整数既数值相等又严格全等才矛盾，而这里一侧转类型、一侧不转，条件形同虚设。原文在 PHP 5.6 本地实测 `var_dump(intval('1337') !== 1337 || '1337' === 1337)` 输出 `bool(false)`；PHP 7/8 同样成立（`intval("1337")===1337`、`"1337"===1337` 为 false）。
- **边界**：若参数被先做 `is_int`/`is_string` 判定、或 `===` 两边都转成同一类型（如 `intval($k1) === intval($cc)`），则无法用字符串绕过；若后半写作 `$k1 == $cc` 且前半 `intval($k1) !== $cc`，同样是矛盾条件，同样传数字字符串即可过。

## 触发条件

- 入口直接取 `$_GET[$name]`/`$_POST[$name]` 等请求字符串参与校验，没有先 `intval` 后再比较，或先 `is_int`/`ctype_digit` 强类型规范化。
- 校验表达式把 `intval($x)`（或 `(int)$x`）的数值比较与 `$x === <int>` 的严格比较用 `||` 组合成"拒绝条件"。
- 参数名可控制（如 `key1` 与 `k1` 同时存在时注意前序赋值），且后续逻辑确实依赖该条件放行。

## 利用步骤

1. 读源码找形如 `if(intval($k) !== <整数> || $k === <整数>) die()` 的拒绝条件，确认 `<整数>` 来自常量或可控变量。
2. 直接提交数字字符串：`k=1337`（与目标整数相同，不带引号外的空格/后缀）。
3. 对照验证：本地同版本 PHP 运行 `var_dump(intval('1337') !== 1337 || '1337' === 1337)` 应为 `bool(false)`。
4. 通过后继续后续校验（如该题还需其它参数点），注意该参数可能在更早的赋值/交换中被覆盖（例：先 `list($k1,$k2)=[$k2,$k1]` 交换再由请求键覆盖）。
5. 若被拒，检查是否额外有 `is_numeric`（字符串 `1337` 也能过）或 `$_GET` 参数名大小写/键名不同的情况。

## PoC

```php
<?php
$cc = 1337;
$k1 = "1337"; // 原文取自 $_GET['key1']
var_dump(intval($k1) !== $cc || $k1 === $cc); // bool(false) → 不 die
var_dump(intval($k1));                        // int(1337)
var_dump($k1 === $cc);                        // bool(false)
```

```http
GET /?key1=1337 HTTP/1.1
Host: target
```

## 变体与关联

- 变体：`intval($x) === $n && $x !== $n`（正向写法，传数字字符串 `"n"` 即过）；`(int)$x === $n && $x !== $n`；`floor($x) === $n || $x !== $n`；浮点 `1337.0` 也能满足 `intval(1337.0)===1337` 且 `1337.0!==1337`（若入口能传浮点）。
- 变体：`is_numeric($x) && $x !== $n` 这类"要求数值合法又要求类型不同"的写法，传数字字符串或科学计数法同样可过。
- 关联：[[web-php-loose-numeric-prefix-score-bypass]]（数字前缀/宽松比较）、[[web-php-1e9-scientific-intval-length-gate-bypass]]（is_numeric+intval+strlen 复合门禁）、[[web-php-intval-base0-octal-numeric-gate-bypass]]（intval 进制口径）、[[web-php-fullwidth-suffix-leading-zeros-loose-int-comparison-bypass]]（同文的全角后缀弱比较点）、[[web-generic-auth-php-isnumeric-trailing-space-switch-bypass]]（is_numeric 与 switch 口径不一致）。
- 边界：PHP 8 对类型更严格，但本条件只用 `intval`/`===`，不受影响；只有把输入强转为 int 再比较或校验 `is_int` 时失效。

## 检测与防御

- 防御：统一类型口径——入口直接 `$k = filter_var($_GET['k'], FILTER_VALIDATE_INT)`，失败即拒绝，之后只用整数比较；不要在同一条件里混用 `intval` 与 `===`。
- 防御：显式 `is_int`/`is_string` 白名单；对"拒绝条件"写单元测试（用字符串、整数、浮点三类输入各验证一次）。
- 检测：审计搜索 `intval(` 同行出现 `===`/`!==` 的表达式；监控参数为纯数字字符串却进入本应"仅整数"的分支；日志记录被放行输入的原始类型。
