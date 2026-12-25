---
id: web-php-assignment-and-precedence-validation-bypass
title: PHP 中 = 的优先级高于 and：$c = is_numeric($a) and is_numeric($b) 实际等价于 ($c = is_numeric($a)) and ...，$b 的校验被丢弃，只满足 $a 即可绕过复合条件
type: scenario
domain: web
path: web/php
technique: php-assignment-and-precedence-gate-bypass
tags:
- php
- operator-precedence
- logic-bug
- code-audit
- validation-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1469
  verified_at: '2026-12-21T10:38:12+08:00'
  notes: 已对照原文核对；= 优先级高于 and 导致 $c = is_numeric($a) and is_numeric($b) 只保留 $a 结果、$b 校验被丢弃，与原文一致；原文为审计要点清单，无版本；dedup 复核与 QUERY_STRING 规范化、is_numeric 科学计数法等卡为相关，非同机制重复
url: /docs/web/php/web-php-assignment-and-precedence-validation-bypass/
draft: false
kb_aliases:
- PHP and 优先级绕过
- 赋值优先级高于 and
- $c = f($a) and f($b)
- PHP 运算符优先级逻辑绕过
- and 优先级校验绕过
---

## 一句话结论

PHP 里 `=` 的优先级高于 `and`（而 `&&` 的优先级高于 `=`）。代码写成 `$c = is_numeric($a) and is_numeric($b); if ($c) { ... }` 时，实际解析为 `($c = is_numeric($a)) and is_numeric($b)`——`$c` 只保存了 `$a` 的判断结果，`$b` 的校验结果被丢弃；攻击者只要让 `$a` 通过，`$b` 传任何值都不影响进入「通过」分支。

## 原理

- PHP 运算符优先级：赋值运算符 `=` 高于低优先级逻辑运算符 `and`、`or`、`xor`；而 `&&`、`||` 高于 `=`。
- 因此 `$c = is_numeric($a) and is_numeric($b)` 被解析为 `($c = is_numeric($a)) and is_numeric($b)`：先算 `$a` 的判断并赋给 `$c`，再单独求值 `and is_numeric($b)`——整体表达式的值不会再赋回 `$c`，`$b` 是否为数字不影响 `$c`。
- 代码的「本意」是让 `$c` 表示「`$a`、`$b` 都是数字」的复合校验，实际只要 `$a` 为数字 `$c` 就为 true，`$b` 的检查白做，属于 PHP 语言层面的逻辑缺陷（原文将其列为代码审计关注点）。
- 对照：`$c = is_numeric($a) && is_numeric($b)` 才是正确的复合判断；或显式加括号 `$c = (is_numeric($a) and is_numeric($b))`。
- 同一优先级陷阱的另一种形态：`$ret = f() or die(...)` 中 `or` 优先级低于 `=`，导致 `die()` 不会按预期短路赋值后的判断。

## 触发条件

- 代码把复合校验写成 `$var = expr1 and expr2`（或 `or`），随后只判断 `$var`。
- 用户能控制第一个条件涉及的输入并使其为真；第二个条件涉及的输入本应被校验，但结果被丢弃。
- 若代码写的是 `if (expr1 and expr2)`（条件里）或使用 `&&`，该缺陷不成立。

## 利用步骤

1. 源码审计搜索 `= ... and`、`= ... or` 形态的赋值，尤其是涉及 `is_numeric`、校验函数、权限判断的语句。
2. 确认赋值后的变量被用于后续分支（`if ($c)`）。
3. 构造输入：让左侧条件成立（如 `$a=1` 使 `is_numeric($a)` 为真），把本应受右侧校验的参数填任意非法值（字符串、超长、注入载荷等）。
4. 观察请求通过校验进入后续敏感逻辑——右侧校验从未生效。

## PoC

```php
// 本意：a、b 都为数字才继续
$c = is_numeric($a) and is_numeric($b);
if ($c) {
    // 敏感逻辑
}

// 实际等价于：
$c = is_numeric($a);   // $c = true（当 $a 是数字）
is_numeric($b);        // 返回值被丢弃，$b 不再被校验
```

```text
a=1&b=abc     # $c=true，进入敏感逻辑；$b 的检查未生效
```

## 变体与关联

- `or` 同理：`$ok = check($a) or check($b)` 中 `$ok` 只等于 `check($a)` 的结果。
- 修复写法：显式括号 `$c = (is_numeric($a) and is_numeric($b))`，或改用 `&&`。
- 关联：[[web-generic-auth-login-query-or-and-precedence-missing-parens]]（SQL 的 AND/OR 优先级缺括号，同属「运算符优先级误解」类逻辑缺陷）；PHP 弱类型比较类卡 [[web-generic-auth-php-loose-comparison-token-0e-bypass]]。

## 检测与防御

- 审计：grep `= .*\band\b`、`= .*\bor\b` 的赋值表达式；PHPStan/Psalm 等静态检查会提示 `and`/`or` 与赋值混用的优先级问题；评审时留意「赋值语句看起来在做复合校验」的写法。
- 防御：统一用 `&&`/`||` 并给复合条件加括号；分步校验写成多个独立 `if (!cond) { reject(); }`；测试覆盖「一个条件成立、另一个不成立」的组合。
