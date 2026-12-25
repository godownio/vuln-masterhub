---
id: web-php-1e9-scientific-intval-length-gate-bypass
title: PHP 数字门禁绕过：1e9 同时通过 is_numeric、intval($x)==$x、strlen<=3 且大于 999999999
type: scenario
domain: web
path: web/php
technique: php-1e9-scientific-intval-length-gate-bypass
tags:
- php
- type-juggling
- scientific-notation
- intval
- is-numeric
- numeric-gate
- loose-comparison
- source-disclosure
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1175
  verified_at: '2026-12-13T17:36:19+08:00'
  notes: 已对照原文与截图核对：四条件门禁源码、1e9 payload、浏览器与本地 PHP 7.3.4 的 1234good 回显一致；PHP 7.1+ intval 完整解析指数的版本边界已标注，原文未给出目标确切版本，置信度 medium。
url: /docs/web/php/web-php-1e9-scientific-intval-length-gate-bypass/
draft: false
kb_aliases:
- 1e9 绕过数字门禁
- 科学计数法绕过 strlen 限制
- intval 科学计数法相等
- is_numeric 科学计数法
- 三位数字绕过上限比较
- 源码回显数字校验
---

## 一句话结论

当代码要求同一个输入同时满足 `is_numeric($x)`、`intval($x) == $x`、`strlen($x) <= 3` 且 `$x > 999999999` 时，提交 `x=1e9` 即可全部通过：`is_numeric` 接受科学计数法，长度为 3，数值是 10^9；在 `intval()` 会完整解析科学计数法的 PHP 版本（7.1+，实测 7.3.x）中 `intval("1e9")` 为 1000000000，与数字字符串 `"1e9"` 做松散比较时按数值相等，四个条件同时成立。

## 原理

- **is_numeric 接受指数形式**：`"1e9"` 是合法数字字符串，`is_numeric` 返回 true。
- **strlen 只看字面长度**：`"1e9"` 只有 3 个字符，绕过“数字不会这么短”的长度假设；而真正参与大小比较的是它的数值 1,000,000,000。
- **比较按数值**：`"1e9" > 999999999` 时，字符串被当作数字 10^9，比 999999999 大 1，成立。
- **intval 相等是关键版本点**：`intval("1e9")` 在 PHP 7.1 及以后会完整解析指数，得到 1000000000；随后 `1000000000 == "1e9"` 在松散比较中把数字字符串转成数值，两者相等。在 PHP 5.x/7.0 等 `intval` 只截取数字前缀的版本中，`intval("1e9")` 为 1，`1 == "1e9"` 不成立，该 payload 失败。
- **常见位置**：这类条件常被放在 `highlight_file`、`show_source`、调试面板或敏感分支之前，作为“输入是合法数字”的门禁；绕过它本身不直接执行代码，但可触发源码回显或进入后续逻辑。
- **为什么值得单列**：与 0e 哈希魔数、`intval($x,0)` 八进制、浮点长尾数 ulp 舍入都不同，这里利用的是“长度、数值、整数转换”三种检查对同一字符串的不同口径。

## 触发条件

- PHP 版本满足 `intval()` 完整解析科学计数法（实测 PHP 7.3.4；PHP 7.1+ 行为一致，PHP ≤7.0 不成立）。
- 门禁对同一字符串同时做 `is_numeric`、`intval($x) == $x`、`strlen` 限制和数值上下限比较中的多项。
- 输入以字符串形式进入（GET/POST/JSON 字符串），未被 `filter_var(..., FILTER_VALIDATE_INT)`、`ctype_digit` 或 `^\d+$` 白名单规范化。

## 利用步骤

1. 阅读门禁，确认同时存在 `is_numeric`、`intval($x) == $x`、`strlen` 上限和数值比较。
2. 先提交 `x=1e9`。若被拒，提交 `x=1e10`、`2e9` 等变体，确认失败的是哪一个条件（可对比本地同版本 PHP）。
3. 通过后观察是否触发 `highlight_file` 源码回显或进入后续敏感逻辑；若目标用 GET 参数名未知，可先目录扫描发现调试页，再对参数名字典爆破定位该门禁参数。
4. 若目标 PHP 版本较老导致 `intval` 前缀截断，改用与本卡不同的“前缀截断 vs 算术转换”类技巧，或寻找其他类型混淆点。

## PoC

```http
GET /goods.php?w1key=1e9 HTTP/1.1
Host: target
```

门禁代码示意：

```php
$w1key = $_GET['w1key'];
if (is_numeric($w1key) && intval($w1key) == $w1key
    && strlen($w1key) <= 3 && $w1key > 999999999) {
    highlight_file(__FILE__);   // 源码回显或进入敏感分支
}
```

本地验证（PHP 7.3.4）：

```text
var_dump(is_numeric('1e9'));        // bool(true)
var_dump(intval('1e9'));            // int(1000000000)
var_dump(intval('1e9') == '1e9');   // bool(true)
var_dump(strlen('1e9') <= 3);       // bool(true)
var_dump('1e9' > 999999999);        // bool(true)
```

## 变体与关联

- 变体：`2e9`、`9e9`、`1E9` 同样长度为 3 且数值满足下限；长度上限放宽时可用 `1e10` 等。
- 变体：条件换成 `intval($x) === 1000000000` 等整数比较时，`1e9` 依旧使 `intval` 得到目标值，但要注意 `===` 下字符串与整数不相等，需按具体条件调整。
- 关联：[[web-php-scientific-notation-numeric-gate-bypass]]（长尾数浮点舍入过松散比较与禁用数字检查）、[[web-php-intval-prefix-arithmetic-scientific-gate-bypass]]（PHP 5 前缀截断与算术口径不一致）、[[web-php-intval-base0-octal-numeric-gate-bypass]]（`intval(...,0)` 八进制）；三者机制不同。
- 边界：PHP ≤7.0、入口统一用 `filter_var`/正则白名单、或长度限制小于 3 时，`1e9` 不成立。

## 检测与防御

- 检测：参数值出现 `e`/`E` 指数形式而业务参数应为十进制整数；同一参数被 `is_numeric`、`intval`、`strlen`、比较运算符多处判断的代码模式。
- 防御：只解析一次并以解析结果参与后续所有判断；用 `filter_var($v, FILTER_VALIDATE_INT)` 或 `^\d{1,N}$` 白名单拒绝科学计数法；避免用 `strlen` 限制数字字符串长度；敏感源码回显不应由客户端可控参数触发。
