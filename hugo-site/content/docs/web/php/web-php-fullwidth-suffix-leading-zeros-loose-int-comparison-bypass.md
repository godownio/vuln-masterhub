---
id: web-php-fullwidth-suffix-leading-zeros-loose-int-comparison-bypass
title: PHP 多重字符串约束绕过：前导零补齐 strlen 字节数 + 尾缀全角＄让无 /u 正则命中且 is_numeric 为假 + PHP 5 弱比较按前导数字等于整数
type: scenario
domain: web
path: web/php
technique: php-fullwidth-suffix-leading-zeros-loose-int-comparison-bypass
tags:
- web
- php
- type-juggling
- loose-comparison
- is-numeric
- fullwidth
- strlen
- preg-match
- php5
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1412
  verified_at: '2026-12-20T07:29:44+08:00'
  notes: 已对照原文核对：strlen($k2)==42、preg_match('/^\d+＄/')（无 /u，全角 U+FF04=EF BC 84 三字节）、!is_numeric($k2)、$k2==$cc 的构造（35 个 0+1337+＄）与原文 PHP 5.6 实测一致；已验证者修正了正则锚点表述；PHP 7+ 失效边界正确；无比赛名。
url: /docs/web/php/web-php-fullwidth-suffix-leading-zeros-loose-int-comparison-bypass/
draft: false
kb_aliases:
- 全角字符绕过 is_numeric
- 前导零凑 strlen 字节 绕过
- 全角＄ 正则 弱比较 绕过
- strlen 按字节 全角 三字节
- 非数字字符串 等于 整数 PHP5
---

## 一句话结论

当同一参数 `$k2` 需同时满足 `strlen($k2) == 42`、`preg_match('/^\d+＄/', $k2)`、`!is_numeric($k2)` 且 `$k2 == 1337`（整数）时，提交 `000000000000000000000000000000000001337＄`（35 个 `0` + `1337` + UTF-8 全角＄ `EF BC 84`，共 42 字节）即可：`strlen` 按字节计数、无 `/u` 的 `preg_match` 按字节匹配全角字符、`is_numeric` 因尾缀非数字返回 false，而 PHP 5 的 `==` 把该非数字字符串按前导数字转换成 1337，与 `$cc=1337` 松散相等。

## 原理

- **`strlen` 按字节**：`＄`（U+FF04 FULLWIDTH DOLLAR SIGN）的 UTF-8 编码是 `EF BC 84` 三个字节；35 个 `0`（35）+ `1337`（4）+ `＄`（3）= 42 字节，满足 `strlen($k2) == $bb`（`$bb=42`）。
- **无 `/u` 的正则按字节匹配**：`preg_match('/^\d+＄/', $k2)` 的 pattern 中 `＄` 就是 `EF BC 84` 三个字节，不带 `/u` 时 PCRE 按字节工作，字符串正是"数字+这 3 字节"结尾 → 命中。pattern 中没有 `$` 结尾锚点（全角 `＄` 是字面量字节），不要求全串结束，后面也没有别的字符。
- **`is_numeric` 为假**：`is_numeric("000...1337＄")` 返回 false——尾部有非数字字符，不是合法数字字符串；`!is_numeric($k2)` 成立。
- **PHP 5 弱比较 `$k2 == $cc`（int 1337）**：PHP 5 中字符串与整数做 `==`，若整串不是数字，则把字符串按前导数字转成数值（`strtol` 语义：`"000000000000000000000000000000000001337..."` → 1337，前导零忽略，遇到 `＄` 停），`1337 == 1337` 为 true。原文在 PHP 5.6 实测 `var_dump($k2==$cc); // bool(true)`。
- **版本边界（关键）**：PHP 7 起字符串与整数比较规则改变——非数字字符串不再转数字，而是把整数转成字符串做字符串比较：`"000...1337＄" == "1337"` 为 false（且长度不同），该 trick 在 PHP 7/8 不成立；只有 PHP 5.x 目标可用。
- **为什么这么构造**：约束互相打架——长度必须有 42 字节、必须以"数字+＄"结尾、又不能是纯数字、又要和 1337 相等。用"前导零凑字节"满足长度，用"多字节全角符号"同时满足"正则里要求以它结尾"和"非数字"，用 PHP 5 的前导数字截断满足等值，三处口径各取所需。

## 触发条件

- 目标运行 PHP 5.x（5.2–5.6 行为一致；PHP 7+ 失效），可用响应头 `X-Powered-By`、报错、phpinfo 或登录后页面确认。
- 参数来自 GET/POST 字符串；校验组合为 `strlen`/`preg_match`（无 `/u`）/`is_numeric`/`==` 整数（或等价的 `intval($k2) == $k2` 之外的弱比较）。
- 代码未先对参数做 UTF-8 规范化、`mb_strlen` 字符数校验或 `/u` 正则；未用 `ctype_digit`/`filter_var` 做纯数字白名单。
- 通过后该参数还参与后续逻辑（例如赋值给 `$cc` 进入后面的严格比较分支）。

## 利用步骤

1. 统计约束：总长度 L（本例 `$bb=42`）；数字部分 N 位（`1337`，4 位）；全角尾缀字节数 B（`＄` 为 3）；前导零个数 = L − N − B = 35。
2. 构造 `k2 = "0"*35 + "1337" + "＄"`（注意 `＄` 是全角 U+FF04，不是 ASCII `$`，也不是全角输入法下的 `￥` U+FFE5）。
3. 请求中百分号编码为 `%EF%BC%84`（不编码会被浏览器/代理按 UTF-8 直接发送，效果相同）。
4. 同时满足 `strlen`、正则、`!is_numeric`、`== $cc` 四条件后，代码把 `$cc` 赋成请求里的 `cc` 参数（如 `cc[]=` 数组）进入后续分支。
5. 若目标为 PHP 7+：该 `==` 不成立，需要另找别的类型混淆点（如数组、科学计数法、`switch` 松散比较等）替代。

## PoC

```php
<?php
$k2 = '000000000000000000000000000000000001337＄'; // 35 个 0 + 1337 + U+FF04
$bb = 42; $cc = 1337;
var_dump(strlen($k2) == $bb);                                // bool(true)（42 字节）
var_dump(preg_match('/^\d+＄/', $k2) && !is_numeric($k2));   // bool(true)
var_dump($k2 == $cc);                                        // PHP 5.x: bool(true)；PHP 7+: bool(false)
```

```python
k2 = "0"*35 + "1337" + "＄"   # ＄ = U+FF04, UTF-8 EF BC 84
assert len(k2.encode("utf-8")) == 42
```

```http
GET /?key2=000000000000000000000000000000000001337%EF%BC%84 HTTP/1.1
Host: target
```

## 变体与关联

- 变体：全角尾缀可换其他多字节非数字字符（如全角 `％`、`￥` 等），关键是"pattern 里的字节"与"字符串尾部的字节"一致且 `is_numeric` 不认；换字符时同步改 pattern。
- 变体：若长度约束是字符数而非字节数（`mb_strlen` 或 `/u`），`＄` 只算 1 个字符，需要重新配平前导零数量。
- 变体：数字部分可换为任意目标整数（前导零位数 = 总长度 − 数字位数 − 尾缀字节数）。
- 关联：[[web-php-intval-strict-inequality-numeric-string-gate-bypass]]（同文数字字符串 `intval!==||===` 绕过）、[[web-php-loose-numeric-prefix-score-bypass]]（数值前缀宽松比较）、[[web-php-1e9-scientific-intval-length-gate-bypass]]（长度+数值+is_numeric 复合门禁）、[[web-generic-auth-php-isnumeric-trailing-space-switch-bypass]]（is_numeric 与 switch 口径不一致）、[[web-php-deserialization-mssql-fullwidth-unicode-fold-regex-bypass-unserialize]]（全角字符与正则/归一化差异）。
- 边界：PHP 7+ 的非数字字符串 `==` 整数为 false，本链失效；`preg_match` 加 `/u` 或 `mb_strlen` 校验、强制 `ctype_digit` 时失效。

## 检测与防御

- 防御：数值校验统一用 `filter_var($v, FILTER_VALIDATE_INT)` 或 `ctype_digit` + 长度范围，不要依赖 `strlen`/`is_numeric`/`==` 的混合语义。
- 防御：正则加 `/u` 并用 `mb_strlen` 按字符计数；对输入做 UTF-8 规范化并拒绝全角/非 ASCII 字符（如 `preg_match('/^\d+$/D')` 要求纯 ASCII 数字）。
- 检测：审计同时出现 `strlen`、`preg_match`、`is_numeric`、`==` 整数的条件；日志中参数含非 ASCII 字符（如 `EF BC 84`）却进入数值分支时报可疑。
- 版本：PHP 7+ 已改宽松比较规则，但仍应把校验逻辑修正为类型明确的实现，而不是依赖版本行为。
