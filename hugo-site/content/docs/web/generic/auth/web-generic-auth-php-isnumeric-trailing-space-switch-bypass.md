---
id: web-generic-auth-php-isnumeric-trailing-space-switch-bypass
title: PHP is_numeric 与 switch 松散比较不一致：is_numeric('2 ') 为 false 不触发 die，switch 却把带尾随空格的 '2 ' 松散等于 2 命中 case 2，p2=2%20 绕过“不能是数字”的过滤
type: scenario
domain: web
path: web/generic/auth
technique: php-isnumeric-trailing-space-switch-loose-compare-bypass
tags:
- web
- php
- type-juggling
- is-numeric
- switch
- loose-comparison
- numeric-gate
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1405
  verified_at: '2026-12-20T05:12:46+08:00'
  notes: 已对照原文核对：is_numeric('1 ')=false 的 var_dump、p1>99999999&&strlen<9 与 is_numeric 反向过滤+switch case 2 源码、最终 payload p1=1e9&p2=2%20 均与原文一致；switch 松散比较与 PHP 8 行为为卡内通用说明（原文未展开）。dedup 仅命中自身，related 卡（switch+数字前缀穿越、1e9 门禁等）非同链。
url: /docs/web/generic/auth/web-generic-auth-php-isnumeric-trailing-space-switch-bypass/
draft: false
kb_aliases:
- is_numeric 尾随空格
- p2=2%20
- switch 松散比较 绕过
- is_numeric 与 switch 不一致
- 2 空格 等于 2
- PHP is_numeric bypass
---

## 一句话结论

代码先 `if(is_numeric($p2)) die;` 禁止输入是数字、再用 `switch($p2){ case 2: echo flag; }` 分派时，在 PHP 7 下提交带尾随空格的 `2 `（URL 编码 `2%20`）即可：`is_numeric("2 ")` 为 false 不 die，而 switch 的 case 用 `==` 松散比较把 `"2 "` 转成数字 2 → 命中 `case 2`。原文题目另有 `p1=1e9` 过 `>99999999 && strlen<9` 的门禁（该 1e9 技巧已有独立卡）。

## 原理

- `is_numeric()` 的 PHP 7 行为（原文 var_dump）：`'1'`→true、`'1a'`→false、`'1 '`（尾随空格）→false。给数字加个尾随空格就绕过了“是数字就 die”的反向过滤。
- switch 的 case 比较用的是 `==` 松散比较：`"2 " == 2` 会把前导数字字符串按数字解释成 2 → true，命中 `case 2`。
- 二者矛盾被利用：is_numeric 认为“不是数字”（进 else），switch 认为“等于 2”（进 flag 分支）。
- 版本边界：以上是 PHP 7.x 语义（原文环境）。PHP 8 起 is_numeric 接受尾随空白，数值字符串比较规则也收紧，需按版本验证。
- 原文源码（两段门禁）：
  ```php
  if ($_GET['p1'] > 99999999 && strlen($_GET['p1']) < 9){
      echo "111";
      if (isset($_GET['p2'])) {
          $p2 = $_GET['p2'];
          if (is_numeric($p2)) { die('Input cannot be a number!!!'); }
          else { switch ($p2) { case 0: break; case 1: break;
                   case 2: echo "flag{xxxxx}"; break; default: echo "2333333"; break; } }
      }
  }
  ```
- 前半门禁 p1 需同时 `>99999999` 且 `strlen<9`：用科学计数法 `1e9`（长 3，值 10^9）即可（此技巧已由 web-php-1e9-scientific-intval-length-gate-bypass 等卡覆盖，本卡只取 is_numeric 尾随空格 + switch 松散比较这一原子）。

## 触发条件

- PHP 7.x（`is_numeric("2 ")` 为 false 而 `"2 " == 2` 为真）。
- 代码把 is_numeric 当作“非数字才放行”的反向过滤，随后用 switch/`==` 对同一输入做数字分支比较。
- 参数可带尾随空格（`%20`）或字母后缀等 is_numeric 不接受、但松散比较能转数字的字符。
- 若前面还有长度受限的数值门禁（如 p1），可配合 `1e9` 一并绕过。

## 利用步骤

1. 读源码：p1 需 `>99999999 && strlen<9` → 传 `1e9`；p2 需 is_numeric 为 false（不 die）且 switch 命中 `case 2`。
2. p2 传数字加尾随空格 `2 `（URL 编码 `2%20`）：`is_numeric("2 ")` false → 进 else；`switch("2 ")` 松散比较 → `case 2`。
3. 请求 `?p1=1e9&p2=2%20` → 回显 flag。

## PoC

```
GET /?p1=1e9&p2=2%20 HTTP/1.1
```

## 变体与关联

- 关联 web-php-1e9-scientific-intval-length-gate-bypass、web-php-scientific-notation-numeric-gate-bypass（1e9/科学计数法过数值门禁，本卡 PoC 前半段同源）。
- 关联 ctf-web-php-switch-loose-compare-numeric-prefix-require-traversal（switch 松散比较 + 数字前缀 `2/../flag` 穿越）、web-php-loose-numeric-prefix-score-bypass（`"300abc"` 类数字前缀松散比较）。
- 变体：`"1a" == 1`（PHP 7）、`"2abc"` 数字前缀、`is_numeric("1 ")` 为 false；PHP 8 起 is_numeric 允许尾随空白且数值字符串比较规则已变，需按版本验证。
- 防御：数值校验用 `filter_var($x, FILTER_VALIDATE_INT)` 或 `ctype_digit()`；switch 用严格比较或先强转 int；不要用 is_numeric 当唯一黑/白名单。

## 检测与防御

- 检测：数字型参数带尾随空白/字母后缀/科学计数法（`%20` 结尾、`2abc`、`1e9`）。
- 防御：显式类型转换 + 严格比较；输入先 trim 再 `ctype_digit()`；不要把 is_numeric 当唯一过滤（它对空白、前缀的处理与比较运算符不一致）。
