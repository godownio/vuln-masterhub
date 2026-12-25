---
id: web-php-hex-numeric-string-loose-compare-digit-filter-bypass
title: PHP 5 十六进制数字串弱比较门禁绕过：逐字符禁止 1-9 数字后再用 == 对比 54975581388，提交 0xccccccccc 即可（0x 字符串按数值参与比较）
type: scenario
domain: web
path: web/php
technique: php5-hex-numeric-string-loose-compare-gate
tags:
- php
- type-juggling
- weak-comparison
- hex
- numeric-string
- gate-bypass
- code-audit
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1424
  verified_at: '2026-12-20T13:07:01+08:00'
  notes: 已对照原文源码核对；逐字符 ord 检查 1-9 与 == '54975581388'、0xccccccccc（54975581388 的十六进制）均与原文一致；PHP 5 对 0x 串的数值比较说明正确
url: /docs/web/php/web-php-hex-numeric-string-loose-compare-digit-filter-bypass/
draft: false
kb_aliases:
- 54975581388
- 十六进制弱比较绕过
- 54975581388 绕过
- 数字黑名单弱类型
- PHP hex 字符串弱比较
- 禁止数字的 == 门禁
---

## 一句话结论

认证门禁函数 `noother_says_correct($number)` 逐字符用 `ord()` 检查，只要出现 ASCII 的 `1`–`9` 就返回 false，最后却用宽松比较 `$number == '54975581388'`。把目标值写成十六进制 `0xccccccccc`（只含 `0`、`x`、`c`，不含 1–9）提交，即可通过字符检查；PHP 5 把 `0x` 开头的十六进制字符串当作数值（`is_numeric('0x…')` 为 true），`==` 时换算成 54975581388 判等，进入通过分支。

## 原理

- 源码（原文代码）：
  ```php
  function noother_says_correct($number) {
      $one = ord('1');
      $nine = ord('9');
      for ($i = 0; $i < strlen($number); $i++) {
          $digit = ord($number{$i});
          if (($digit >= $one) && ($digit <= $nine)) { return false; }
      }
      return $number == '54975581388';
  }
  if (noother_says_correct($_POST['pass'])) { /* 此处省略，通过 */ }
  else { echo "<script>alert('认证错误');window.location.href='/index.html';</script>"; }
  ```
- 字符检查：逐位取 `ord()`，与 `ord('1')`（0x31）到 `ord('9')`（0x39）比较——只要含任何 1–9 的数字就 false；`0`（0x30）、字母 `x`/`c` 不在区间内，可以通过循环。
- 目标值换算：54975581388 的十六进制是 `0xccccccccc`（9 个 c：12 × (16^9−1)/15 = 54975581388）。
- 弱比较：`$number == '54975581388'` 是字符串与数字字符串的宽松比较。PHP 5 的数值字符串解析把 `0x` 开头的十六进制串当作 numeric（PHP 手册 is_numeric 变更记录：PHP 7.0.0 起十六进制字符串才不再被视为 numeric），于是 `"0xccccccccc"` 按十六进制换算为 54975581388，与右侧相等。
- 提交 `pass=0xccccccccc`：既不含被禁的 1–9 数字，又在 `==` 下与 `'54975581388'` 判等 → 通过。
- 细节：`$number{$i}` 是 PHP 7 及以下的字符串花括号下标写法（PHP 8 已移除该语法）。

## 触发条件

- PHP 5.x 环境（0x 十六进制字符串参与数值比较；PHP 7+ 该形式不再与十进制数字串判等）。
- 门禁先做“字符集黑名单”过滤（禁 1–9 或禁所有数字等），随后仍用宽松 `==` 与一个十进制数值比较；输入原样进比较，未 `intval()`、未用 `===`。
- 目标数值存在十六进制写法恰好避开被禁字符（本例全由 c/0/x 组成）。

## 利用步骤

1. 读源码，确认字符检查的禁用集合（ASCII 1–9）与最后的宽松比较目标 `'54975581388'`。
2. 把目标值转十六进制：`54975581388` → `0xccccccccc`。
3. 检查该写法是否含被禁字符：只有 `0`、`x`、`c`，不含 1–9，通过循环。
4. POST 提交 `pass=0xccccccccc`，`==` 判等进入成功分支。

## PoC

```http
POST /index.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

pass=0xccccccccc
```

## 变体与关联

- 同族弱类型门禁：八进制前导 0 + `intval($v, 0)`（`web-php-intval-base0-octal-numeric-gate-bypass`）、科学计数法/`1e9`（`web-php-scientific-notation-numeric-gate-bypass`）、全角尾缀+前导 0 的 `== 1337`（`web-php-fullwidth-suffix-leading-zeros-loose-int-comparison-bypass`）、md5 0e 魔数哈希（`web-generic-auth-php-isnumeric-hex-strtr-md5-0e-forge-bypass` 同样利用 PHP 5 认 0x 为 numeric 的特性）。
- 如果被禁的是字母而不含数字，则不能走 0x 十六进制，只能找其它进制/科学计数法。
- PHP 7+ 下 `0x` 串与十进制串的 `==` 不再成立；但 `intval('0x…', 0)` 仍按十六进制解析，面向前者则需换路径。

## 检测与防御

- 认证/门禁比较用严格 `===`，或先 `intval()`/`filter_var` 规范化再比较。
- 不要用“字符黑名单 + 宽松比较”的组合做校验；对数值输入用白名单正则时不接受 `0x`/前导 0 等前缀。
- 升级到 PHP 7+ 可消除 `0x` 字符串按数值比较的行为（注意 `intval($v, 0)` 及 `is_numeric` 相关逻辑需一并复核）。
