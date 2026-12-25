---
id: web-generic-auth-php-plus-numeric-prefix-md5-loose-compare
title: PHP '+' 把 md5 十六进制串按数字前缀转数 + 弱比较过等值：md5($pass)+$pass[0] == md5($ua)，再爆破 pass 首字符过 md5($pass[0].$flag)[0]
type: scenario
domain: web
path: web/generic/auth
technique: php-plus-numeric-prefix-md5-loose-compare
tags:
- php
- type-juggling
- md5
- loose-comparison
- auth-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1381
  verified_at: '2026-12-18T22:00:49+08:00'
  notes: 已对照原文核对：md5($_)+$_[0]==md5($ua) 与 $_[0]==md5($_[0].$flag)[0] 两个条件、md5("b")=92eb5ffee6ae2fec3ad71c777531578f、curl -A b 加 pass=b 的 PoC 与原文一致；PHP 数值前缀语义说明准确；卡片未含比赛名/题目名/flag/来源 URL。
url: /docs/web/generic/auth/web-generic-auth-php-plus-numeric-prefix-md5-loose-compare/
draft: false
kb_aliases:
- PHP + 数字前缀 md5 比较
- md5($_) + $_[0] == md5($ua)
- PHP 算术转换 md5 绕过
- pass 首字符 爆破 md5
---

## 一句话结论

`md5($pass) + $pass[0] == md5($ua)` 这种校验利用 PHP 的数字前缀语义即可过：`+` 把 md5 十六进制串按前缀转成数字（`md5('b') = 92eb…` → 92），非数字的 `$pass[0]` 当 0，两边取同一个首字母（如 pass=b、UA=b）即等；第二条件 `$pass[0] == md5($pass[0].$flag)[0]` 只需按 ASCII 逐字符爆破 pass 的首字符。

## 原理

- PHP 的 `+` 运算符对字符串按「数值前缀」转数：`"92eb5ffee6ae2fec3ad71c777531578f"` → 92；非数字开头的串（如 `'b'`）→ 0。
- `md5($_) + $_[0]`（`$_[0]` 是 pass 首字符）：若首字符非数字，值为 `(int)md5($pass) + 0`。
- RHS `md5($ua)` 在 `==` 松散比较下也被转成数字前缀；选与 pass 相同的 User-Agent 字符串（如都 `b`）后 RHS 与 LHS 都是 92 → 相等。
- 第二条件 `$pass[0] == md5($pass[0] . $flag)[0]`：左边是 pass 首字符、右边是 `md5(首字符.flag)` 的首个 hex 字符；flag 未知，但只需爆破 256 个 ASCII 字符，找到满足等式的那一个（原文爆破得 `b`）。
- 两条件同时满足 → 输出 flag。

## 触发条件

- PHP 5/7 环境下用 `+`/`==`（非 `===`）比较 md5 结果。
- pass 参数与 User-Agent（或其它参与 md5 的变量）都可控。

## 利用步骤

1. 选一个 md5 以数字开头的 pass 首字母，并让 UA 与 pass 相同：`pass=b`、`User-Agent: b`（md5 前缀 92）。
2. 若第二条件未满足，爆破首字符（256 个 ASCII 值），找 `chr == md5(chr . $flag)[0]` 的字符。
3. 带上 UA 发请求拿 flag。

## PoC

```bash
curl -A "b" "http://target/?pass=b"
# md5("b") = 92eb5ffee6ae2fec3ad71c777531578f → 92 + 0 == 92（"92eb…" 转 92）
```

## 变体与关联

- 其它 PHP 弱比较/类型juggle 卡：[[web-generic-auth-php-md5-loose-comparison-error-code]]（md5 弱比较遇整数错误码）、[[web-generic-auth-php-isnumeric-hex-strtr-md5-0e-forge-bypass]]（0e 魔数）、[[web-generic-auth-php-md5-magic-hash-pair-double-verify]]。
- 数值前缀语义同源：[[web-php-intval-prefix-arithmetic-scientific-gate-bypass]]、[[web-php-scientific-notation-numeric-gate-bypass]]。
- PHP 8 起「数字与非数字字符串」的 `==` 语义改变，此绕过前提是旧语义。

## 检测与防御

- 比较哈希一律用 `===` 或 `hash_equals()`，不要用 `==` 或对哈希做算术。
- 不要拿未知的 md5 输入做比较；把用户可改的变量（UA 等）统一纳入服务端计算并加盐。
