---
id: web-php-rce-eval-char-blacklist-base-convert-chr-construction
title: eval 禁引号/方括号字符黑名单下，用 base_convert 36 进制与 chr 构造函数名和路径调用 scandir/readfile
type: scenario
domain: web
path: web/php/rce
technique: php-eval-char-blacklist-base-convert-chr
tags:
- php
- eval
- blacklist
- base-convert
- chr
- variable-function
- rce
- file-read
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1251
  verified_at: '2026-12-14T13:23:37+08:00'
  notes: 已对照原文与全部图片核对：黑名单为空格/引号/反引号/方括号/$/反斜杠/^；base_convert 十进制值 scandir=61693386291、readfile=2146934604002、f1agg=25254448 及表达式函数调用已用本地 PHP 7.3.4 复验通过。
url: /docs/web/php/rce/web-php-rce-eval-char-blacklist-base-convert-chr-construction/
draft: false
kb_aliases:
- base_convert 构造函数名
- 无引号 payload
- 字符黑名单绕过
- 36 进制函数名
- chr 构造路径
---

## 一句话结论

当 eval 执行用户输入且黑名单禁掉空格、引号、反引号、方括号、`$`、反斜杠等字符时，可以完全不用字符串字面量：用 `base_convert(<十进制数>,10,36)` 生成纯小写字母的函数名（如 scandir/readfile），用 `chr(47)` 生成 `/`，再以 `base_convert(...)(...)` 的表达式函数调用形式执行，完成目录列举与任意文件读取。

## 原理

- PHP 的 `base_convert` 支持 2–36 进制互转，36 进制用 0-9a-z 表示数字，任何只含小写字母和数字的字符串都能表示为一个十进制数，而数字字面量不需要引号。例如 `base_convert(61693386291,10,36)` 返回 `scandir`，`base_convert(2146934604002,10,36)` 返回 `readfile`。
- PHP 允许对任意返回字符串的表达式直接加 `(...)` 调用（表达式函数调用），不需要 `$` 变量前缀，从而避开对 `$` 的过滤。
- 斜杠等标点无法用 36 进制构造，用 `chr(47)` 生成；`hex2bin(dechex(47))` 是等价写法（十进制转十六进制字符串再转回 ASCII）。
- 为什么成立：黑名单只匹配输入里的字面字符，而函数名和路径是运行时由数字计算出来的，输入中不出现引号、方括号和目标字符串，规则失配。

## 触发条件

- 用户输入经不完整的字符黑名单过滤后进入 eval/assert 等代码执行点。
- 黑名单拦截引号、方括号、`$` 等字面量字符，但未禁用 base_convert、chr、hex2bin、dechex 等函数，也未限制变量/表达式函数调用。
- 目标函数（scandir/readfile）未被 disable_functions 禁用。

## 利用步骤

1. 从源码/报错确认黑名单字符集与 sink（如 `eval('echo '.$str.';')`）。
2. 计算目标函数名的十进制表示（36 进制）：scandir=61693386291，readfile=2146934604002，文件名如 f1agg=25254448；标点用 chr() 构造。
3. 列目录：`var_dump(base_convert(61693386291,10,36)(chr(47)))`。
4. 读取文件：`var_dump(base_convert(2146934604002,10,36)(chr(47).base_convert(25254448,10,36)))`，多段字符串用 `.` 拼接。
5. 若 WAF 还按参数名拦截，可组合参数名前导空格技巧（见关联）。

## PoC

```text
var_dump(base_convert(61693386291,10,36)(chr(47)))
var_dump(base_convert(2146934604002,10,36)(chr(47).base_convert(25254448,10,36)))
```

第一条等价 `scandir('/')` 列出根目录（原文由此找到 f1agg）；第二条等价 `readfile('/f1agg')` 读出 flag。本地 PHP 7.3.4 已验证两个 base_convert 的返回值与表达式函数调用语法（`scandir('/')` 返回数组）。

## 变体与关联

- `hex2bin(dechex(47))` 等价 `chr(47)`；也可用 `chr()` 逐字符拼接函数名（base_convert 被拦时）。
- 关联：[[web-php-rce-chr-concat-variable-function-blacklist-bypass]]（chr 拼接绕过函数名黑名单）、[[web-php-rce-no-alnum-bitwise-or-string-construction]]、[[web-php-rce-no-alnum-self-increment-variable-function]]（无字母数字构造家族）、[[web-php-param-name-leading-space-waf-bypass]]（参数名层绕过）。
- 边界：eval 被移除、disable_functions 禁用目标函数、或黑名单同时拦截 `(`、`)`、`,`、数字时，本手法失效。

## 检测与防御

- 检测：输入中出现 `base_convert(` 且第二参数为 10、第三参数为 36；`chr(` 加数字、`hex2bin(dechex(` 组合；表达式后紧跟 `(` 的调用形态。
- 防御：不用 eval 执行用户输入；黑名单不是安全边界，改用白名单/结构化解析；disable_functions 禁用 scandir/readfile 等敏感函数与构造原语；部署 RASP 拦截动态函数调用。
