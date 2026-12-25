---
id: web-php-rce-no-alnum-array-string-boolean-index-self-increment
title: 写文件内容只留符号时：用 `[]` 转 'Array'、布尔比较结果作下标取 r/a 并自增，构造无字母数字的 file_get_contents 调用
type: scenario
domain: web
path: web/php/rce
technique: php-symbol-only-array-string-boolean-index-self-increment
tags:
- php
- no-alnum
- webshell
- self-increment
- array-string-cast
- filter-bypass
- rce
- file-read
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1254
  verified_at: '2026-12-14T14:32:08+08:00'
  notes: 已对照原文核对：内容白名单正则、[] 转 Array、布尔下标取 r/a、自增拼 file_get_contents 与原文 payload 一致；payload 未本机重放。
url: /docs/web/php/rce/web-php-rce-no-alnum-array-string-boolean-index-self-increment/
draft: false
kb_aliases:
- 无字母数字 webshell
- $_=[] 转 Array
- 布尔下标取字符
- 短标签分隔语句
- 符号白名单绕过
- 自增构造函数名
---

## 一句话结论

当写文件接口对内容做字符白名单、只放行 `< > ! @ # $ % ^ & * _ ? + . - \ ' " = ( ) [ ] ;` 等符号（字母、数字、`{}`、`/` 全部被替换）时，可以用 `<?=` 短标签分隔语句，用 `$_=[]` 加 `@"$_"` 得到字符串 `Array`，再用布尔比较结果作下标取出 `r`、`a`，靠 `$_++` 自增逐字符拼出 `file_get_contents` 和 `flag.php`，最后以 `$_____($__)` 调用读取 flag。

## 原理

- **数组转字符串**：`$_=[]` 是空数组，`@"$_"` 抑制 notice 并把数组转成字符串 `"Array"`，于是 `$_` 变成一个由字母组成的字符串，且构造过程不含任何字母数字。
- **布尔值当数组下标**：`'!'!='@'` 为 `true`，作为下标时转成整数 1，`$_['!'!='@']` 取到 `Array` 的第 2 个字符 `r`；`('!'=='!')+('!'=='!')+('!'=='!')` 为 `3`，`$_[...]` 取到第 4 个字符 `a`。
- **字符串自增**：PHP 对字符串支持 `++`，`'a'++` 依次得到 `b`、`c`……`z`；把变量重置为 `'a'` 后累加固定次数，就能得到任意小写字母，无需在输入里写字母。
- **短标签分隔**：`<?=expr?>` 等价于 `echo expr;`，在 payload 里用 `?><?=` 分隔多条语句，避免依赖被过滤的字符（原文做法）。
- **最终调用**：用上述原语逐字符拼出函数名 `file_get_contents` 和参数 `flag.php`（`.` 可直接用 `$_="."` 字面量拼接），再以 `$变量名(参数)` 形式调用；`<?=` 保证 `$`、`(`、`)` 等都在白名单内。
- **为什么成立**：过滤按「输入中出现的字面字符」判定，而函数名和参数是运行时由布尔值、自增等运算构造出来的，输入里始终不出现字母和数字，规则失配。

## 触发条件

- 写文件/保存内容接口对内容做字符白名单（只保留符号），其余字符被替换或删除。
- 存在 include/执行写入文件的位置。
- PHP 支持 `<?=`（PHP 5.4 起始终可用）与字符串自增（PHP < 8.3 的字符串递增行为；8.3+ 对非字母数字字符串的 `++` 行为有变化，需按版本验证）。

## 利用步骤

1. 从源码确认内容过滤正则，列出允许字符集合（本例允许 `<>!@#$%^&*_?+.-\\'"=()[];`）。
2. 用写文件功能保存内容为无字母数字 payload 的文件（如 `test`）。
3. 通过文件包含点触发该文件执行，读取 `flag.php` 源码/内容。
4. 若需多次执行，把参数改为 `$_GET`/`$_POST` 取值（需额外构造下划线字母组合）。

## PoC

构造骨架（`<?=` 分隔语句，所有字面字符都在白名单内）：

```text
<?=$_=[]?>                          // 空数组
<?=$_=@"$_"?>                       // "Array"
<?=$___=$_['!'!='@']?>              // 'r'  (true -> 1)
<?=$____=$_[('!'=='!')+('!'=='!')+('!'=='!')]?>   // 'a' (3)
// 以 $____ 为起点，$_=$____; $_++; ... 累加得到各字母，逐个拼进 $__
// 拼出 "file_get_contents" 后存到 $_____；再拼出 "flag.php" 存到 $__
<?=$_____($__)?>                    // file_get_contents('flag.php')
```

原文 payload 即按此思路把函数名逐字符拼出（未在本机重放；原文在目标上执行成功并读到 `flag.php` 内容）。

## 变体与关联

- 变体：`'!'!='@'` 可用其它不等比较替代取 1；取 `a` 也可用 `('!'=='!')+('!'=='!')+('!'=='!')` 之外的等值表达式。
- 关联：同族无字母数字构造——[[web-php-rce-no-alnum-self-increment-variable-function]]（自增 + 变量变量）、[[web-php-rce-no-alnum-array-literal-false-index-call]]（`[~X][!0xFF]` 取函数名）、[[web-php-rce-no-alnum-bitwise-not-chinese-char]]（按位取反）、[[web-php-rce-no-alnum-xor-encoded-string-construction]]（异或）、[[web-php-rce-no-alnum-bitwise-or-string-construction]]（按位或）。
- 关联：写入点与包含点配合的文件名绕过 [[web-php-file-inclusion-windows-quote-dot-dual-path-check-bypass]]。
- 边界：内容过滤同时拦截 `$`、`[`、`]`、`(`、`)` 或 `+`；PHP 8.3+ 字符串自增语义变化；`disable_functions` 禁用 file_get_contents。

## 检测与防御

- 检测：写入内容中出现大量 `<?=`、`[]`、`!'`、`++`、`@"$_"` 组合且无字母数字；写入文件后短时间被包含访问。
- 防御：写文件接口对内容做类型/格式白名单而不是字符黑名单；写入目录禁止脚本执行；包含点改用固定白名单文件名；禁用危险函数。
