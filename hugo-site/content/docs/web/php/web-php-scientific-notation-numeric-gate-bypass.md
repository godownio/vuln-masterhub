---
id: web-php-scientific-notation-numeric-gate-bypass
title: PHP 数值网关绕过：科学计数法长尾数同时通过 is_numeric、松散等于目标值与禁用数字的字符串检查
type: scenario
domain: web
path: web/php
technique: php-scientific-notation-loose-compare-bypass
tags:
- php
- type-juggling
- loose-comparison
- is-numeric
- scientific-notation
- float-rounding
- blacklist-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1070
  verified_at: '2026-12-11T18:14:43+08:00'
  notes: 已对照原文及34张图核对；easy_code三个门禁代码(img20)与payload 6.6699999...e2、php://filter/convert.iconv.utf-8.utf-16le/resource=read.php、Cookie pass=admin、flag回显(img21/22)均一致；浮点ulp与strval语义描述正确。跳过项逐题复核：easy_flask SSTI、file_copy CVE-2024-2961(两张专用卡)、easy_ser hexdump ASCII列POP写马(专用卡标题即同链)、easy_php正则含f1ag而非flag的残缺黑名单、Weevil自定义XOR+gzip流量解密卡、bkcrack/zsteg取证卡均存在且覆盖；MISC/Crypto谜题无新可复用手法。dedup最近邻为0e/数值前缀等不同变体，本卡为新原语
url: /docs/web/php/web-php-scientific-notation-numeric-gate-bypass/
draft: false
kb_aliases:
- is_numeric 科学计数法绕过
- 6.66999e2 绕过 667
- PHP 松散比较浮点舍入
- strpos 禁用数字绕过
- PHP 数字门禁绕过
---

## 一句话结论

当 PHP 入口同时要求 `is_numeric($x)` 为真、`$x != 667` 为假（松散比较）、且 `strpos(strval($x), '7') === false`（字符串里不能出现数字 7）时，提交 `6.66999999999999999999999999999999999999999e2` 可同时满足三者：is_numeric 接受科学计数法字符串；松散比较把数字字符串转成 double，长尾数舍入后恰好等于 667.0；而 `strval()` 返回的还是原始字符串，字面量里不含数字 7。

## 原理

- **is_numeric 接受科学计数法**：PHP 的 `is_numeric` 认可十进制小数与 `e/E` 指数形式（如 `6.66e2`），不要求是纯数字串。
- **松散比较按数值进行**：数字字符串与整数用 `==`/`!=` 比较时，字符串被转换成数值；`6.66999…9e2` 等于 666.999…，与 667 的差远小于 double 在 667 附近的 ulp（约 1.1e-13），按最近舍入得到 667.0，因此 `$x != 667` 为假。
- **strval 保留原始字面量**：`$_GET` 取到的值仍是字符串，`strval($x)` 原样返回提交的字符串；攻击者用指数形式把目标值写成不以禁数字面出现的表达式，绕过 `strpos`/正则数字黑名单。
- **用途**：这类组合常出现在"数字门禁 + 后续危险分支"的代码里；通过门禁后攻击者进入实际利用路径（本案随后用 `php://filter/convert.iconv.utf-8.utf-16le/resource=read.php` 绕过 include 关键字黑名单并让源码以文本输出）。
- **同族语义**：`in_array` 非严格模式、`switch` 松散比较、`array_search` 等都与 `==` 使用同一套比较规则；0e 开头魔数、"数字前缀"等也是同一弱比较家族的变体。

## 触发条件

- PHP 应用以"is_numeric + 松散 `==`/`!=` 目标值 + 字符串字面检查（strpos/正则禁数字/关键字黑名单）"的组合做校验；
- 攻击者输入以字符串类型进入比较（`$_GET`/`$_POST` 默认如此）；
- 目标比较值为整数/数字，PHP 版本按数值比较数字字符串（PHP 7/8 均如此）。

## 利用步骤

1. 分析校验条件：is_numeric、`==`/`!=` 的目标值、strpos/regex 禁用的字符。
2. 构造科学计数法字面量：取目标值 T，写成 `m e2` 形式的十进制展开，使其 double 舍入等于 T，且字面量不含被禁字符。
3. 提交该值通过数字门禁。
4. 在后续参数（如 include 的文件名）继续做其它过滤绕过，进入实际危险分支。

## PoC

```http
GET /gogogo.php?ctfer=6.66999999999999999999999999999999999999999e2&file=php://filter/convert.iconv.utf-8.utf-16le/resource=read.php HTTP/1.1
Host: target
Cookie: pass=admin
```

`ctfer` 通过 `is_numeric`、`!= 667`、无 `7` 三重检查后进入 include 分支；`php://filter/convert.iconv.utf-8.utf-16le/resource=read.php` 不含被禁子串，且 UTF-16LE 编码使 `<?php` 起始标记失效，源码以文本输出泄露。

## 变体与关联

- 关联：[[web-php-loose-numeric-prefix-score-bypass]]（数值前缀松散比较）、[[web-generic-auth-php-md5-magic-hash-pair-double-verify]]（0e 弱比较）、[[web-php-json-encode-inf-false-jsondecode-null-strict-bypass]]（PHP 数值/JSON 边界）、[[web-php-file-inclusion-php-filter-insert-bypass]]（本案后续 php://filter 读源码手法）。
- 变体：被禁数字不同时调整尾数与指数；`in_array`/`switch` 非严格比较同样受影响；`is_numeric` 也接受前导空白与 `+` 号。
- 边界：目标改用 `===`、`ctype_digit`、`filter_var(..., FILTER_VALIDATE_INT)` 或强转后白名单，本绕过失效。

## 检测与防御

- 数值校验应使用 `filter_var($v, FILTER_VALIDATE_INT)`、`ctype_digit` 并配合强类型比较（`===`）；
- 不要以"is_numeric + 松散比较 + 字符黑名单"的组合作为安全边界；
- 审计时重点看 is_numeric 与 `==` 混用、以及对数字的 strpos/正则检查——攻击者可用指数形式重写同一个数值。
