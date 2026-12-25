---
id: ctf-web-php-switch-loose-compare-numeric-prefix-require-traversal
title: PHP7 switch 弱比较分派 + 数字前缀穿越串："2/../flag" 同时命中 case 2 与 require 路径穿越
type: scenario
domain: ctf
path: ctf/web
technique: php-switch-loose-compare-leading-numeric-path-traversal-require
tags:
- ctf
- web
- php
- type-juggling
- switch
- path-traversal
- require
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1122
  verified_at: '2026-12-13T05:46:18+08:00'
  notes: 已对照原文源码与4张图片核对；which=2/../flag 在 PHP7 弱比较命中 case 2、require 拼接后词法折叠为 cwd/flag.php 的机制正确（已修正原稿上一层表述），原题通过且回显 flag，标题别名正文无比赛名
url: /docs/ctf/web/ctf-web-php-switch-loose-compare-numeric-prefix-require-traversal/
draft: false
kb_aliases:
- switch 弱比较绕过
- 2/../flag
- 数字前缀路径穿越
- require_once 拼接路径穿越
- leading numeric string switch
---

## 一句话结论

当代码用 `switch($x)`（松散比较）把用户输入分派到数字 case，进入分支后又把同一个 `$x` 拼进 `require_once $x.'.php'` 之类的路径时，传入 `2/../flag` 这一个字符串即可同时满足两件事：PHP 7 在 case 比较时把前导数字字符串 `2/../flag` 转成数字 2 命中 `case 2`；随后路径拼接得到 `2/../flag.php`，PHP 在打开文件前按词法折叠 `..` 得到当前目录下的 `flag.php`，实现路径穿越包含。

## 原理

- **switch 用松散比较**：PHP 的 `switch` 等价于对每个 case 做 `==`。PHP 7 中 int 与字符串比较时，字符串若是"前导数字"形式（leading numeric，如 `"2abc"`、`"2/../flag"`），会取前导数值参与比较；因此 `2 == "2/../flag"` 为 true，进入 `case 2`。
- **同一个字符串继续被当作路径**：分支内 `require_once $which.'.php'` 把原字符串拼成 `2/../flag.php`。PHP 的普通文件流在打开前会做路径规范化（`expand_filepath` 词法折叠 `..`，不要求中间目录 `2` 真实存在），结果等价于 `<cwd>/flag.php`，从而包含当前工作目录下的目标文件（本例 flag.php 与被包含脚本同目录；中间目录 `2` 无需真实存在）。
- **双重身份是关键**：字符串既要"数字上等于 2"（骗过 switch），又要"路径上指向 ../flag"（完成穿越）。`2/../flag` 恰好同时满足；纯 `../flag` 不含前导数字，命中不了数字 case；纯 `2` 能命中 case 但穿越不了。
- **版本边界**：PHP 8 收紧了数字与非数字字符串的 `==`（`"2/../flag"` 不再等于 2），本手法只在 PHP 7.x 成立；switch 无法用 `===`，代码若要安全必须改用 `if`/`match` 或先做白名单。

## 触发条件

- 目标运行 PHP 7.x。
- `switch($x)` 的 case 是数字（0/1/2…），且分支内把 `$x` 拼接进 `require`/`include`/文件路径。
- 用户可控制 `$x`，且 URL 查询参数允许 `/`（默认允许，无需编码）。
- 目标文件相对当前脚本目录存在（如 `flag.php` 在 web 根，`2/../flag.php` 折叠后指向它）。

## 利用步骤

1. 审计源码：确认 `switch($which)` 无严格比较，且命中分支后 `require_once $which.'.php'`（或类似拼接）。
2. 构造"前导数字 + 穿越"串：`2/../flag`（数字部分与目标 case 一致，`/../` 后接目标文件名）。
3. 提交 `?which=2/../flag`；switch 命中 case 2，require 打开 `2/../flag.php`（折叠为 `./flag.php`）。
4. 目标文件被包含后，若其内容为 PHP 或内部变量 `$flag` 被 echo，即可取得 flag；必要时调整穿越层数（`2/../../flag`）或数字前缀（`1/../flag`）匹配不同 case。

## PoC

```http
GET /?which=2/../flag HTTP/1.1
Host: target
```

对应的脆弱代码形态：

```php
switch ($which) {
    case 0:
        print('QAQ');
    case 1:
    case 2:
        require_once $which . '.php';   // "2/../flag" => "2/../flag.php" => "./flag.php"
        echo $flag;
        break;
    default:
        echo 'Hacker NoNoNo!';
}
```

## 变体与关联

- **数字前缀的等价形式**：`2/./../flag`、`2//../flag`、`2/..%2fflag`、`02/../flag`（前导 0 仍是数字）、科学计数法 `2e0/../flag`（PHP 7 视为 2）。
- **同类松散比较数字门**：`in_array($x, [0,1,2])`、`array_search`、`$x == 2` 后拼路径，都可套用"leading numeric + 路径后缀"的双身份串，见 [[web-php-scientific-notation-numeric-gate-bypass]] 与 [[web-php-intval-base0-octal-numeric-gate-bypass]]。
- **PHP 版本差异**：PHP 8 下该串不再等于 2，需寻找 `match`/`if` 的其他缺陷；PHP 7 与 8 的比较语义差异本身就是常见的出题点。
- **与弱比较读文件的组合**：弱比较入口配 `php://filter` 读源码的思路见 [[ctf-web-php-weak-compare-php-filter-data-wrapper]]。

## 检测与防御

- **检测**：URL 参数中出现"数字 + `/../`"形态的路径串；日志里 `switch` 后紧跟 require 的入口被传入带 `/` 的值；文件包含告警指向非常规相对路径。
- **防御**：不要用 `switch`/松散比较做安全分派，改用 `match`（PHP 8）或 `if ($x === 2)`；对 `$x` 做白名单并映射到固定文件（`['a'=>'a.php']`），绝不把用户输入拼进 include/require 路径；拼接前用 `realpath` 校验目标仍在允许目录内。
