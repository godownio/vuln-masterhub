---
id: web-php-rce-file-put-contents-array-param-weak-type-regex-bypass-webshell
title: PHP 数组传参绕过内容白名单正则写 webshell：拼接时数组弱类型转成 'Array' 命中 [ _a-zA-Z0-9]+，file_put_contents 第二参数收数组再把元素连接写入
type: scenario
domain: web
path: web/php/rce
technique: php-array-to-string-preg-match-file-put-contents-webshell
tags:
- web
- php
- type-juggling
- array-parameter
- regex-bypass
- file-put-contents
- webshell
- rce
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1512
  verified_at: '2026-12-22T07:09:06+08:00'
  notes: 已对照原文核对：is_valid 中 title . content 拼接后 preg_match 白名单、content[] 数组弱类型转 'Array' 通过校验、file_put_contents 第二参数收数组连接元素写入的链条与原文 PHP 代码及 POST 请求一致；同类 preg_match(数组) 返回 false 绕过内容 WAF 的片段亦来自原文；PHP 8 TypeError 属补充版本边界；11 张外链图未本地化，未复跑。
url: /docs/web/php/rce/web-php-rce-file-put-contents-array-param-weak-type-regex-bypass-webshell/
draft: false
kb_aliases:
- file_put_contents 数组绕过
- PHP 数组转字符串 Array
- 数组参数绕过正则
- 弱类型绕过内容白名单
- preg_match 数组返回 false
- file_put_contents 第二个参数 数组
---

## 一句话结论

PHP 写文件接口若先做 `$title . $content` 拼接再对结果跑只允许 `[ _a-zA-Z0-9]+` 的白名单正则、最后 `file_put_contents($filename, $content)`，由于 PHP 弱类型：把 `content` 以数组形式提交（`content[]=<?php&content[]=%0aphpinfo();`）时，数组参与字符串拼接被转成字面量 `Array`，与 title 拼出的字符串照样命中正则；随后 `file_put_contents` 的第二个参数允许是数组，会按顺序把元素连接成字符串写入文件，于是可写入 `<?php ...?>` 内容得到 webshell。

## 原理

- **第一处弱类型：数组转字符串 `Array`**：`$data = $title . $content;` 中 `$content` 是数组时，PHP 做字符串拼接会把数组强转成字符串 `Array`（同时 Notice: Array to string conversion）；结果如 `s` . `Array` = `sArray`，仅含字母，满足 `preg_match('|\A[ _a-zA-Z0-9]+\z|is', $data)` 的白名单规则，校验通过。
- **第二处弱类型/特性：`file_put_contents` 接受数组**：PHP 文档说明 `file_put_contents($filename, $data)` 的 `$data` 可以是字符串、数组或流资源；传入数组时元素会被依次连接（相当于无分隔符 implode）再写入文件。因此 `content[]=<?php`、`content[]=%0aphpinfo();` 会写成 `<?php\nphpinfo();`，尽管单个元素含 `<`、`?`、`;` 等被正则禁掉的字符。
- **为什么整条链成立**：校验检查的是“拼接后的字符串”与“标量字符串”，而真正写入的是数组参数；攻击者让 `$title` 保持为合法文件名（如 `s`，最终文件名 `{$dir}{$title}.php`），把恶意内容全部放到 `content[]` 元素里，校验与写入看到的是两种不同形态的数据。
- **同类 WAF 绕过**：对“先 `preg_match` 检查内容字符集、再 `file_put_contents` 写内容”的代码，若 `preg_match` 的 subject 是数组，会返回 `false` 并报 warning（`expects parameter 2 to be string, array given`），`if (preg_match(...)) die(...)` 不触发，`file_put_contents` 再把数组元素拼接写入——原文给出这种基于文件内容的 WAF 片段，说明该特性在实战中也可绕过按内容匹配的防护。
- **版本边界**：数组转字符串 `Array` 与 `file_put_contents` 数组连接在 PHP 5/7 均成立；`preg_match(数组)` 在 PHP 8 会抛 TypeError（在 PHP 5/7 返回 false），以目标版本为准；若代码对参数做了 `is_string` 检查或 `file_put_contents` 前 `implode` 后再次校验，则绕过不成立。

## 触发条件

- PHP 应用把用户可控的 `title`/`content`（或同类文件名+内容参数）拼成字符串后做白名单正则校验（只允许字母数字下划线空格等）；
- 校验后调用 `file_put_contents(文件名, 内容)` 且未对内容做 `is_string`/类型强校验；
- 写入目录在 Web 可访问路径且文件名可控为 `.php`（或可被包含）；
- 请求以数组形式提交参数（`content[]=`）能被 PHP 解析为数组（`$_GET`/`$_POST` 自动支持）；
- 目标是 PHP 5/7（或所用 `preg_match(数组)` 语义对应的版本）。

## 利用步骤

1. 审计源码：找到形如 `$data = $title . $content; preg_match('|\A[ _a-zA-Z0-9]+\z|is', $data)` 的校验与后面的 `file_put_contents("{$dir}{$title}.php", $content)`。
2. 确认 `title` 可为合法字母（如 `s`），`content` 未强制字符串，文件名最终为 `<title>.php`。
3. 把 `content` 以数组提交：`content[]=<?php`、`content[]=%0aphpinfo();`（任意多元素，会被按序连接）。
4. 发送 POST，如 `title=s&content[]=<?php&content[]=%0aphpinfo();`；校验阶段拼接得到 `sArray` 通过正则，写入阶段元素连接成 `<?php\nphpinfo();` 落到 `s.php`。
5. 访问 `/s.php` 执行；若代码有沙盒/函数禁用，改用可用函数读取目标数据（原文最后调用 `show_flag()`）。
6. 同类 WAF 变体：对 `preg_match(..., $text)` 只拦 `<>?` 后再 `file_put_contents('config.php', $text)` 的代码，同样把 `text` 作为数组参数提交让 `preg_match` 返回 false 后写入。

## PoC

原文的利用请求（字段为 `title` 与数组 `content[]`；Host 等用占位符）：

```http
POST /i.php HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded
Content-Length: 49

title=s&content[]=<?php&content[]=%0aphpinfo();
```

写入效果：`file_put_contents("<dir>/s.php", ["<?php", "\nphpinfo();"])` → `<dir>/s.php` 内容为 `<?php\nphpinfo();`。

原文给出的“文件内容 WAF”同类片段（数组 `text` 让 `preg_match` 不拦后写文件）：

```php
<?php
$text = $_GET['text'];
if(preg_match('[<>?]', $text)) {
    die('error!');
}
file_put_contents('config.php', $text);
```

说明：上述 `preg_match` 第二参数可为数组，PHP 5/7 下会警告并返回 false，`die` 不执行；PHP 8 下会抛 TypeError，需按版本判断。

## 变体与关联

- 变体（数组转 `Array` 的其它利用）：任何把用户输入当字符串做正则/黑白名单、却会接收数组的地方都可能被 `Array` 字样绕过（如用 `Array` 通过“必须为字母”的正则、用数组参与哈希/比较等）；参见 [[web-php-array-gt-int-empty-array-param-gate-bypass]]（数组与整数比较绕过数值门禁）、[[web-php-array-null-strict-compare-varvar-assert-string-injection]]（数组参与字符串比较/断言的另一弱类型利用）。
- 变体（只要求过内容过滤）：数组提交让 `preg_match` 返 false 即可过基于内容的 WAF，再借 `file_put_contents` 的数组连接落盘。
- 变体（`file_put_contents` 参数可控）：若文件名也可控并可路径穿越，可将内容写到其它可执行位置。
- 关联 [[web-php-rce-no-alnum-array-string-boolean-index-self-increment]]：同样利用 `[]` 转 `Array` 构造字符串，但那条卡用于无字母数字 webshell 的字符来源，本卡是利用它过白名单正则并配合 `file_put_contents` 数组参数写文件。
- 边界：参数被 `is_string`/`is_array` 校验、写入前再次正则、写入目录禁用脚本执行、PHP 8 下 `preg_match(数组)` 抛异常时链失效。

## 检测与防御

- **防御**：对参数先做 `is_string()` 强制类型（或 `(string)` 转换前拒绝数组）；白名单校验与写入使用同一份“已校验的字符串”（先校验后写入同一变量，不要校验拼接串却写入原始数组）；`file_put_contents` 内容参数前 `implode` 并按字符串校验；写入目录禁止 PHP 执行；文件名用服务端生成。
- **检测**：请求参数出现 `[]` 形式且值包含 `<?`、`phpinfo`、`eval`、`system` 等，结合写文件接口访问日志；应用日志中的 `Array to string conversion` / `preg_match(): Argument #2 ($subject) must be of type string, array given` 警告；Web 目录出现新 `.php` 文件后短时间内被访问。
