---
id: web-php-rce-mail-additional-parameters-sendmail-x-log-webshell
title: PHP mail() 第五参数注入：FILTER_VALIDATE_EMAIL 引号重叠绕过 + escapeshellarg/escapeshellcmd 二次转义，注入 sendmail -X 把含 PHP 代码的日志写进 web 目录
type: scenario
domain: web
path: web/php/rce
technique: mail-fifth-param-sendmail-option-injection-x-log-webshell
tags:
- php
- mail
- command-injection
- escapeshellarg
- escapeshellcmd
- filter-validate-email
- webshell
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T19:55:15+08:00'
  notes: 已对照原文与图片核对 FILTER_VALIDATE_EMAIL 绕过、escapeshellarg/escapeshellcmd 叠加与 -X 写日志；未实测发信
url: /docs/web/php/rce/web-php-rce-mail-additional-parameters-sendmail-x-log-webshell/
draft: false
kb_aliases:
- mail 第五参数命令注入
- mail() -X 写日志 getshell
- FILTER_VALIDATE_EMAIL 绕过
- escapeshellarg escapeshellcmd 双重转义
- sendmail 参数注入
---

## 一句话结论

代码对发件地址先 `filter_var($email, FILTER_VALIDATE_EMAIL)` 再 `escapeshellarg()`，然后作为 mail() 第五个参数 `"-f".$from` 传入。`FILTER_VALIDATE_EMAIL` 可用「引号重叠/双引号内转义空格」构造如 `"aaa'aaa"@example.com` 的地址通过校验；而 mail() 内部会对第五参数再执行 escapeshellcmd，escapeshellcmd 把 escapeshellarg 产生的 `\'` 中的反斜杠再转义成 `\\`，引号配对被打乱，攻击者可在地址中夹带 sendmail 选项，例如 `-X /var/www/html/rce.php` 让含邮件正文（可含 `<?php phpinfo(); ?>`）的日志写入 web 目录并执行。

## 原理

- **过滤器缺陷**：`FILTER_VALIDATE_EMAIL` 的底层正则允许双引号本地部分中嵌套单引号/转义空格，`"aaa'aaa"@example.com` 这类地址能通过校验。
- **转义叠加**：应用调用 `escapeshellarg($email)` 得到 `'"aaa'\''aaa"@example.com'`（单引号包裹 + `'\''` 转义）；PHP mail() 把第五参数交给 shell 前会调用 `php_escape_shell_cmd()`（等价 escapeshellcmd），后者把其中的 `\` 再转义为 `\\`，使原本用于转义单引号的 `\'` 变成「字面反斜杠 + 未转义单引号」——引号配对失效，shell 重新切分参数。
- **注入选项**：破坏引号后，攻击者在邮箱串中加入空格分隔的 sendmail 选项。`-X <file>` 指示 sendmail 把完整的 SMTP 会话日志写入指定文件，日志内容包含邮件正文；把正文写成 `<?php phpinfo(); ?>`，日志文件落到 web 目录即可执行。
- **其它选项**：`-OQueueDirectory=/tmp`、`-f` 等也可以注入以改变行为；也可用 `-X` 直接覆盖/写入任意可写路径。
- 该链成立的关键是两个函数叠加顺序（应用 escapeshellarg → mail 内部 escapeshellcmd），单独一个函数通常不产生注入。

## 触发条件

- PHP 应用调用 `mail($to,$subject,$message,$headers,$additional_parameters)`，且第五参数包含用户可控的邮箱/字符串。
- 发件地址经过 `FILTER_VALIDATE_EMAIL` + `escapeshellarg` 处理（常见于自写邮件类）。
- 运行环境使用 sendmail 兼容 MTA，支持 `-X` 选项，且 web 目录可写。
- 邮件正文可由攻击者控制（否则需借助其它可控日志内容写入 PHP 代码）。

## 利用步骤

1. 抓取发信请求，确认 `from` 进入 mail() 第五参数（形如 `-f<from>`）。
2. 构造通过 FILTER_VALIDATE_EMAIL 的带引号地址，并在其中夹带空格与 `-X <web 路径>`、必要时 `-OQueueDirectory=/tmp`；头部/正文写入 `<?php ... ?>`。
3. 触发发信，观察目标路径生成日志文件；访问该文件执行 PHP。
4. 若 `-X` 的路径不可写，可尝试覆盖已有日志/临时文件，或改用其它 sendmail 选项。

## PoC

```php
$options = '-OQueueDirectory=/tmp -X /var/www/html/rce.php';
mail($to, $subject, '<?php phpinfo(); ?>', $headers, $options);
```

```text
# 发信成功后 /var/www/html/rce.php 内容（会话日志）含邮件正文：
... <<< Subject: Hello Alice!
... <<< <?php phpinfo(); ?>
... <<< [EOF]
```

攻击者地址在拼接后使 shell 把 `-X /var/www/html/rce.php` 当作 sendmail 参数（地址需通过 FILTER_VALIDATE_EMAIL，如带引号/单引号重叠的本地部分）。

## 变体与关联

- 变体：不写文件而注入 `-X /proc/self/fd/…`、结合 `-OQueueDirectory` 改变队列位置；也可通过 `-f` 覆盖发件人以伪造邮件。
- 关联：PHPMailer CVE-2016-10033 类 `-f` 注入、命令参数注入卡；核心是「过滤器只校验语义 + shell 转义被叠加破坏」。
- 边界：mail() 直接用 SMTP（如 Windows 无 sendmail）时不成立；应用只传四个参数、或对第五参数白名单/不允许用户控制发件地址时失效。

## 检测与防御

- 检测：发件地址中出现引号、空格、`-X`、`-O`；web 目录出现 sendmail 日志特征文件（`<<< To:`、`[EOF]`）；邮件正文含 PHP 代码。
- 防御：不要把用户输入拼进 mail() 第五参数；必须用时去掉 `-f` 前缀并对地址做严格白名单（只允许 `user@host` 字符集），避免叠加 escapeshellarg/escapeshellcmd；使用 SMTP 库发信；web 目录不可写、MTA 禁用 `-X`/限制队列目录。
