---
id: web-generic-perl-format-string-n-write-loose-compare-bypass
title: Perl 口令校验绕过：用户可控 printf 格式串的 %n 把已打印字节数（0）写进口令变量 + == 数值比较把任意非数字串当 0
type: scenario
domain: web
path: web/generic
technique: perl-format-string-n-write-loose-numeric-compare
tags:
- perl
- format-string
- type-juggling
- auth-bypass
- web
- printf
- n-specifier
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1301
  verified_at: '2026-12-15T11:02:15+08:00'
  notes: 已对照原文核对；原文 Perl 示例（printf("%n ...", ) 写 0、== 数值化把 "secret pass" 当 0）与卡片一致，卡片还如实注明即使不用 %n 直接传字符串 "0" 也成立（原文已述）；4 张图（01 标题、02 gcc invalid operands、03 JS 字符串不可变、04 C printf %s）均读取；本篇为跨语言科普译文的语言特性原理卡，无真实站点实测，卡片 confidence=medium 合理；dedup 20 候选全 new 且最高非自身候选为 C/PWN 栈上格式串利用，不同语言不同机制；路径 web/generic 合法、domain=web 一致、无 sources 字段、无 CTF/比赛名、非组件类无版本字段。
url: /docs/web/generic/web-generic-perl-format-string-n-write-loose-compare-bypass/
draft: false
kb_aliases:
- Perl 格式字符串漏洞
- Perl %n 写变量
- Perl 松散比较绕过
- Perl == 类型混淆
- printf format string Perl
- 密码匹配绕过 Perl
---

## 一句话结论

Perl 里若把用户可控字符串当 `printf`/`sprintf` 的格式串（`printf($fmt, $password)`），可用 `%n` 把「已打印字节数」写进后续变量——格式串以 `%n` 开头时写入 0，把 `$password` 变成整数 0；而 Perl 的 `==` 是数值比较，任意非数字字符串（如真实口令 `"secret pass"`）在数值上下文都按 0 处理，于是 `$databasePassword == $password` 成立，口令校验被绕过（甚至不需要 %n：直接传字符串 `"0"` 也相等）。

## 原理

- **Perl `printf` 的 `%n`**：`%n` 不输出字符，而是把「到目前为止已打印的字节数」写入对应参数（要求参数是可写变量）。示例：
  ```perl
  $str = "This is a string";
  printf("AAAAAAAAAAAAAAAAAAAAAAAA%n\n", $str);
  print($str); # 24 —— 打印了 24 个 A
  ```
  若格式串以 `%n` 开头：`printf("%n...", $password)` 会把 0 写进 `$password`。
- **Perl `==` 的数值化**：`==` 把两侧当数字比较；无法解析为数字的字符串取 0（伴随 warning）。`"secret pass" == 0` 为真。
- **组合**：代码用 `$databasePassword == $password`（而不是 `eq`）比较口令时，若 `$password` 被 %n 写成 0（或攻击者直接提交字符串 `"0"`），真实口令 `$databasePassword` 数值化为 0，两边相等 → 打印 "Password matches" 放行。
- **对比其他语言**：PHP 的 `printf` 对说明符多于参数会中止（不直接暴露 %n 栈读）；Ruby 同理检查参数数量；Lua 不支持 %n；Java 的 %n 是换行符（不同语义）；Python 的 % 格式化不支持 %n。Perl 是少见的「Web 语言里 %n 真能写变量」的例子。
- 文章原文还提到：该手法也可用于更改变量值（不一定是用户可控输入），导致潜在可利用行为。

## 触发条件

- Web 应用使用 Perl（CGI/Plack/mod_perl 等），且把请求参数当格式串传给 `printf`/`sprintf`（`printf($user_input, ...)` 而非 `printf("%s", $user_input)`）。
- 口令/权限判断使用 `==` 数值比较（而非 `eq` 严格字符串比较）。
- 攻击者能控制格式串或直接传口令参数（传 `"0"` 即可利用 `==` 的数字化）。

## 利用步骤

1. 找到 `printf($user_controlled, $var)` 形式：格式串含 `%n` 时可写进后续参数。
2. 构造以 `%n` 开头的格式串（如 `%n` 或 `%nAAAA`），使 `$password` 被写入 0（已打印字节数 0）。
3. 后续 `$databasePassword == $password`：`$databasePassword`（非数字串）→ 0，`$password`=0 → 相等 → 通过校验。
4. 若没有可控格式串但校验用 `==`：直接提交 `password=0` 同样让两边数值相等。

## PoC

```perl
$databasePassword = "secret pass"; #unknown to attacker
$password = "A password";          #user supplied string
# ... some more code ...
printf("%n <somehow user controlled format string>", $password); # writes integer 0 into $password
# ... some more code ...
if($databasePassword == $password) {  # this will match!
        print("Password matches");
} else {
        print("Password does not match");
}
```

`%n` 写值的最小演示：

```perl
$str = "This is a string";
printf("AAAAAAAAAAAAAAAAAAAAAAAA%n\n", $str);
print($str);   # 24
```

## 变体与关联

- 变体：格式串 `%s`/`%x` 可读栈/越界数据（Perl 侧也有泄漏面）；%n 的写入值是「已打印字节数」，用前缀长度可写入任意小整数。
- 变体：PHP 也有 `==` 松散比较问题（`"secret" == 0` 在 PHP 7 为真等），但有前提差异（文章称 PHP 侧需整数/不能直接由 GET/POST 传入的类型约束）；相关 PHP 松散比较卡见 ctf/web 与 web/php 下 weak compare 主题。
- 关联：C 格式串利用（%x 栈泄漏 / %n 任意写）见 binary/pwn/format-string 大量卡片；[[web-generic-xss-tagged-template-blacklist-bypass]] 等为其他「语言特性误用」绕过。
- 边界：Perl 比较若改用 `eq` 或 `use strict` 下的数值校验、且不把用户输入当格式串，即失效。

## 检测与防御

- 防御：永远不要把用户输入当格式串——`printf("%s", $user_input)` 或直接字符串拼接输出；口令比较用 `eq`（且用常量时间比较思路）；开启 `use warnings`（非数字比较会告警）。
- 检测：审计 Perl 代码中 `printf(`/`sprintf(` 第一参数是否为变量/请求参数；请求参数中出现 `%n`、`%s`、`%x` 等格式说明符。
