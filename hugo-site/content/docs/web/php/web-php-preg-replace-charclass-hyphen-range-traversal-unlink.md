---
id: web-php-preg-replace-charclass-hyphen-range-traversal-unlink
title: PHP `preg_replace` 字符类里未转义连字符变成范围：`[^a-z.-_]` 误放行 `/` 与数字，token 拼路径穿越后 unlink 任意文件
type: scenario
domain: web
path: web/php
technique: preg-replace-charclass-hyphen-range-path-traversal
tags:
- php
- regex
- preg-replace
- character-class
- path-traversal
- unlink
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1185
  verified_at: '2026-12-13T20:03:34+08:00'
  notes: 已对照原文「正则使用不当导致的路径穿越问题」一节核对：字符类 .-_ 被解析为 0x2E-0x5F 范围放行 / 与数字、data=../../config.php 过滤后原样存活、unlink 归一化为 /config.php；已修正 PoC 入口为 action=delete&data=、路径归一化表述与倒序范围示例；未实测删除
url: /docs/web/php/web-php-preg-replace-charclass-hyphen-range-traversal-unlink/
draft: false
kb_aliases:
- preg_replace 字符类连字符范围
- 正则字符类未转义连字符
- token 路径穿越 unlink
- 正则过滤器绕过路径穿越
- char class range hyphen bug
---

## 一句话结论

用 `preg_replace("/[^a-z.-_]/", "", $token)` 想把 token 过滤成"小写字母 + 点 + 连字符 + 下划线"，但字符类里的 `.-_` 会被 PCRE 解析成 **`.`(0x2E) 到 `_`(0x5F) 的区间**——`/`(0x2F)、数字(0x30–0x39)、`:`、`@`、大写字母等全部落在该区间内被保留；攻击者提交 `../../config.php` 这类 token 原样存活，拼接进 `unlink('/tmp/tokens/'.$file)` 即构成路径穿越任意文件删除。

## 原理

- 字符类内连字符的位置决定语义：放在开头/结尾是字面量 `-`，放在两个字符之间则是**范围**。`[^a-z.-_]` 中 `a-z` 与 `.-_` 都是范围，`.-_` 覆盖 ASCII 0x2E–0x5F。
- 该类的语义是"匹配不在这些范围内的字符"，而 `preg_replace` 把这部分字符替换为空——即"删除非法字符，保留 0x2E–0x5F 与 a-z"。作者以为保留集合是 `a-z`、`.`、`-`、`_` 四个元素，实际保留集合还包括 `/`、`0-9`、`:`、`;`、`<`、`=`、`>`、`?`、`@`、`A-Z`、`[`、`\`、`]`、`^`、`_`。
- 因此 `../../config.php` 的每个字符都在保留集合里（`.`=`0x2E`、`/`=`0x2F`、数字 0x30–0x39、小写字母 a-z），过滤后完全不变；若过滤后的 token 被直接拼进文件路径（如 `unlink('/tmp/tokens/'.$file)`、`include`、`file_get_contents`），`../` 立刻生效。
- 这是"过滤器看似只允许安全字符、实际因字符类语法歧义放行了路径分隔符"的典型：根因在正则写法，与业务层的路径拼接校验缺位叠加。

## 触发条件

- 代码对用户可控的 token/文件名做 `preg_replace` 字符类过滤，且字符类中存在未转义、位置不当的连字符（或其它被误当范围的字符）。
- 过滤后的值被拼接进文件系统路径并执行 `unlink`/`fopen`/`include` 等操作，且无 `realpath` 前缀校验。
- 攻击者能用该 token 影响路径（cookie/表单/URL 参数均可）。

## 利用步骤

1. 审计 grep `preg_replace\s*\(\s*['"]/\[\^` 一类字符类过滤，检查连字符是否位于两个字符之间（形成范围）、`]`/`\` 是否被误放行。
2. 列出被保留的 ASCII 区间（本例 0x2E–0x5F + a-z），确认 `.`、`/`、数字等路径穿越所需字符是否在内。
3. 构造 `../../config.php` 一类 token 提交到使用该过滤值的接口；观察文件删除/读取/写入的位置是否跳出预期目录。
4. 若目标是删除 `install.lock` 等锁文件或配置，配合重装/二次利用扩大影响。

## PoC

```php
// 漏洞写法：想只保留 a-z . - _
$file = preg_replace("/[^a-z.-_]/", "", $_GET['data']);  // action=delete 时进入 clearToken($data)
unlink('/tmp/tokens/' . $file);
```

```http
GET /?action=delete&data=../../config.php HTTP/1.1
Host: target
```

`../../config.php` 中的所有字符都在 `.-_` 区间或 a-z 内，过滤后保持不变，最终执行 `unlink('/tmp/tokens/../../config.php')`；路径归一化为 `/config.php`，成功跳出 `/tmp/tokens/`，按需增减 `../` 可指向任意目录。

修正写法（三者其一即可消除范围歧义）：

```php
preg_replace("/[^a-z._-]/", "", $token);        // 连字符移到末尾
preg_replace("/[^a-z.\\-_]/", "", $token);      // 转义连字符
preg_replace("/[^a-z._]/", "", $token);         // 进一步收紧：只保留小写字母、点和下划线
```

字符集修正只消除范围歧义；路径拼接仍须配合 `basename()` 与 `realpath()` 前缀校验。

## 变体与关联

- **同源写法坑**：`[A-z]`（含 `[ \ ] ^ _ `` ` ``）误把大写/标点并进字母范围；`[+-*]` 这类倒序范围会因 "range out of order" 直接编译失败（写法错误立即可见）；`[\w-.]` 中类转义后的 `-` 按字面处理，但也放行 `.`。任何"字符类当集合用"的写法都可能语义漂移。
- **过滤器正确但拼接仍危险**：即使字符集正确，`..` 与 `/` 若被允许仍需路径归一化校验；`basename()`/`realpath()` 前缀检查缺一不可。
- **其它正则误用**：[[web-php-rce-preg-replace-e-modifier-case-insensitive-blacklist-bypass]] 类 `/e` 修饰符代码执行、无锚点 `preg_match` 可绕过、回溯超限等，根因同属"正则语义与作者意图不一致"。
- 边界：若 token 过滤后还被 `basename()`、`str_replace('../','')`（单次）或 `realpath` 前缀校验处理，本链需再找绕过；单次 `str_replace` 可用双写还原（见文件包含目录的 doublewrite 卡）。

## 检测与防御

- **检测（审计）**：正则字符类中出现未转义连字符/无意范围、`[^...]` 白名单过滤后直接拼接文件路径；`unlink`/`include`/`fopen` 的路径参数来自该过滤值。
- **检测（运行时）**：请求中出现 `../`、`%2e%2e%2f` 等穿越形态的 token/文件名；文件删除/访问路径解析后落到预期目录之外。
- **修复**：字符类连字符放末尾或转义；过滤后强制 `basename()`，再用 `realpath()` 归一化并校验前缀在允许目录内；敏感删除操作改用 ID→路径映射而非用户传路径。
- **加固**：对文件操作参数做白名单（仅允许 `[a-z0-9_-]`）；关键文件（`install.lock`、配置）加只读属性/独立目录权限；审计日志记录删除目标路径。
