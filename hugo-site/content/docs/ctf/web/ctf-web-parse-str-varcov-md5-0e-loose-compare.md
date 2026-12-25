---
id: ctf-web-parse-str-varcov-md5-0e-loose-compare
title: PHP parse_str 单参数变量覆盖 + MD5 0e 弱比较：?id=key[99]=QNKCDZO 同时通过 != 与 == 双条件拿到 hint
type: scenario
domain: ctf
path: ctf/web
technique: parse-str-varcov-md5-0e-loose-compare
tags:
- ctf
- web
- php
- parse-str
- variable-override
- md5
- magic-hash
- weak-comparison
- auth-bypass
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1399
  verified_at: '2026-12-20T00:48:16+08:00'
  notes: 已对照原文核对：include/parse_str 单参数覆盖、key[99] != 目标 && md5 0e 弱比较双条件、payload ?id=key[99]=QNKCDZO 与两枚 md5 值均与原文一致；未本地复跑。dedup 仅同手法族 related，无跨文重复。
url: /docs/ctf/web/ctf-web-parse-str-varcov-md5-0e-loose-compare/
draft: false
kb_aliases:
- parse_str 覆盖数组 key
- key[99]=QNKCDZO
- parse_str 变量覆盖 md5 0e
- PHP 魔术哈希双条件绕过
- md5 != 且 md5 == 绕过
- parse_str 单参数 数组注入
---

## 一句话结论

当代码对用户可控字符串执行单参数 `parse_str($id)` 后才用 `$key[99] != 'aabg7XSs' && md5($key[99]) == md5('aabg7XSs')` 做校验时，传 `?id=key[99]=QNKCDZO` 既把 `$key` 覆盖成数组 `['99' => 'QNKCDZO']`，又利用两个 MD5 均以 `0e` 开头且后接纯数字的魔术哈希让 `==` 判等、`!=` 判不等，两个条件同时成立，进入分支 `echo $hint` 拿到下一关文件名（hint 来自 `include 'here.php'`）。

## 原理

- **单参数 `parse_str` 的语义**：`parse_str($string)` 不传第二个数组参数时，会把查询串按 `name=value`（支持 `name[key]=value` 方括号语法）注册为当前作用域的变量。本例是 `$id = $_GET['id']; @parse_str($id);`，字符串不是 `QUERY_STRING` 而是另一个 GET 参数 `id` 的值——在 `id` 里写 `key[99]=QNKCDZO` 就在当前作用域生成 `$key = ['99' => 'QNKCDZO']`，把原本的字符串变量 `$key` 整个覆盖掉。
- **为什么需要覆盖**：原 `$key` 是普通字符串（如 `$key = '<原值>'`），取 `$key[99]` 得到的是字符串偏移越界后的空串，`md5('')` 不是 `0e` 纯数字串，`md5($key[99]) == md5('aabg7XSs')` 不成立。把 `$key` 覆盖成数组后，`$key[99]` 才真正读得到攻击者传入的字符串。
- **MD5 0e 弱比较（`==`）**：PHP 8 以前，`==` 比较两个字符串时若两边都是数字字符串就比较数值。`md5('QNKCDZO') = 0e830400451993494058024219903391`、`md5('aabg7XSs') = 0e087386482136013740957780965295`，两者都形如 `0e` + 全数字，被当成 `0 × 10^n = 0`，于是 `md5($key[99]) == md5('aabg7XSs')` 为真。
- **`!=` 判不等同时成立**：`$key[99]` 是字符串 `QNKCDZO`，与目标字符串 `aabg7XSs` 本身不同，`!=` 为真。`&&` 两侧都真，整个条件成立。这也说明校验的意图（“输入必须与目标不同、但哈希必须相等”）在 PHP 松散比较下自相矛盾。
- **为什么能拿到 hint**：`$hint` 由被 `include` 的 `here.php` 定义，正常分支只回显 `try again`；条件成立后才 `echo $hint`，泄露下一关入口文件名。

## 触发条件

- PHP 代码以**单参数**形式对用户可控字符串调用 `parse_str()`（如 `parse_str($_GET['x'])`、`parse_str($_SERVER['QUERY_STRING'])`），且调用发生在函数/脚本作用域内。
- 被解析的变量名与后续校验读取的变量同名，且校验直接读 `$var[idx]` 或整个变量（未做 `is_string` 等类型约束）。
- 校验使用 PHP 宽松比较 `==` / `!=` 比较 `md5()` 结果，且比较的另一侧是已知的 `0e` 纯数字魔术哈希原文（或可被替换为另一魔术哈希）。
- 源码可读（如无参数时 `show_source(__FILE__)` 直接给源码），能拿到目标原文 `aabg7XSs` 与变量名。

## 利用步骤

1. 访问入口不带参数，`show_source(__FILE__)` 直接回显源码，确认 `@parse_str($id)`、双条件校验和 `$hint` 的存在。
2. 选定一对 0e 魔术哈希输入：校验目标是源码里的 `aabg7XSs`，攻击者侧用 `QNKCDZO`。
3. 构造 `?id=key[99]=QNKCDZO`（URL 编码 `?id=key%5B99%5D=QNKCDZO`）请求：`parse_str` 把 `$key` 覆盖为数组，双条件成立，响应打印 `$hint` 即下一关文件名。
4. 访问该文件名（上传功能页）继续后续利用。

## PoC

```http
GET /?id=key%5B99%5D=QNKCDZO HTTP/1.1
Host: target
```

可读形态等价于：

```text
?id=key[99]=QNKCDZO
```

对应校验代码（题面源码，`<原值>` 处为初始字符串）：

```php
include 'here.php';
$key = '<原值>';
if (isset($_GET['id'])) {
    $id = $_GET['id'];
    @parse_str($id);                      // key[99]=QNKCDZO -> $key = ['99' => 'QNKCDZO']
    if ($key[99] != 'aabg7XSs' && md5($key[99]) == md5('aabg7XSs')) {
        echo $hint;                       // 回显下一关文件名
    } else {
        echo 'try again';
    }
} else {
    show_source(__FILE__);
}
```

```bash
php -r 'echo md5("QNKCDZO"), "\n", md5("aabg7XSs"), "\n";'
# 0e830400451993494058024219903391
# 0e087386482136013740957780965295   （两个都是 0e + 纯数字，== 判等）
```

## 变体与关联

- **换魔术哈希**：目标原文固定时，在公开的 `0e` 魔术哈希表（`240610708`、`QNKCDZO`、`s878926199a` 等）里任选一个与目标原文不同的字符串即可同时满足 `!=` 与 `==`。
- **`parse_str` 的参数来源**：不限于 `id` 参数；Cookie、POST 字段或 `$_SERVER['QUERY_STRING']` 单一来源均可，只要被单参数 `parse_str` 解析且变量名撞上校验变量。
- **数组下标任意**：`key[99]` 换成源码里实际使用的下标（`$key[0]`、`$key['x']` 等）；下标为数字字符串时 PHP 会自动转为整型键，与 `$key[99]` 的读取方式一致。
- **关联**：[[web-php-var-overwrite-parse-str-querystring-key-check]]（单参数 `parse_str($_SERVER['QUERY_STRING'])` 直接覆盖校验变量绕过 sha1 相等）；[[web-generic-auth-php-md5-magic-hash-pair-double-verify]]（md5 0e 双人复核 `==`/`!==`）；[[ctf-web-php-str-replace-double-write-object-cast-md5-magic-hash]]（str_replace 双写 + 对象强转 + md5 魔术哈希组合）。
- **边界**：两参数形式 `parse_str($s, $arr)` 不注册变量，失效；校验改用 `===`、`hash_equals` 或先 `is_string` 再比较，失效；目标原文不是 0e 魔术哈希时，需要换用数组/对象类型混淆（如让 `md5()` 报错返回 `null` 并与 `null` 判等）等其他绕过。

## 检测与防御

- **检测**：请求参数值里出现 `xxx[yy]=` 形式的 PHP 数组语法并被送到 `parse_str` 入口（如 `id=key%5B99%5D=`）；访问日志中出现 `key[99]`、`QNKCDZO`、`aabg7XSs` 等魔术哈希特征；对源码审计搜索单参数 `parse_str(`、`extract(`、`$$` 动态变量。
- **防御**：始终使用两参数 `parse_str($str, $result)`，只从 `$result` 数组按白名单键取值；不要用 `==` 比较哈希，改用 `hash_equals()` 且两侧都来自可信来源；校验变量显式初始化为非数组并加 `is_string()` 约束。
- **加固**：`parse_str` 的输入如非必要不要取自用户参数；关闭 `display_errors` 并避免 `show_source` 直接暴露源码。
