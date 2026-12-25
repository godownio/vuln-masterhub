---
id: web-php-var-overwrite-parse-str-querystring-key-check
title: parse_str 单参数把查询串注册为局部变量：同名参数直接覆盖校验变量绕过 sha1 相等判断
type: scenario
domain: web
path: web/generic/auth
technique: parse-str-querystring-variable-overwrite-key-check
tags:
- php
- variable-override
- parse-str
- auth-bypass
- hash-check
- query-string
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1092
  verified_at: '2026-12-12T21:50:10+08:00'
  notes: 已对照原文源码核对：parse_str单参数+isset($pass)条件赋值$key，直接传?key=目标哈希绕过sha1相等判断，PoC与代码逐行一致；原文该关无截图，未能复跑
url: /docs/web/generic/auth/web-php-var-overwrite-parse-str-querystring-key-check/
draft: false
kb_aliases:
- parse_str 变量覆盖
- 单参数 parse_str 变量注入
- 查询串注册变量
- 直接传 key 绕过校验
- parse_str 绕过 sha1 校验
---

## 一句话结论

当代码用单参数 `parse_str($_SERVER['QUERY_STRING'])` 把整个查询串按 `name=value` 注册成当前作用域的变量，且校验变量只在另一参数存在时才被计算（`if (isset($pass)) { $key = sha1($pass); }`）时，攻击者直接传 `?key=<比较目标值>` 就把 `$key` 覆盖成期望值，跳过哈希计算，`isset($key) && $key == '<固定哈希>'` 的判断随即成立。

## 原理

- **单参数 parse_str 的语义**：`parse_str($string)` 只有第一个参数时，会把 `a=1&b=2` 解析成当前作用域的变量 `$a`、`$b`（早期等同于 register_globals 的效果）；第二个参数传入数组时才会写入数组。因此在脚本顶层调用它，等于把同名的请求参数直接注入局部变量表。
- **校验链的前置假设被打破**：代码本意是「用户传 `pass` → 计算 `$key = sha1($pass)` → 与固定哈希比较」。但 `parse_str` 先把请求中的 `key` 注册为变量；由于没有传 `pass`，`isset($pass)` 为假，`$key` 不会被重新赋值，保留攻击者传入的值，随后的相等判断通过。
- **为什么能绕过**：校验读取的不是「由输入推导出来的值」，而是「与输入同名、可被输入直接写入的变量」。变量名对攻击者可见（源码/报错/页面提示），目标哈希值同样可从源码或响应中取得；不需要预先算出 sha1 原像。
- **等价模式**：`extract($_GET)`、`$$key` 动态变量、`foreach($_REQUEST as $k=>$v) ${$k}=$v`、`$GLOBALS[$k]=$v` 都会产生同类「请求参数即变量」的注入面；审计时把这类批量注册当作可控变量源追踪到校验与 sink。

## 触发条件

- PHP 代码以单参数形式对用户可控字符串调用 `parse_str`（常见 `$_SERVER['QUERY_STRING']`，也可能对 Cookie、Referer、POST 头值调用）。
- 之后存在仅依赖「变量已定义/相等」的校验分支，且该变量在分支中才被重新赋值（或存在缺省不赋值路径）。
- 校验变量名可从源码或提示中获知，比较目标值（哈希/固定串）可从源码或正常响应中获得。
- PHP 5.x/7.x 均适用；PHP 8 中 `parse_str` 行为未变，但同作用域变量注入是否生效取决于调用位置。

## 利用步骤

1. 阅读源码或黑盒 fuzz，确认入口存在 `parse_str($_SERVER['QUERY_STRING'])`（或等价批量注册）且变量被直接使用。
2. 确定校验逻辑与变量名：如 `$key` 与目标哈希 `b84eb...`，以及「传 `pass` 才重算 `$key`」的条件。
3. 直接以校验变量名传参：`?key=b84eb44c485303b69630663fc2f9c050af508dda`；不传 `pass`，保证 `$key` 不被覆盖。
4. 观察响应是否通过校验（返回下一关地址/受保护内容），再继续后续利用。

## PoC

```http
GET /next.php?key=b84eb44c485303b69630663fc2f9c050af508dda HTTP/1.1
Host: target
```

对应代码：

```php
parse_str($_SERVER['QUERY_STRING']);
if (isset($pass)) {
    $key = sha1($pass);
}
if (isset($key) && $key == 'b84eb44c485303b69630663fc2f9c050af508dda') {
    echo "下一关：" . $top3;
}
```

## 变体与关联

- `extract()` 覆盖：[[web-generic-auth-beescms-extract-post-session-overwrite]]、[[web-generic-auth-duomicms-variable-override-session-forge]]（`$$request` 遍历覆盖超全局）。
- 变量覆盖接命令执行：[[web-php-rce-globals-overwrite-missing-else-popen]]（`$GLOBALS` 覆盖 + 缺 else 分支使 `$cmd` 直通 `popen`）。
- 相关：PHP 查询串解析差异卡 [[web-php-query-string-get-parser-differential-upload]]、[[web-php-param-name-leading-space-parser-differential]]。
- 边界：若代码在 `parse_str` 之前初始化 `$key = null`、或先解析到第二参数数组再显式取值、或校验用常量比较且不接受同名变量，本手法失效。

## 检测与防御

- 防御：始终使用两参数形式 `parse_str($str, $result)`，只从 `$result` 数组按白名单键取值；避免任何形式的「请求参数注册为变量」。
- 防御：校验变量显式初始化，并在使用前用 `hash_equals` 比较；校验数据从会话/数据库读取而非请求变量。
- 检测：审计单参数 `parse_str(`、`extract(`、`$$` 动态变量与 `$GLOBALS[$k]` 批量赋值；请求中出现与校验变量同名但缺少前置参数（如只传 `key` 不传 `pass`）的畸形组合。
