---
id: web-php-param-name-unclosed-bracket-dotted-key
title: PHP 参数名未闭合 `[` 的解析回退：`[` 变 `_` 且其后的点号保留，可构造 `$_POST["__a.b"]` 这类带点键名
type: scenario
domain: web
path: web/php
technique: php-param-name-malformed-bracket-dotted-key
tags:
- php
- form-parsing
- parameter-name
- dotted-key
- filter-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1117
  verified_at: '2026-12-13T04:34:37+08:00'
  notes: 已对照原文与2张截图核对；ezWaf的 _[2024.geekchallenge.ctf 键构造机制成立；本地PHP7.3.4实测键名规范化与点号保留行为与卡一致；已修正PoC Content-Length为17；PHP5.5目标行为未本地复现属未验证点
url: /docs/web/php/web-php-param-name-unclosed-bracket-dotted-key/
draft: false
kb_aliases:
- 未闭合中括号参数名
- 带点参数名构造
- PHP 参数名点号转下划线绕过
- 下划线中括号键名技巧
- $_POST 带点键
---

## 一句话结论

PHP 在解析表单/查询串参数名时，默认把 `.` 和空格替换成 `_`，因此代码里用带点字面键访问 `$_POST["__user.name"]` 时，普通提交 `__user.name=...` 会被规范化成 `__user_name`，永远命中不了；但如果参数名里放入一个没有闭合 `]` 的 `[`（如 `_[user.name=admin`），PHP 会把 `[` 替换成 `_`，并且不再把其后的点号转成下划线，从而构造出带点号的扁平键 `__user.name`，满足源码里的带点键访问。

## 原理

- PHP 的 `php_register_variable_ex` 负责把 `key=value` 解析进 `$_GET`/`$_POST`。对顶格名字，它做两件事：把 `.`、空格等非法字符替换为 `_`，并识别 `[`…`]` 数组语法。
- 当参数名含 `[` 但没有配对的 `]` 时，解析进入回退路径：`[` 被替换成 `_`，名字按扁平键处理；而**该 `[` 之后的部分不再做点号到下划线的替换**，点号原样保留。
- 因此 `P[Q`（未闭合）会得到键 `sanitize(P) + "_" + Q`，其中 `sanitize(P)` 会把 `P` 里的点号换成下划线，`Q` 内的点号保留。
- 本地 PHP 7.3.4 实测：
  - `_[2024.a.b=1` → `["__2024.a.b" => "1"]`（`[`→`_`，点号保留）
  - `x[2024.a.b=1` → `["x_2024.a.b" => "1"]`
  - `_x.y[z.w=1` → `["_x_y_z.w" => "1"]`（`[` 之前的点号被规范化，之后的保留）
  - 普通写法 `__2024.a.b=1` → `["__2024_a_b" => "1"]`（点号全部转下划线，无法命中带点键）
  - 只写 `[a.b=1` → 空（顶格 `[` 无变量名，整条被丢弃）
- 之所以能做到，是因为「参数名规范化」与「源码里的数组键查找」是两条独立规则：源码 `$_POST["__user.name"]` 是逐字节比较的字面键，而规范化只发生在请求解析侧。规范化后的键与源码键不一致就永远取不到；回退路径恰好提供了构造任意「`_` + 带点后缀」键的方式。

## 触发条件

- 应用用字面带点的键读超全局变量，例如 `$_POST["__user.name"]`、`$_REQUEST["config.db.host"]` 这类约定（常见于把点号命名空间/配置键直接当数组键的代码）。
- 请求以 `application/x-www-form-urlencoded` 或查询串形式进入 `$_POST`/`$_GET`（multipart 的普通字段同样适用）。
- 参数名经过的前置 WAF/网关没有按「未闭合 `[`」拦截，或只检查参数值的危险字符。
- 目标 PHP 版本的解析回退行为与实测一致（已证 PHP 7.3.4；其它版本需在目标上验证）。

## 利用步骤

1. 审计源码，找出用带点字面键访问 `$_POST`/`$_GET`/`$_REQUEST` 的位置，确认键名形如「前缀 + `_` + 带点后缀」（回退只能构造这种形态；若键里没有可利用的下划线位置则本手法不适用）。
2. 把键按 `P[Q` 拆分：`P` 是 `[` 之前的部分（其点号会被规范化），`Q` 是 `[` 之后的带点后缀；目标键 `P_Q` 中那个 `_` 由 `[` 提供。
3. 提交 `P[Q=value`（例如目标 `$_POST["__user.name"]` → `_[user.name=admin`），并按需补充其它正常参数。
4. 用回显/日志/后续行为确认带点键已取到值；若被 WAF 拦截，尝试调整 `P` 的写法或把请求改为 multipart 多字段逐段提交。

## PoC

源码判断（示例）：

```php
if ($_POST["__user.name"] === "admin") { /* 敏感分支 */ }
```

请求体：

```http
POST /login.php HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Content-Length: 17

_[user.name=admin
```

解析结果（PHP 7.3.4）：

```text
$_POST === ["__user.name" => "admin"]
```

## 变体与关联

- 变体：目标键形如 `x.y_z.w` 时，把冒号位置拆成 `x.y[z.w`（`[` 前点号会被规范化成下划线，可能改变键形，需按目标键精确构造）。
- 变体：已闭合的数组语法 `a[b.c]=1` 得到 `$_POST["a"]["b.c"]`（键内点号同样保留），适合目标读取嵌套数组的带点键。
- 关联：[[web-php-scientific-notation-numeric-gate-bypass]]、[[web-php-intval-base0-octal-numeric-gate-bypass]] 同属「PHP 弱类型/解析语义差异绕过门禁」家族。
- 边界：`[` 在参数名开头且前面无字符时整条被丢弃；PHP 版本/SAPI 改变回退行为时失效；若网关先按自己的规则重写参数名，构造可能被破坏。

## 检测与防御

- 检测：请求参数名中出现 `[` 但没有配对 `]`（尤其是 `[` 后紧跟带点字符串）；标签/参数名里出现非常规点号；同一键在一次请求中出现「点号版」和「下划线版」两种形态。
- 防御：不要把用户可提交的键名设计成带点字面键；统一用白名单参数名映射；在代码层面对参数名做长度/字符白名单；WAF 规则补充「未闭合 `[`」的畸形参数名。
- 根本修复：业务代码避免用带点键读超全局，改用固定数组结构或显式字段名。
