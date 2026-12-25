---
id: web-generic-sqli-thinkphp5-filterexp-not-like-operator-blacklist-sqli
title: ThinkPHP 5 filterExp() 运算符黑名单漏掉 NOT LIKE：input() 取到的 not like 不追加空格，原样作为 where 表达式进入 Builder 的 NOT LIKE 分支导致 SQL 注入
type: scenario
domain: web
path: web/generic/sqli
technique: thinkphp5-filterexp-not-like-operator-blacklist-miss
tags:
- web
- php
- thinkphp
- sqli
- where-array
- operator-injection
- blacklist-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1507
  verified_at: '2026-12-22T05:34:43+08:00'
  notes: 已对照原文核对：filterExp 位于 think Request.php 且随 input() 生效、原名单缺 NOT LIKE（修复正则补入 NOT LIKE/NOTLIKE 等，与原文一致）、TP5 新增 not like 表达式导致注入的机理一致；原文图片为外链未落盘，PoC 段落已注明仅按机理推导、无完整复现载荷；dedup_review 与 TP5.0 where 数组 BETWEEN 分支卡对比成立（根因、触发值、sink 分支均不同），非同链；未设 affected_versions 符合原文无版本表述。
url: /docs/web/generic/sqli/web-generic-sqli-thinkphp5-filterexp-not-like-operator-blacklist-sqli/
draft: false
kb_aliases:
- ThinkPHP5 filterExp SQL注入
- ThinkPHP filterExp 过滤不严
- filterExp NOT LIKE 绕过
- ThinkPHP5 NOT LIKE 注入
- input 运算符注入
- not like 表达式注入
- TP5 where 表达式注入
- filterExp 运算符黑名单
- think_filter NOT LIKE
---

## 一句话结论

ThinkPHP 5 的全局安全过滤 `filterExp()`（随 `Request::input()` 对取到的字符串自动执行）用「值**恰好等于**某运算符关键字就往末尾追加一个空格」的方式，阻止请求值被当作查询表达式（运算符）送进查询构造器——因为 `Builder` 的表达式判断是两端锚定的正则，多一个尾随空格就匹配不上；但 TP5 重写数据库层后新增支持的 `NOT LIKE`（带空格）表达式没有同步进 filterExp 的名单（名单里只有 `NOTLIKE`），于是请求值 `not like` 不会被加空格，原样进入 `Builder` 的 NOT LIKE 分支，应用只要把 `input()` 取到的值放在 where 的运算符位置即可被注入。

## 原理

- **filterExp 的作用方式**：`thinkphp/library/think/Request.php` 的 `filterExp(&$value)` 对字符串值执行 `preg_match('/^(EXP|NEQ|GT|EGT|LT|ELT|OR|XOR|LIKE|NOTLIKE|NOT BETWEEN|NOTBETWEEN|BETWEEN|NOTIN|NOT IN|IN)$/i', $value)`，命中则 `$value .= ' '`（末尾补一个空格）。`input()` 取参数（含数组参数的字符串叶子）时都会走到这段过滤。其目的是防止攻击者把请求值原样放进 where 条件的「表达式/运算符」位：`Builder` 对 `$val[0]` 的运算符判断是 `^(...)$` 两端锚定，`exp` 被改成 `exp `、`like` 被改成 `like ` 后就匹配不上，走不到对应分支（原文「就算可以控制传入的变量，也会因为多个空格导致匹配不上」）。
- **缺口来源**：TP5 重写了数据库操作类（`thinkphp/library/think/db/Builder.php` 的 `select()` → `parseWhere()` → `parseWhereItem()`），在支持的表达式集合里新增了 `NOT LIKE`；而 `filterExp()` 的正则名单没有跟着更新——只有 `LIKE`、`NOTLIKE`，没有带空格的 `NOT LIKE`。于是请求值恰为 `not like` 时，filterExp 不命中、不追加空格，值原封不动地流入 `Builder`。
- **为什么会变成注入**：`$val[0]`（where 数组里的运算符位，或三参 `where($field, $op, $value)` 的 `$op`）为 `not like` 时能命中 `Builder` 的 NOT LIKE 分支，被当作查询表达式拼进 SQL 去构造 `NOT LIKE` 条件；攻击者由此可以控制「表达式」本身（原文以此论证可注入）。两个关键前提叠加：① 应用把用户可控值放到了 where 运算符位；② 过滤名单与 Builder 实际支持的运算符集合不同步（黑名单永远是滞后的）。
- **同源保护的另一半**：TP5.0 中逻辑相同的全局函数 `think_filter()` 也是同一份两端锚定正则 + 命中追加空格（见关联卡），说明这套防护的全部强度都依赖「名单是否覆盖 Builder 全部运算符」——本文的 NOT LIKE 就是一次漏登记。

## 触发条件

- 目标为 ThinkPHP 5（filterExp 位于 `think Request.php`，随 `input()` 生效；Builder 位于 `think/db/Builder.php`）。
- 应用把用户可控值放在 where 条件的**表达式/运算符位**，例如：
  - `->where('字段', input('op'), $value)`（三参形式的 `$op` 来自输入）；
  - 把请求数组整体交给 `where()`（如 `where($map)`、`where(input('post.'))`），攻击者以 `字段[0]=运算符&字段[1]=值` 的形式控制 `$val[0]`。
- 应用没有对运算符做白名单/枚举校验，且参数经 `input()` 取值（filterExp 生效）。
- 数据库为 MySQL（`NOT LIKE` 为其支持的谓词）。

## 利用步骤

1. 找入口：审计应用中 `input(...)`/`I(...)` 的返回值是否被放到 where 的运算符位——三参 `->where($field, $op, $cond)` 的第二个参数来自输入，或 `->where($请求数组)` 时数组元素是 `[运算符, 值]` 的形态（`字段[0]=...&字段[1]=...`）。
2. 验证过滤存在：先提交一个名单内的关键字（如 `op=like`、`op=exp`、`op=in`、`op=between`），filterExp 会补空格使其匹配不上 Builder 的锚定正则，条件不按预期生效（可用于确认 filterExp 在工作）。
3. 换成 `not like`（带空格）提交：名单只有 `NOTLIKE`，`not like` 不被追加空格，原样到达 Builder 的 NOT LIKE 表达式分支。
4. 在 `$val[1]` 等位置按原文方法构造注入（原文以「漏洞场景方法1/方法2」给出两组请求与 SQL 截图；具体 payload 见下文 PoC 说明）。
5. 也可用数组参数形式：`字段[0]=not like&字段[1]=<值>` 直接把整个 where 条件数组透传给 `where()`。

## PoC

无完整可复现 PoC：原文的请求/SQL 示例只存在于「漏洞场景方法1」「漏洞场景方法2」及 Builder 表达式清单对比的截图中，而这些图片是正文外链（未随文章下发、无法读取），本卡无法还原原文 payload。最小的触发形态（按机理，需应用侧存在「输入进入 where 运算符位」的代码）：

```http
# 形态 A：三参 where($field, $op, $value) 的 $op 来自 input
GET /index.php?m=x&c=y&a=z&op=not+like&value=1 HTTP/1.1

# 形态 B：把请求数组整体当 where 条件
GET /index.php?m=x&c=y&a=z&字段[0]=not+like&字段[1]=1 HTTP/1.1
```

（形态 A/B 仅说明「not like 不会被 filterExp 加空格、会进入 Builder 的 NOT LIKE 分支」，不是可打通的注入载荷；完整的注入构造需对照原文截图或本地搭建 TP5 环境核对。）

## 变体与关联

- **同一过滤器的其它缺口**：黑名单是「精确等于才补空格」，任何不在名单上的新运算符/拼写都可用——如某 CMS 在 TP3.2.3 上自定义的 `match/match_mode/match_with` 运算符（`AGAINST ("$str")` 直接拼接）不在 think_filter 名单；TP5.0 where 数组的 BETWEEN 分支正则未锚定、`$val[0]` 经 `strtoupper` 直接拼进 SQL（可用 `id[0]=BETWEEN '1234` 绕过）。
- **相关卡**：ThinkPHP 5.0 where 数组 BETWEEN 分支注入（`web-generic-sqli-thinkphp50-where-array-between-branch-quote-escape`）；WeiPHP `wp_where()` 信任用户可控 `exp` 数组；ThinkPHP `where['raw']` 原样拼接。
- **修复方向**：在 `filterExp()` 的正则里补上 `NOT LIKE`（见下节），或更彻底地对 where 运算符做白名单。

## 检测与防御

- **框架修复**：升级到已修复版本；或按原文在 `thinkphp/library/think/Request.php` 的 `filterExp()` 中把正则改为 `/^(EXP|NEQ|GT|EGT|LT|ELT|OR|XOR|LIKE|NOTLIKE|NOT LIKE|NOT BETWEEN|NOTBETWEEN|BETWEEN|NOTIN|NOT IN|IN)$/i`。但黑名单方式本质滞后（Builder 每新增一个表达式漏一个），不宜作为唯一防线。
- **应用侧**：不要把请求值当 where 的表达式/运算符用；需要动态运算符时用枚举白名单映射（`'like' => 'LIKE'` 等）；不要把整个请求数组直接传给 `where()`。
- **代码审计要点**：全局搜索 `input(`、`I(` 与 `->where(` 的组合；重点看 `where($field, $op, $cond)` 的 `$op` 是否来自请求、`where($data)` 的 `$data` 是否来自请求数组。
- **流量侧/日志**：对 `字段[0]=not like`、`op=not%20like` 这类数组下标传运算符的请求告警；WAF 不应只拦 `like`/`exp` 关键字而漏 `not like`。
