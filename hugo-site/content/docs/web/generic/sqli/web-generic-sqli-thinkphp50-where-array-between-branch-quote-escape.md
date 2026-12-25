---
id: web-generic-sqli-thinkphp50-where-array-between-branch-quote-escape
title: ThinkPHP 5.0 where 数组 BETWEEN 分支注入：全局 think_filter 只对恰为运算符的参数值追加空格，BETWEEN 正则未锚定且 val[0] 未经 parseValue 直接拼接
type: scenario
domain: web
path: web/generic/sqli
technique: thinkphp50-parsewhereitem-between-unanchored-val0-raw-quote-escape-think-filter-exact-append-space
tags:
- web
- php
- thinkphp
- sqli
- where-array
- operator-injection
- quote-escape
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1259
  verified_at: '2026-12-14T16:20:32+08:00'
  notes: 已对照原文及3张图片核对：图1为 TP3.2.3 exp 注入调试（属跳过合并部分），图2 think_filter 实际为正则两端锚定 ^...$ 且命中后 $value .= ' ' 追加空格（原卡误写为仅后缀匹配+替换空格，已修正标题/结论/原理/变体），图3 BETWEEN 分支 $whereStr 与 PoC 一致（已按截图补反引号）。核心链成立：BETWEEN 正则未锚定、val[0] 经 strtoupper 直拼、val[1] 走 parseValue，id[0]=BETWEEN '1234 引号逃逸。dedup_review 成立：与 TP3.2.3 卡版本/代码路径/PoC 不同，非同链。原文未给受影响版本区间，未 set-versions。
url: /docs/web/generic/sqli/web-generic-sqli-thinkphp50-where-array-between-branch-quote-escape/
draft: false
kb_aliases:
- ThinkPHP 5.0 注入
- parseWhereItem BETWEEN 注入
- think_filter 过滤绕过
- id[0]=BETWEEN '1234
- TP5 where 数组注入
---

## 一句话结论

ThinkPHP 5.0 的 `Db::parseWhereItem()` 处理数组条件时，BETWEEN 分支用未锚定的 `preg_match('/(NOTBETWEEN|NOT BETWEEN|BETWEEN)/i', $val[0])` 判断运算符，且把 `$val[0]` 直接 `strtoupper` 拼进 SQL、不过 `parseValue` 转义；全局 `think_filter()` 只对**恰好等于**运算符的参数值追加一个空格（使 `exp` 分支失效），但 `id[0]=BETWEEN '1234` 这类"运算符+后续内容"不匹配该正则，可带单引号进入拼接，生成 `(`id` BETWEEN '1234 'abcd' AND null)` 形成引号逃逸注入。

## 原理

- **数据流**：控制器把请求数组（如 `where($map)` 且 `$map['id'] = $_POST['id']`）传入查询构造器；PHP 将 `id[0]=...&id[1]=...` 解析为数组 `$val`，进入 `Db::parseWhereItem($key,$val)`。
- **BETWEEN 分支**：`elseif(preg_match('/(NOTBETWEEN|NOT BETWEEN|BETWEEN)/i',$val[0]))` 没有 `^...$` 锚定，只要 `$val[0]` 字符串中含 `BETWEEN` 即命中；分支内 `$data = is_string($val[1]) ? explode(',',$val[1]) : $val[1]; $whereStr .= ' ('.$key.' '.strtoupper($val[0]).' '.$this->parseValue($data[0]).' AND '.$this->parseValue($data[1]).' )';`——`$val[0]` 原样（仅转大写）拼接，`parseValue` 只作用于 `$val[1]` 拆分出的值。
- **全局过滤的缺口**：TP5.0 的 `think_filter(&$value)` 对每个参数值执行 `if(preg_match('/^(EXP|NEQ|GT|EGT|LT|ELT|OR|XOR|LIKE|NOTLIKE|NOT BETWEEN|NOTBETWEEN|BETWEEN|NOTIN|NOT IN|IN)$/i',$value)) { $value .= ' '; }`——正则两端锚定，仅当参数值**恰好等于**某个运算符时在其后追加一个空格（`EXP ` 不再等于 `exp`，exp 分支失效）；但 `BETWEEN '1234` 整体不匹配该正则、不会被改写，同时仍被 `parseWhereItem` 的未锚定 BETWEEN 正则命中。
- **引号逃逸**：`$val[0]="BETWEEN '1234"` 拼入后 SQL 为 ` (`id` BETWEEN '1234 'abcd' AND null )`（原文调试图 3 的实际 `$whereStr`），其中 `'1234 '` 构成字符串、`abcd` 逃逸为 SQL 标识符，攻击者可借此构造完整注入表达式。
- **与 3.2 的差异**：TP3.2.3 的 exp 分支 `$val[0]=='exp'` 直接拼 `$val[1]`；TP5.0 把 exp 标记挪到 `$val[2]` 并增加全局过滤，本卡利用的是 BETWEEN 分支的新缺口。

## 触发条件

- 目标为 ThinkPHP 5.0 应用，控制器把用户可控数组直接传入 `where()`/查询构造器（如 `where($map)`、`where(I('post.'))`）。
- 参数以 `id[0]=...&id[1]=...` 数组形式提交，PHP 解析为数组。
- 数据库为 MySQL，注入可回显或可盲注观测。

## 利用步骤

1. 在可控参数处提交 `id[0]=BETWEEN '1234&id[1]=abcd`，开启调试或打印生成的 SQL，确认出现 `(`id` BETWEEN '1234 'abcd' AND null )`。
2. 利用 `$val[0]` 中的单引号构造闭合，把后续内容写成 SQL 表达式（如条件/子查询），`$val[1]` 部分用逗号拆分配合 `parseValue` 的引号包裹。
3. 按回显/报错/时间盲注取数；若目标关闭调试，用布尔或时间差分判断。

## PoC

```http
POST /index.php?s=/User/Public/login HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

id[0]=BETWEEN '1234&id[1]=abcd
```

原文调试图中生成的 `$whereStr`：

```text
 (`id` BETWEEN '1234 'abcd' AND null )
```

仅限授权环境使用。

## 变体与关联

- **同函数其他分支**：TP5.0 的 `exp` 分支被 `think_filter` 的全串锚定正则追加空格拦截；可关注 `IN/NOTIN` 等其它分支是否存在类似未锚定/未转义问题。
- **TP3.2.3 同类注入**：`exp` 分支与 IN/BETWEEN 未定界正则在 3.2.3 中可直接注入，见 [[web-generic-sqli-thinkphp32-where-array-operator-unanchored-injection]]、[[web-generic-sqli-thinkphp3-array-exp-union-blacklist-bypass]]；本卡是 TP5.0 版本、全局过滤存在时的变体。
- **其它 TP5 注入面**：order 数组 key 进 field() 见 [[web-generic-sqli-thinkphp5-order-array-key-field-injection]]；parseData inc/dec 数组注入见 [[web-generic-sqli-thinkphp5-parsedata-inc-dec-array-injection]]。
- **边界**：TP5.1 全部参数绑定（原文称无 0day）；升级到修复版本、或业务不把请求数组透传给 where() 时链断。

## 检测与防御

- 检测：请求参数名含 `[0]`/`[]` 且值以 `BETWEEN`/`IN` 等运算符开头后跟引号；调试响应出现 `parseWhereItem` 生成的异常 SQL（如 `BETWEEN '1234 'abcd'`）。
- 修复：升级 ThinkPHP；业务层对请求数组做字符串化/白名单，禁止透传给 `where()`；`parseWhereItem` 对运算符做 `^...$` 锚定白名单，`$val[0]` 也走 `parseValue`/参数绑定；入口拒绝数组参数。
