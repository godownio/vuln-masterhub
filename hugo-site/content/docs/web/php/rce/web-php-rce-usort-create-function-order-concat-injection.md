---
id: web-php-rce-usort-create-function-order-concat-injection
title: 排序字段拼进 create_function 比较函数体：usort 回调代码注入执行任意 PHP
type: scenario
domain: web
path: web/php/rce
technique: usort-create-function-order-concat-injection
tags:
- php
- rce
- create-function
- usort
- code-injection
- sort
- callback
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: verifier-V1272
  verified_at: '2026-12-14T20:46:46+08:00'
  notes: 已对照原文核对：controllers/Admin.php 中 usort($data, create_function('$a, $b', 'return strcmp($a->'.$order.',$b->'.$order.');')) 与卡中漏洞源码一致；order=title.var_dump(scandir('/')) 经 127.0.0.1 受限路由触发并回显 flag 文件名（图17/18），与卡中 PoC 一致；create_function 的 PHP<8 前提卡中已注明；dedup 最接近候选（usort spread 入口、preg_match fail-open 入口、析构回调入口）均为不同入口，非同链；原文无组件受影响版本，未设 versions；PoC 未本机复跑。
url: /docs/web/php/rce/web-php-rce-usort-create-function-order-concat-injection/
draft: false
kb_aliases:
- usort create_function 注入
- order 拼接函数体
- create_function 代码参数拼接
- 排序字段代码注入
- strcmp 回调注入
---

## 一句话结论

当代码用 `usort($data, create_function('$a, $b', 'return strcmp($a->'.$order.',$b->'.$order.');'))` 把用户可控的排序字段 `$order` 直接拼进 `create_function` 的代码参数时，`create_function` 会把该字符串作为匿名函数体 eval；构造 `$order = 'title.var_dump(scandir("/"))'` 之类的表达式，即可在 usort 触发比较回调时执行任意 PHP 函数。

## 原理

- **create_function 的代码参数就是 eval**：`create_function($args, $code)` 在 PHP < 8 中拼出 `function __lambda_func($args) { $code }` 并 eval；`$code` 里任何用户可控部分都等于直接代码注入。
- **拼接点**：`'return strcmp($a->'.$order.',$b->'.$order.');'` 中 `$order` 落在属性访问之后、字符串字面量之前；由于 `->` 优先级高于 `.`，注入 `title.var_dump(...)` 后代码解析为 `$a->title . var_dump(...) . ','`，`var_dump` 在表达式求值时执行。
- **触发时机**：usort 排序需要比较元素，只要待排序数组至少有 2 个元素，比较回调就会被调用，注入代码随之执行；不需要命中特定排序结果。
- **为什么能过常见过滤**：注入串不含 `eval`、`assert` 等关键字时，按关键字拦截的 WAF 无法识别；真正危险的是 `create_function` 这一 sink 本身。
- **版本前提**：`create_function` 在 PHP 8.0 被移除；PHP 7.2+ 有弃用警告，若被自定义错误处理器转成异常则可能失败。

## 触发条件

- 目标 PHP < 8，`create_function` 未被 `disable_functions` 禁用。
- 用户可控字段（排序字段、模板变量、配置项）被字符串拼接进 `create_function` 的代码参数。
- 待排序数据至少 2 个元素，或代码在定义 lambda 时就触发求值。
- 注入点上下文允许表达式（属性访问后拼接）或可用 `}`/`/*` 闭合函数体。

## 利用步骤

1. 审计/黑盒找到 `usort` + `create_function` 的排序功能，确认排序字段名直接拼进代码字符串。
2. 构造 payload：属性访问后拼接场景用 `title.var_dump(scandir("/"))`；若 `$order` 落在语句边界，可用 `x;}system("id");/*` 闭合函数体。
3. 提交排序字段（如 RSS 阅读器的 `order` 参数），让列表至少有 2 个条目以触发 usort 比较。
4. 观察回显：`scandir`/`var_dump` 结果出现在排序后的页面，确认代码执行。
5. 换成读文件、写 webshell 或反弹 shell 的表达式完成利用。

## PoC

```php
<?php
// 漏洞源码形态
$order = $_GET['order'];
usort($data, create_function('$a, $b', 'return strcmp($a->'.$order.',$b->'.$order.');'));
```

```text
# 注入后生成的函数体（$order = title.var_dump(scandir('/'))）
return strcmp($a->title.var_dump(scandir('/')).',$b->title.var_dump(scandir('/')).');
```

## 变体与关联

- 同一 sink 的其他入口：`create_function` 第二个参数直接来自请求，或用 `}` 闭合函数体后执行语句，见 [[web-php-rce-preg-match-fail-open-backslash-create-function]]。
- `usort(...$_GET)` 展开 + 长度限制场景见 [[web-php-rce-eval-usort-spread-create-function-injection]]（不同入口，同一 usort/create_function 家族）。
- 排序字段进入 `ORDER BY` 的 SQL 注入见 web/generic/sqli 下相关卡；本卡是 PHP 层代码注入而非 SQL。
- 边界：PHP 8+、`create_function` 被禁用、排序字段走白名单映射时失效。

## 检测与防御

- 检测：源码中出现 `create_function` 且参数含拼接变量；请求排序参数含 `.`、`;`、`}`、函数调用括号等代码特征；排序接口响应出现异常函数输出。
- 防御：移除 `create_function`，改用闭包或 `strcmp` 白名单映射；排序字段只接受固定枚举值（如 `title`/`pubDate`），不拼接用户输入；`disable_functions` 覆盖 create_function 与执行类函数。
