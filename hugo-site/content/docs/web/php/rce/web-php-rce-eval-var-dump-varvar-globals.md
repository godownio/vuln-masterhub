---
id: web-php-rce-eval-var-dump-varvar-globals
title: PHP 变量变量读取超全局 $GLOBALS：eval('var_dump($$args);') 只对参数做字母数字下划线白名单时，提交 args=GLOBALS 让 $$args 解析为 $GLOBALS，var_dump 打印全部全局变量（含 flag）
type: scenario
domain: web
path: web/php/rce
technique: eval-var-dump-variable-variable-globals
tags:
- web
- php
- eval
- variable-variable
- globals
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1405
  verified_at: '2026-12-20T05:14:20+08:00'
  notes: 已对照原文核对：eval('var_dump($$args);')、/^\w+$/ 白名单、include flag1.php 与 payload args=GLOBALS 均与原文一致。dedup 仅命中自身，related 2 张（超全局名变量注册、双引号变量函数插值）非同链。
url: /docs/web/php/rce/web-php-rce-eval-var-dump-varvar-globals/
draft: false
kb_aliases:
- eval var_dump $$args
- args=GLOBALS
- 变量变量 GLOBALS
- $GLOBALS 读 flag
- eval var_dump 全局变量
- 变量变量 白名单
---

## 一句话结论

代码把用户参数放进 `eval("var_dump($$args);")`（`$$args` 是变量变量）且只对参数做 `/^\w+$/` 之类字符集白名单时，提交 `args=GLOBALS` 就让 `$$args` 解析为超全局数组 `$GLOBALS`，`var_dump` 输出全部全局变量（含 include 进来的 flag 变量）。

## 原理

- `$$args` 是可变变量：先取 `$args` 的值当变量名再解引用。`$args='GLOBALS'` → `$$args` 等价于 `$GLOBALS`。
- `GLOBALS` 是大写字母单词，能通过 `/^\w+$/`（`\w` 含 A-Za-z0-9_）；白名单只限制字符集而不枚举具体名字，就拦不住它。
- `include "flag1.php"` 后 flag 在全局作用域被定义成变量，`var_dump($GLOBALS)` 把所有全局变量连同值一起打印出来。
- 同类源码形态（原文示例）：
  ```php
  error_reporting(0);
  include "flag1.php";
  highlight_file(__file__);
  if(isset($_GET['args'])){
      $args = $_GET['args'];
      if(!preg_match("/^\w+$/", $args)){ die("args error!"); }
      eval("var_dump($$args);");
  }
  ```

## 触发条件

- PHP 代码用 `eval` 且把可控参数作为变量变量/变量名拼进表达式（`$$args`、`${$x}`）。
- 过滤只限字符集（如 `\w+`）而不枚举允许的变量名 → `GLOBALS` 可提交。
- 敏感数据（flag）位于全局作用域变量中（include 进来的文件定义的变量等）。
- GET/POST 能提交任意字符串 `GLOBALS`。

## 利用步骤

1. 读源码确认 `eval("var_dump($$args);")` 与 `/^\w+$/` 检查。
2. 提交 `?args=GLOBALS`。
3. 页面回显 var_dump 的 `$GLOBALS` 结果，从中读出 flag。

## PoC

```
GET /index1.php?args=GLOBALS HTTP/1.1

# 示例源码:
# error_reporting(0); include "flag1.php"; highlight_file(__file__);
# if(isset($_GET['args'])){ $args=$_GET['args'];
#   if(!preg_match("/^\w+$/",$args)){ die("args error!"); }
#   eval("var_dump($$args);"); }
```

## 变体与关联

- 关联 web-php-rce-eval-var-dump-superglobal-variable-function（同为 eval("var_dump($input)") 形态，用 `$_GET[1]($_GET[2])` 变量函数调用）、web-generic-auth-php-variable-variable-config-array-bypass（$$key 变量变量覆写配置数组）。
- 变体：`GLOBALS` 之外还能传 `_SERVER`/`_ENV` 一类超全局名看环境；本质是「白名单字符串当变量名用」的可变变量解引用。
- 防御：禁用 eval；白名单用严格枚举（in_array）而非正则字符集；敏感数据不放全局作用域。

## 检测与防御

- 检测：请求参数值出现 `GLOBALS`/`_SERVER` 等超全局名；代码审计 grep `eval(` 搭配 `$$` 与 `\w+` 白名单。
- 防御：禁止用户可控变量名进 eval；改用严格枚举白名单；flag 不落全局变量。
