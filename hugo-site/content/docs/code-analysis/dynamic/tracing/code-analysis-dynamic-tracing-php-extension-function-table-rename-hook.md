---
id: code-analysis-dynamic-tracing-php-extension-function-table-rename-hook
title: PHP 扩展 HOOK PHP_FUNCTION：function_table 中把 system 改名 hook_system 保存原函数指针、删除 system 条目，外界调用 system() 时进入 hook_system，用 zend_parse_parameters 取参判定后恢复原函数指针正常执行
type: scenario
domain: code-analysis
path: code-analysis/dynamic/tracing
technique: php-extension-function-table-rename-hook-php-function
tags:
- php
- extension
- hook
- zend
- function-table
- php-function
- zend-parse-parameters
- greybox
- dynamic-analysis
- instrumentation
- code-audit
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1440
  verified_at: '2026-12-20T21:06:39+08:00'
  notes: 已对照原文核对：以 hook system 为例的六步流程（system 改名 hook_system 保存原指针、删 system 条目、调用进入 hook_system、zend_parse_parameters 取参判定、恢复原函数指针）、mysql_get_client_info 的 PHP_FUNCTION 示例、线上低开销定向 hook 定位均与原文一致；原文未给 hook_system 完整代码，PoC 如实说明。
url: /docs/code-analysis/dynamic/tracing/code-analysis-dynamic-tracing-php-extension-function-table-rename-hook/
draft: false
kb_aliases:
- 扩展 HOOK PHP_FUNCTION
- function_table 改名 hook_system
- PHP 内置函数替换 hook
- 保存原函数指针 恢复执行
- zend_parse_parameters 取参
- 定制 HOOK 特定函数
- 替换扩展函数 hook
- 线上低开销函数 hook
---

## 一句话结论

PHP 大多数内置函数是扩展里注册在 `function_table` 的 `PHP_FUNCTION` 实现；要 hook 单个内置函数（以 `system` 为例），可以改 `function_table`：把原 `system` 改名 `hook_system` 保留原函数指针、从表中删除 `system` 条目，外界调用 `system()` 时进入自定义的 `hook_system`，在替换函数里用 `zend_parse_parameters` 取参做漏洞判定，再恢复原函数指针保证 `system` 正常执行。适合线上只 hook 少数函数、开销低的场景；缺点是每个被 hook 的函数都要写一个替换扩展函数，维护繁琐。

## 原理

- PHP 大多数内置函数是通过实现内部扩展完成的：源码里就是一个 `PHP_FUNCTION(name)`（如 `mysql_get_client_info`），注册在全局 `function_table`（按函数名索引的 zend_function 哈希表）里；调用时 Zend 按函数名查到 `zend_internal_function` 再调它的 handler。改哈希表里的名字/函数指针，就能把对某个内置函数的调用导到自定义扩展函数。
- 原文以 hook `system` 为例给出的流程：
  1. 将 `system` 函数的别名改为我们自己的 PHP 扩展函数 `hook_system`；
  2. 从当前 `function_table` 结构中找到 `system` 函数指针；
  3. 将 `system` 重命名为 `hook_system`，用这个名称把函数指针保存在 `function_table` 结构中；
  4. 将 `system` 函数从 `function_table` 结构中删除；
  5. 当外界调用 `system` 函数时，会调用 `hook_system` 函数，在该函数中完成参数提取和漏洞判定操作；
  6. 恢复之前的函数指针，保证 `system` 函数正常执行。
- 合起来的效果：原 `system` 的 zend_function 指针留在 `hook_system` 名下，`system` 这个名字由自定义替换函数接管；外部 `system()` 调用先落到替换函数，它取参判定后再调回保存的原函数指针。
- 为什么方便：替换函数里可以像普通内置函数一样用 `zend_parse_parameters`（ZPP）按原函数的参数格式解析入参，不用自己从 `argument_stack` 或 opline 里抠 zval。
- 代价：每个要 hook 的函数都要额外写一个替换扩展函数并保存/转发原函数指针，维护繁琐；换来的是只对少数函数生效、开销低（原文：线上业务采用定制 HOOK 特定函数的方式）。

## 触发条件

- PHP 5.x 自定义扩展（原文以 PHP 5.4 为例：`function_table`、`zend_parse_parameters` 等为 PHP 5 Zend API）。
- 可编译安装自定义 PHP 扩展，并装到目标 PHP-FPM/Web 应用里。
- 目标：只 hook 少数危险内置函数（如 `system`）做运行时参数提取、灰盒漏洞判定或审计。

## 利用步骤

1. 在扩展中写替换函数 `PHP_FUNCTION(hook_system)`：用 `zend_parse_parameters` 取原函数参数，做判定/记录后调回保存的原函数指针，原样返回结果。
2. 扩展启动（MINIT）时在 `function_table` 里找到 `system` 的函数指针。
3. 在 `function_table` 中把原 `system` 改名为 `hook_system`（用该名保存原指针），并从表中删除 `system` 条目。
4. 让自定义替换函数以 `system` 名字生效：外部调用 `system()` 时实际进入 `hook_system`。
5. 在替换函数内完成参数提取与漏洞判定，再恢复/调回之前的函数指针，保证 `system` 正常执行。

## PoC

原文没有给出 `hook_system` 的完整代码，只给出「内置函数就是扩展里的 PHP_FUNCTION」的示例（`mysql_get_client_info`）：

```c
PHP_FUNCTION(mysql_get_client_info)
{
    if (zend_parse_parameters_none() == FAILURE) {
        return;
    }
    RETURN_STRING((char *)mysql_get_client_info(),1);
}
```

以及 hook `system` 的六步流程（见「原理」一节）。

## 变体与关联

- 同文另一种覆盖全部内置函数调用的 HOOK 方式——HOOK `ZEND_DO_FCALL`/`ZEND_DO_FCALL_BY_NAME`，从 `EG(argument_stack)` 取实参——见 [[code-analysis-dynamic-tracing-php-extension-fcall-hook-greybox-canary]]。
- 直接改 `CG(function_table)` 里 `internal_function.handler` 指针（保存原 handler 再替换）的污点传播实现见 [[code-analysis-sast-php-extension-opcode-hook-taint-propagation]]。
- 变体/边界：具体可用 Zend 的 hash 表操作（`zend_hash_find` 等）读写 `function_table`；PHP 7+ 的 function_table 与 zend_internal_function 结构不同需适配；只适合少量函数，要全量覆盖函数入参还得走 opcode / DO_FCALL hook。

## 检测与防御

- 本卡是检测/分析工具实现（运行时 hook 内置函数入参），不是攻击手法。
- 防御视角与 [[code-analysis-dynamic-tracing-php-extension-fcall-hook-greybox-canary]] 相同：问题根因是请求参数未经净化进入危险 sink，应对 SQL 参数化、SSRF 目标白名单、避免拼接命令。
- 工程注意：替换函数必须完整转发原函数行为（返回值、参数解析失败分支、异常），否则破坏业务；改 `function_table` 在 MINIT 阶段做，注意扩展加载顺序；保存/改名原函数条目时避免与已有同名函数冲突。
