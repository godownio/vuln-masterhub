---
id: web-php-rce-create-function-lambda-name-fresh-process-prefork
title: PHP create_function 匿名函数在函数表里的运行时名字是 \x00lambda_%d（进程内递增）：当回调名可由用户输入指定时用 %00lambda_1 调用它——需靠并发请求逼 Apache prefork 开全新 PHP 进程让计数从 1 开始
type: scenario
domain: web
path: web/php/rce
technique: create-function-lambda-name-fresh-process-prefork
tags:
- php
- create-function
- lambda
- anonymous-function
- callback
- rce
- apache-prefork
- process-spawn
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1490
  verified_at: '2026-12-21T23:21:13+08:00'
  notes: 已对照原文源码/截图核对：create_function 匿名函数运行时名为 \x00lambda_%d（进程内递增，先以临时名 __lambda_func 生成）、__FUNCTION__ 取到临时名、并发请求逼 prefork Apache 开新进程后 %00lambda_1 命中新进程匿名函数的机制与原文一致（已把 var_dump 输出长度注记改为 string(9)）。
url: /docs/web/php/rce/web-php-rce-create-function-lambda-name-fresh-process-prefork/
draft: false
kb_aliases:
- create_function 匿名函数名
- \x00lambda_1 调用匿名函数
- '%00lambda_1'
- lambda_N 函数名
- create_function 返回名
- 新进程 lambda_1
- 并发请求开 Apache 新进程
- 匿名函数可预测函数名
---

## 一句话结论

`create_function('', $code)` 生成的无名函数在 PHP 函数表里其实有名字：`\x00lambda_N`（N 为当前进程内递增计数，先以临时名 `__lambda_func` eval、成功后改名）。当目标把用户可控字符串当函数名调用（如 `$_GET['lucky']()`）而你要调用的匿名函数只存在变量里时，可传 `lucky=%00lambda_1`；但 N 会随该 worker 进程内 create_function 调用次数累加（worker 跨请求复用），直接传往往调不到——需并发打大量 keep-alive 请求逼 Apache prefork 新开 PHP 子进程，新进程里第一个匿名函数就是 `\x00lambda_1`。

## 原理

- **create_function 的实现（zend_builtin_functions.c）**：它先把 `$code` 以临时函数名 `__lambda_func`（`LAMBDA_TEMP_FUNCNAME`）eval 成函数；成功后循环 `snprintf(..., sizeof("lambda_")+MAX_LENGTH_OF_LONG, "lambda_%d", ++EG(lambda_count))` 生成新名字（首字节为 `\0`），把函数挂到 `EG(function_table)` 的 `"\0lambda_1"`、`"\0lambda_2"`… 下，并 `RETURN_NEW_STR` 返回该名字；失败则 `zend_hash_str_del(..., LAMBDA_TEMP_FUNCNAME)` 并返回 false。
- **运行时名字 vs `__FUNCTION__`**：`var_dump(create_function('', ''))` 得到 `"\0lambda_1"` 这类字符串；而 `__FUNCTION__` 是编译期注入的常量，在匿名函数体里取到的是临时名 `__lambda_func`（原文测试 `create_function("", 'echo __FUNCTION__;'); call_user_func("\x00lambda_1", 1);` 输出 `__lambda_func`）。真正可用于回调的是函数表键名 `\x00lambda_N`。
- **N 的递增**：`++EG(lambda_count)` 存在 executor globals，同一 PHP 进程里 create_function 调一次加一次。Apache prefork + mod_php 的 worker 处理完请求不会销毁 → 每个请求开头都会执行的 `$FLAG = create_function(...)` 让 N 持续变大，`\x00lambda_1` 在旧 worker 上已不存在。
- **拿 \x00lambda_1**：新建的 PHP 进程 lambda_count 从 0 开始 → 它的第一个 create_function 一定叫 `\x00lambda_1`。原文用并发大量 keep-alive 连接打向 prefork Apache，使其按需 fork 新的子进程；随后带 `lucky=%00lambda_1` 的触发请求落到新进程时即可调用该匿名函数。
- **传参**：URL 里写 `%00lambda_1`（解码后变成以 NUL 开头的 `\0lambda_1`）；PHP 字符串可以含 NUL，函数表键名就是含 NUL 的字符串，`$name()` / `call_user_func($name)` 都能命中。

## 触发条件

- PHP < 8（`create_function` 在 PHP 8 已移除）。
- 应用存在「以用户可控字符串直接当函数名调用」的回调点（`$_GET[...]()`、`call_user_func($_GET[...])`、`$f=$_GET[...]; $f();` 等）。
- 要调的匿名函数由 `create_function` 返回、只保存在变量里（常规调用是 `$FLAG()`），外部不知道别的函数名能触发它。
- 运行时为跨请求复用 worker 的常驻模型（Apache prefork+mod_php / 类似），且能通过并发请求制造新进程（prefork 会按负载 fork 子进程）。

## 利用步骤

1. 找到 `create_function` 匿名函数与可控回调点（原文：`$_GET["lucky"]()` 调用，`$FLAG = create_function("", 'die(`/read_flag`);');`）。
2. 直接请求 `lucky=%00lambda_1`：若目标 worker 早前已执行过 create_function，计数已 >1，调不到。
3. 并发大量请求（多线程循环建立 keep-alive 连接/挂起占用 worker）逼 Apache prefork 新起子进程。
4. 在洪水请求中/后夹带 `lucky=%00lambda_1` 的触发请求：命中新进程时匿名函数正是 `\x00lambda_1`，回调点执行其函数体（原文读到 flag）。
5. 可循环重试；若不能开新进程，也可按 `%00lambda_N`（N=1,2,…）枚举猜测当前进程的计数。

## PoC

```php
<?php
// php < 8：新进程里第一个 create_function 的运行时名字
var_dump(create_function('', 'return 1;'));   // string(9) "\0lambda_1"

// 匿名函数只存在变量里，回调名来自用户输入
$FLAG = create_function("", 'die(`/read_flag`);');
$f = $_GET["lucky"];    // 传 %00lambda_1 → "\0lambda_1"
$f();
```

```python
# 并发打 prefork Apache 逼出新子进程（原文 fork.py 思路）
import socket, time
from multiprocessing.dummy import Pool
HOST = "target"
def run(i):
    while True:
        s = socket.socket(); s.connect((HOST, 80))
        s.sendall(b"GET / HTTP/1.1\r\nHost: %s\r\nConnection: Keep-Alive\r\n\r\n" % HOST.encode())
        time.sleep(0.5)
Pool(8).map_async(run, range(8))
```
```
# 触发请求带 %00lambda_1
curl -b cookie 'http://target/x.php?...&lucky=%00lambda_1'
```

## 变体与关联

- 关联：[[web-php-rce-create-function-callback-gadget]]（create_function 作为回调点时用 `}` 闭合函数体注入代码——另一条利用点，本卡讲的是「调到已存在的匿名函数」）。
- 关联：[[ctf-web-php-stack-vm-srand-time-canary-call-user-func-array-create-function]]（CTF 栈 VM 题里 call_user_func_array 调 create_function 的用法）。
- 变体：无回调点时可借反序列化 `__destruct`/`__wakeup` 等「名字可控的 callable」；
- 变体：若目标为 PHP-FPM，同理可借并发/新 worker 拿 `\x00lambda_1`；在同一请求内自己再调一次 create_function 后枚举 `\x00lambda_N` 也可行（若 N 可推断）。

## 检测与防御

- 防御：升级 PHP 8（create_function 已移除）；代码里禁止把用户输入当函数名/回调直接调用，必须白名单校验；对 callable 参数做映射表。
- 检测：请求参数（URL 解码后）出现 `\x00lambda` / `%00lambda`；短期大量并发连接导致 prefork 子进程数组增。
- 检测：审计代码中的 `create_function`、`$var(...)` 动态调用与 `call_user_func($_GET[...])`。
