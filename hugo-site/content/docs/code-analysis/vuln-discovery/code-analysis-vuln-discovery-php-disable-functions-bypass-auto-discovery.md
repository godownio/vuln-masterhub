---
id: code-analysis-vuln-discovery-php-disable-functions-bypass-auto-discovery
title: 系统化搜索 PHP disable_functions 绕过的自动化方法：抽取内置函数参数类型（ReflectionFunction / frida hook zend_parse_parameters / GDB 读 ZPP 宏 zifargs / 报错信息推断 zifargs_error）→ strace 跟踪 execve 找出会起子进程的函数（mail() → /bin/sh → sendmail）→ 配 putenv+LD_PRELOAD 绕过
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: php-disable-functions-bypass-auto-discovery-param-extract-tracing
tags:
- php
- disable-functions
- vuln-discovery
- tracing
- gdb
- zpp
- strace
- ld-preload
- methodology
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1380
  verified_at: '2026-12-18T21:44:37+08:00'
  notes: 已对照原文核对：ReflectionFunction 粗分 ARRAY/STRING 示例、frida hook zend_parse_parameters、PHP7 ZPP 宏变化、zifargs/zifargs_error 的 GDB 输出（md5→STRING OPTIONAL BOOL、time→OPTIONAL LONG BOOL、array_map→CALLABLE、zifargs_error array_map→CALLABLE ARRAY）、strace -f mail() 的 execve /bin/sh -c /usr/sbin/sendmail 与 ENOENT、putenv+LD_PRELOAD 落点均与原文一致；关联卡 id 均已核实存在；原文未给受影响版本，未填版本。
url: /docs/code-analysis/vuln-discovery/code-analysis-vuln-discovery-php-disable-functions-bypass-auto-discovery/
draft: false
kb_aliases:
- PHP disable_functions 绕过挖掘
- zifargs
- zifargs_error
- ZEND_PARSE_PARAMETERS 参数抽取
- strace 跟踪 PHP 函数 execve
- PHP 内置函数参数推断
- PHP disable_functions bypass 自动搜索
---

## 一句话结论

系统找 PHP disable_functions 绕过可自动化成三步：① 枚举全部 PHP 内部函数并抽出每个函数的参数个数/类型（ReflectionFunction 粗分、frida hook `zend_parse_parameters`、带符号 PHP + GDB 解析 `ZEND_PARSE_PARAMETERS_START…END` 里的 `Z_PARAM_*` 宏、或解析 PHP 报错信息推断）；② 用抽出的参数真正调用每个函数并 strace/ltrace 跟踪；③ 在跟踪里找 `execve` 等危险调用——例如 `mail("aaa",...)` 会 execve `/bin/sh -c /usr/sbin/sendmail -t -i`，若 `putenv` 未禁用即可设 LD_PRELOAD 走 LD_PRELOAD 绕过。

## 原理

- **动机**：imap_open（CVE-2018-19518）这类“未禁用函数向 OS 注入命令”的绕过与 ShellShock 同型——disable_functions 只禁了列出的函数，只要还有未禁用的 PHP 函数会触达 OS 就有绕过的可能。作者想自动化地找这类绕过。
- **① 参数抽取**（只有把函数用正确参数调起来，跟踪里才会走到危险路径）：
  - `get_defined_functions()` 取 internal 列表（先排除 sleep/usleep/readline/dns_get_record 等耗时或干扰函数），再用 `ReflectionFunction` 看参数——但只能区分 `ARRAY` 与 `STRING`（示例输出如 `iterator_apply STRING STRING ARRAY`）。
  - frida hook `zend_parse_parameters` 能拿 PHP5 的真实参数类型；PHP7 改用 ZPP 宏（`ZEND_PARSE_PARAMETERS_START` / `Z_PARAM_STR` 等），不能简单 hook。
  - 带符号编译 PHP（`./configure CFLAGS="-g -O0"; make`）后，在 GDB 里 `list zif_<func>` / `php_<func>` / `php_if_<func>`，抓 `ZEND_PARSE_PARAMETERS_START…END` 之间的 `Z_PARAM_STR/LONG/BOOL/ARRAY/CALLABLE/...` 解析出类型（作者的 `zifargs` GDB 命令：`zifargs md5` → STRING OPTIONAL BOOL；`zifargs time` → OPTIONAL LONG BOOL；`zifargs array_map` → CALLABLE，漏了第二个 ARRAY 参数）。
  - 漏检的用**报错信息推断**（`zifargs_error`）：无参调用读 “expects at least N parameters”，再填 `'aaa'` 逐个读 “expects parameter i to be …” 的告警类型，换成对应类型（array('a')/'var_dump'/1337）再试，拿到完整参数表（`array_map` → CALLABLE ARRAY）。
- **② 跟踪**：用 `strace -f` / ltrace 以抽出的参数调用每个函数，日志保存。
- **③ 找危险调用**：grep `execve` 等。原文例子：
  `strace -f /usr/bin/php -r 'mail("aaa","aaa","aaa","aaa");' 2>&1 | grep exe` 看到 `/bin/sh -c /usr/sbin/sendmail -t -i`、`/usr/sbin/sendmail -t -i`（ENOENT）——mail() 起了子进程。若 putenv 可用，就能 set `LD_PRELOAD` 让恶意 .so 在子进程被加载（CHANKRO 的做法），即一个 disable_functions 绕过候选。
- 作者说明这套“天真”的方法同样可复用进 fuzzing（覆盖其它代码段/忽略的 fuzz 实例）。

## 触发条件

- 需要与目标同版本、同架构的 PHP 做分析：能拿源码符号（自编译 `CFLAGS="-g -O0"`）、能跑 GDB，或能本地跑 php + strace/ltrace。
- 目标 disable_functions 已开，且存在未被禁用、会触达 OS/子进程的 PHP 函数。
- 想落到真正绕过，还需相应条件（如 LD_PRELOAD 线要求 putenv 未禁用、glibc、可上传 .so）。

## 利用步骤

1. 收集内置函数并抽参数：`get_defined_functions()` 过滤掉干扰函数 → `ReflectionFunction` 出 ARRAY/STRING 粗表；有符号 PHP + GDB `zifargs` 解析 ZPP 宏拿精确类型；漏的用 `zifargs_error` 从报错推断补齐。
2. 按参数表批量生成调用脚本（每函数一次），`strace -f` / ltrace 跟踪并保存日志。
3. 在日志里 grep `execve`（以及其它 fork/exec、调外部程序的行为），列出会起子进程/调外部程序的函数候选。
4. 对候选逐个验证能否用于绕过：如有 putenv → LD_PRELOAD 恶意 .so（constructor 执行命令，CHANKRO 式）、PATH/GCONV_PATH 等环境变量劫持。
5. 原文示例：`mail()` → `/bin/sh -c /usr/sbin/sendmail` 子进程 → putenv 设 LD_PRELOAD。

## PoC

```php
<?php
// 用 ReflectionFunction 粗取每个内部函数的参数个数（ARRAY/STRING）
$all = get_defined_functions();
$bad = array('sleep','usleep','time_nanosleep','time_sleep_until','pcntl_sigwaitinfo','pcntl_sigtimedwait','readline','readline_read_history','dns_get_record','posix_kill','pcntl_alarm','set_magic_quotes_runtime','readline_callback_handler_install',);
$all = array_diff($all["internal"], $bad);
foreach ($all as $function) {
    $parameters = "$function ";
    $f = new ReflectionFunction($function);
    foreach ($f->getParameters() as $param) {
        $parameters .= $param->isArray() ? "ARRAY " : "STRING ";
    }
    echo substr($parameters, 0, -1)."\n";
}
?>
```

```text
# 带符号 PHP + GDB：解析 ZPP 宏（作者自写命令）
pwndbg> zifargs md5
STRING OPTIONAL BOOL
pwndbg> zifargs time
OPTIONAL LONG BOOL
pwndbg> zifargs_error array_map
array_map(2):
CALLABLE ARRAY
```

```bash
# 跟踪：mail() 会起 /bin/sh -c /usr/sbin/sendmail 子进程
strace -f /usr/bin/php -r 'mail("aaa","aaa","aaa","aaa");' 2>&1 | grep exe
# execve("/usr/bin/php", [...]) = 0
# execve("/bin/sh", ["sh", "-c", "/usr/sbin/sendmail -t -i "], ...) = 0
# execve("/usr/sbin/sendmail", ["/usr/sbin/sendmail", "-t", "-i"], ...) = -1 ENOENT
```

## 变体与关联

- 具体绕过卡：`web-php-rce-disable-functions-ld-preload`（putenv + mail/sendmail + LD_PRELOAD 的主线）、`web-php-rce-disable-functions-errorlog-sh-shared-lib-constructor`、`web-php-rce-disable-functions-imagick-ept-ghostscript-ldpreload-fflush` 等 web/php/rce 下 disable_functions 系列。
- 动机相关：`web-php-rce-imap-open-proxycommand-cve-2018-19518`（同类“未禁用函数向 OS 注入命令”）。
- 方法学参照：`code-analysis-vuln-discovery-local-fuzzing-harness-function-extraction`、`code-analysis-vuln-discovery-php-pop-chain-manual-tracing` 等 vuln-discovery 卡。
- 变体：frida hook `zend_parse_parameters`（PHP5）；PHP7 用 ZPP 宏 + GDB；无文档/mixed 参数用报错信息推断补齐。

## 检测与防御

- 防御：disable_functions 之外要评估 putenv/mail/curl/imagick 等“能触达 OS”的函数是否一并禁掉；配合 open_basedir、Suhosin、容器 seccomp/AppArmor 真正限制进程创建。
- 检测：服务器上出现批量 `php -r` 调用探测、strace/ltrace 附加 PHP 进程、GDB 挂 PHP 等异常行为可告警；
- 对研究者：ReflectionFunction → 符号/GDB ZPP 解析 → 报错推断 的三级参数抽取 + 跟踪，可把“哪些未禁用函数能触达 OS”的探测自动化。
