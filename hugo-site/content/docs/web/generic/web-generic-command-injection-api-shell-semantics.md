---
id: web-generic-command-injection-api-shell-semantics
title: 命令注入成立性判定：按语言/API 判断命令执行是否经过 shell（PHP popen→sh -c、Java execve argv、Python subprocess shell=False）
type: scenario
domain: web
path: web/generic
technique: command-injection-api-shell-semantics-assessment
tags:
- web
- command-injection
- php
- java
- python
- popen
- execve
- shell
- dash
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1256
  verified_at: '2026-12-14T15:15:22+08:00'
  notes: 已对照原文核对：原文为命令注入成因分析，无图片。卡内 PHP 调用链（system/exec/passthru 经 php_exec_ex→php_exec→VCWD_POPEN；shell_exec/popen 直接 VCWD_POPEN；proc_open 用 execle/execl 执行 /bin/sh -c；pcntl_exec 用 execve 执行 /bin/sh -c）、Java Runtime.exec→ProcessBuilder→ProcessImpl→vfork/execve 直传 argv（execve(/usr/bin/id, [id, &&, id]) 不执行第二条）、Python os.system 经 sh -c 与 subprocess 默认 shell=False、/bin/sh→dash 特性限制、strace 6 次 execve(/bin/sh) 均与原文一致。原文为通用机制分析未标注组件版本，affected_versions 留空正确。dedup：top 候选为 Java FFM/RASP、Java exec 重载语义、LLaMA-Factory Popen(shell=True) 等具体 sink 实例卡，本卡为跨语言判定方法，差异成立；dup-scan.json 无涉及本卡 pair。卡内无 sources 字段、路径 web/generic 合法、domain 与 path 首段一致、无 CTF/比赛名称。未验证点：未在实机重跑 strace demo。
url: /docs/web/generic/web-generic-command-injection-api-shell-semantics/
draft: false
kb_aliases:
- 命令注入成因
- 命令执行 API shell 语义
- PHP popen sh -c
- Java Runtime.exec 不经过 shell
- Python subprocess shell=False
- strace 验证命令注入
---

## 一句话结论

命令注入是否成立，取决于命令执行 API 是否把用户输入交给 shell 解释：PHP 的 `system/exec/passthru/shell_exec/popen/proc_open/pcntl_exec` 最终都经 `popen`/`execve` 调用 `sh -c`，元字符天然可注入；Java `Runtime.exec`/`ProcessBuilder` 把参数数组直接交给 `execve`，不经过 shell，`&&`/`|` 只是普通参数；Python `os.system` 走 `sh -c`，`subprocess` 默认 `shell=False` 直接 `execve`。用 `strace -f -e trace=execve` 跟踪实际系统调用即可判定。

## 原理

- **PHP 统一走 popen → sh -c**：`system`/`exec`/`passthru` 的调用链是 `php_exec_ex -> php_exec -> VCWD_POPEN`；`shell_exec` 与 `popen` 直接调用 `VCWD_POPEN`；`proc_open` 在 `proc_open.c` 中用 `execle/execl` 执行 `/bin/sh -c`；`pcntl_exec` 用 `execve` 执行 `/bin/sh -c`。`VCWD_POPEN` 在 `zend_virtual_cwd.c` 中实现为 `virtual_popen -> popen_ex`，最终进入 glibc 的 `popen`（`_IO_new_popen -> _IO_new_proc_open -> spawn_process -> __posix_spawn`），由 `sh -c` 解析命令字符串。因此 PHP 侧 `; | & \` $()` 等元字符都会被 shell 解释，注入成立。
- **Java 直接 execve**：`Runtime.getRuntime().exec` 实际调用 `ProcessBuilder`，再由 `ProcessImpl` 用 `vfork` + `execve` 把参数数组原样传给内核，没有 `sh -c`。示例 `exec(new String[]{"/usr/bin/id","&&","/usr/bin/id"})` 的跟踪结果为 `execve("/usr/bin/id", ["/usr/bin/id", "&&", "/usr/bin/id"], ...)`——`&&` 只是 id 的一个参数，不会执行第二条命令。数组/参数前缀可控时仍可通过控制可执行文件或首参数注入（另见 Runtime.exec 分词卡与 Windows bat 卡）。
- **Python 取决于 API**：`os.system('id')` 对应 `execve("/bin/sh", ["sh","-c","id"])`；`subprocess.check_output('id')`（默认 `shell=False`）对应 `execve("/usr/bin/id", ...)`，不经 shell。
- **/bin/sh 通常是 dash**：多数 Linux 发行版 `/bin/sh -> dash`；dash 不支持 `function` 关键字、here string、数组、`++` 等 bash 特性，依赖这些语法的 payload 在 `sh -c` 下会失败，需要按 dash 语法改写或显式 `bash -c`。Windows 的 `_popen` 最终调用 `CreateProcess` 而非 `sh -c`，行为与 Linux 不同（见 Windows CreateProcess 卡）。

## 触发条件

- 代码审计/黑盒测试中发现命令执行 sink（`system`/`exec`/`Runtime.exec`/`os.system` 等），需要判定用户输入能否进入 shell。
- 能读到实现（源码或反编译）或能在目标上执行 `strace` 观察 `execve` 参数。
- 经 shell 的 sink 需用户输入可进入命令字符串且未被转义；不经 shell 的 sink 需能控制可执行文件或参数前缀。

## 利用步骤

1. 识别 sink 对应的语言与 API（PHP `system`、Java `Runtime.exec`、Python `os.system` 等）。
2. 判定是否经过 shell：PHP 系默认经 `sh -c`；Java `exec`/`ProcessBuilder` 数组形式不经 shell；Python `subprocess` 默认不经 shell。
3. 经 shell 时直接使用 `; | & \` $()` 等元字符拼接命令；不经 shell 时改用参数前缀/可执行文件控制或改打 Windows `bat/cmd` 路径。
4. 用 `strace -f -e trace=execve`（Linux）确认实际调用形态：出现 `execve("/bin/sh", ["sh","-c",...])` 说明经 shell，可直接注入；出现 `execve("/usr/bin/id", [...])` 说明 argv 直传，元字符无效。

## PoC

```php
<?php system('id'); echo exec('id'); passthru('id'); echo shell_exec('id');
$p = proc_open('id', $d, $pipes); $h = popen('/usr/bin/id 2>&1','r'); pcntl_exec('/usr/bin/id');
```
`strace -f -e trace=execve php 1.php` 可见 6 次 `execve("/bin/sh", ["sh", "-c", ...])`。

```java
String[] cmd = {"/usr/bin/id", "&&", "/usr/bin/id"};
Runtime.getRuntime().exec(cmd);
```
`strace -f -e vfork,execve java Main` 可见 `execve("/usr/bin/id", ["/usr/bin/id","&&","/usr/bin/id"], ...)`，`&&` 未被执行。

```python
import os, subprocess
os.system('id')                 # execve("/bin/sh", ["sh","-c","id"])
subprocess.check_output('id')   # execve("/usr/bin/id", ...)
```

## 变体与关联

- Windows：`_popen`/`CreateProcess` 语义不同，`.bat/.cmd` 目标会自动经 `cmd.exe /c`，见 [[web-generic-command-injection-windows-createprocess-bat-quote]]。
- Java `Runtime.exec(String)` 单字符串会被 `StringTokenizer` 按空格分词且不经 shell，需要 `bash -c $@|bash` 一类技巧，见 [[web-java-rce-runtime-exec-string-tokenizer-bash-revshell]]。
- dash/bash 差异：payload 依赖 bash 特性时显式 `bash -c`；PHP 侧还可考虑 `disable_functions` 对具体函数的禁用。
- 其他语言：Perl `open` 管道、Ruby `system`、Node `child_process.exec`（经 shell）与 `execFile/spawn`（不经 shell）同理判定。

## 检测与防御

- 代码侧：优先使用不经 shell 的 API（argv 数组、`shell=False`），对必须经 shell 的调用做严格白名单与转义；禁止把用户输入拼进命令字符串。
- 检测：进程树出现 Web 进程 → `sh -c` → 系统命令的父子链；`execve` 审计中 `sh -c` 携带 `; | &` 等元字符。
- 防御：最小权限运行、`disable_functions`、RASP hook 命令执行函数；上线前用 strace 核查 sink 的真实调用形态。
