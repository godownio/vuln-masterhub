---
id: web-php-rce-got-hijack-proc-self-mem-shellcode-disable-functions-rasp-bypass
title: 纯 PHP 文件函数解析 ELF 劫持 GOT + /proc/self/mem 注入 shellcode：绕过 disable_functions 与宝塔 RASP 命令执行拦截
type: scenario
domain: web
path: web/php/rce
technique: php-got-overwrite-proc-self-mem-shellcode-rasp-bypass
tags:
- php
- disable-functions
- got
- plt
- elf
- proc-self-mem
- shellcode
- rasp
- baota
- bypass
- rce
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-22'
verification:
  verified_by: verifier-V998
  verified_at: '2026-11-22T00:21:33+08:00'
  notes: 已对照原文及5张图核对：纯PHP解析/proc/self/exe的ELF段表/.rela.plt/.dynsym得open@GOT、/proc/self/maps取PIE基址与栈、/proc/self/mem改写GOT与写shellcode、fork(0x39)/setsid(0x70)/fork/execve(0x3b)骨架、readfile触发、GDB断点验证均与原文一致；图03运行输出Stack location/PIE base/Argv/ELF PATH /tmp/ncc，图04 GDB断在0x4203315并显示shellcode，图01/02为堡塔防提权www命令日志。原文注明exp不公开且已提交宝塔修复，卡片按框架描述、未武器化，合理；调试环境PHP7.1.10非受影响区间，未设affected_versions。dedup候选UAF/LD_PRELOAD/GC/外部进程GOT劫持均非同链，dup-scan无pair。
url: /docs/web/php/rce/web-php-rce-got-hijack-proc-self-mem-shellcode-disable-functions-rasp-bypass/
draft: false
kb_aliases:
- PHP GOT 劫持绕过 disable_functions
- /proc/self/mem 写 shellcode
- 宝塔 RASP 绕过
- 堡塔 PHP 安全防护绕过
- readfile 触发 shellcode
- 纯 PHP 执行 shellcode
---

## 一句话结论

在 PHP 已被 `disable_functions` 禁用 exec/system 等函数、且宝塔 RASP/防提权拦截 www 用户执行命令的环境中，仅用 PHP 自带的文件函数就能完成绕过：用 `fopen/fread` 读 `/proc/self/exe` 在纯 PHP 里解析 ELF 的 `.rela.plt`/`.dynsym`/`.dynstr` 定位 libc `open` 的 GOT 项，从 `/proc/self/maps` 取 PIE 基址与栈地址，用 `fopen('/proc/self/mem','wb')` 把 fork/setsid/fork/execve 的 shellcode 写入可写可执行区并把 `open` 的 GOT 指向该 shellcode，最后调用会触发 libc `open` 的 PHP 函数（如 `readfile`）即跳转执行 shellcode——全程不调用任何被禁用的 PHP 执行函数，RASP 在 PHP/命令执行层的 hook 看不到原始 syscall，从而以 www 身份执行任意程序（原文提交宝塔后已修复）。

## 原理

- **disable_functions 的边界**：该配置只禁用 PHP 层的指定函数（system/exec/pcntl_exec 等），并不禁用 `fopen`/`fread`/`fwrite`/`fseek` 等文件操作，也不限制用它们访问 `/proc/self/exe`、`/proc/self/maps`、`/proc/self/mem`。只要有 PHP 代码执行（webshell/eval），这些能力依然存在。
- **纯 PHP 解析 ELF**：ELF 头部（0x28 处 section header offset、0x3a/0x3c/0x3e 的 entsize/num/strndx）→ 遍历 section，按类型 `SHT_STRTAB`/`SHT_RELA`/`SHT_DNYSYM` 记录偏移、大小、入口大小 → 解析 `.rela.plt` 得到「符号名 → GOT 地址」映射，再在 `.dynsym`+`.dynstr` 中取符号名，即可得到 `open` 在 GOT 中的地址（`rel_offset`）。`get_shared_library()` 还能解析出 libc 中 `system` 等符号地址，用于简单场景。
- **为什么改 GOT 能执行任意代码**：程序调用 libc 函数走 `call PLT → GOT 中存放的真实地址`；PLT 只读、GOT 可写。把 `open` 的 GOT 值改成任意地址后，下一次 `open()` 调用即跳转到该地址执行——把 PHP 进程的指令流劫持到攻击者写入的 shellcode。
- **在进程内自写内存**：`/proc/self/maps` 给出 PIE 基址（首个映射区起始）与 `[stack]` 地址；选择一个有可写可执行权限的映射区（原文用 `$pie_base + 0x2333`）作为 shellcode 落点，用 `fopen('/proc/self/mem','wb')`+`fseek`+`fwrite` 直接写自身内存：1）把 `open` 的 GOT 改写成 shellcode 地址；2）把执行文件路径与 argv 字符串写进栈；3）在 shellcode 落点写入「fork/setsid/fork + execve」机器码及路径/argv 指针。
- **syscall shellcode 绕过 RASP**：shellcode 只用 x86_64 系统调用号（fork=0x39、setsid=0x70、execve=0x3b）直接 `syscall`，不经过 libc/PHP 的 system/exec 封装，也不产生 `bash -c` 形式的子进程链；宝塔 RASP/防提权对 PHP 与 www 命令执行的 hook（含 `su www` 场景）因此拦截不到原始 execve。fork→setsid→fork 让目标进程脱离终端/父进程控制，最后 execve 启动提权 exp 或任何程序。
- **触发时机**：GOT 修改要在动态链接器解析完该符号之后、且利用 PHP 正常调用时会用到 `open` 的函数来触发；原文用 `readfile('email->xiaozeend@pm.me', 'r')` 触发（readfile 内部调用 libc open），随即执行 shellcode。GDB 在 GOT 指向的 shellcode 入口下断可验证控制流已达 shellcode。

## 触发条件

- 攻击者已获得 PHP 代码执行（webshell/文件包含/eval 等），可在目标 PHP 进程中运行任意 PHP 代码；
- `disable_functions` 禁用了命令行函数，但 `fopen/fread/fwrite/fseek` 等文件函数可用；
- `/proc` 已挂载且 PHP 进程可读写 `/proc/self/exe`、`/proc/self/maps`、`/proc/self/mem`（open_basedir 未覆盖 /proc 时同样可用）；
- 目标 PHP/系统为 x86_64 ELF（shellcode 需匹配架构与 syscall 号），PHP 进程内存中存在可写可执行映射（JIT/特定构建或原文环境的映射布局）；
- 存在会调用 `open` 等已劫持 libc 函数的可触发 PHP 函数（readfile/file_get_contents 等）。

## 利用步骤

1. 用 PHP 文件函数读取 `/proc/self/exe`，按 ELF 结构解析 section header、`.rela.plt`、`.dynsym`、`.dynstr`，得到 `open` 的 GOT 地址（同时可解析 libc 中 `system` 地址）。
2. 读取 `/proc/self/maps`，取 PIE 基址与 `[stack]` 范围，选定可写可执行落点（如 PIE base + 0x2333）。
3. `fopen('/proc/self/mem','wb')`：把 `open` 的 GOT 值覆写为 shellcode 落点地址。
4. 把目标程序路径与 argv 字符串写入栈，记录 filename/argv 指针。
5. 在 shellcode 落点写入 fork/setsid/fork + execve 的 syscall shellcode（拼入 filename/argv 指针）。
6. 调用 `readfile(...)` 等触发 libc `open` 的函数，控制流跳入 shellcode，以 www 身份执行目标程序；GDB 可在 shellcode 入口断点验证。

## PoC

核心步骤（PHP，完整 ELF 解析类见原文，shellcode 未公开）：

```php
<?php
// 1) 纯 PHP 解析 /proc/self/exe，取 open 的 GOT 地址
$test = new elf();
$test->get_section('/proc/self/exe');
$test->get_reloc();
$open_php = $test->rel_plts['open'];

// 2) maps 取 PIE 基址与栈地址
$maps = file_get_contents('/proc/self/maps');
preg_match('/(\w+)-(\w+)\s+.+\[stack]/', $maps, $stack);
$pie_base = hexdec('0x' . explode('-', $maps)[0]);

// 3) /proc/self/mem 改写 GOT + 写 shellcode
$mem = fopen('/proc/self/mem', 'wb');
$shellcode_loc = $pie_base + 0x2333;
fseek($mem, $open_php);
fwrite($mem, $test->packlli($shellcode_loc));
// 写 filename/argv 到栈、写 shellcode 到 $shellcode_loc（略）

// 4) 触发 libc open -> 跳 shellcode
readfile('email->xiaozeend@pm.me', 'r');
```

```asm
; shellcode 骨架：fork -> setsid -> fork -> execve
push 0x39; pop eax; syscall        ; fork
push 0x70; pop eax; syscall        ; setsid
push 0x39; pop eax; syscall        ; fork
mov rdi, <filename_ptr>
mov rsi, <argv_ptr>
xor edx, edx
push 0x3b; pop eax; syscall        ; execve
```

## 变体与关联

- 关联：对**外部进程**做同类 ELF 解析 + `/proc/<pid>/mem` GOT 覆写注入 shellcode 的手法见 [[pentest-c2-linux-proc-mem-got-hijack]]；本卡是 PHP 进程内、用 PHP 文件函数完成的版本，环境与触发方式不同。
- 关联：PHP 其他 disable_functions 绕过面见 [[web-php-rce-spldoublylinkedlist-unset-uaf-fake-closure-system]]（UAF 伪造 closure handler 指向 zif_system）、[[web-php-rce-uaf-memory-corruption-disable-functions-bypass]]（PHP 8 UAF）、[[web-php-rce-php7-gc-bypass-fpm-unix-socket-cmd]]（GC UAF 打 FPM socket）、[[web-php-rce-iconv-strlen-filter-convert-gconv-bypass]]（GCONV_PATH）。
- 关联：RASP 层绕过的其他思路（Java 线程上下文 fork、native RASP 字符串改写）见 [[web-java-rce-rasp-http-thread-context-new-thread-bypass]]、[[web-java-rce-native-rasp-proc-self-mem-string-patch-load-so]]；宝塔 WAF（HTTP 层）绕过见 [[pentest-c2-antsword-custom-base64-encoder-bt-waf-bypass]]。
- 变体：shellcode 可替换为 msf 载荷；可改劫持其他高频 libc 函数（如 `read`/`write`/`fopen`）适配不同触发点；解析出的 libc `system` 地址可做简单 GOT→system 覆写（但会被 RASP 拦截）。原文注明 exp 不公开、已提交官方修复。
- 边界：PHP 进程无 `/proc/self/mem` 访问权限、open_basedir 覆盖 /proc、采用 seccomp/ptrace/eBPF 等 syscall 层防护、或架构/syscall 号不匹配时失效；PHP 版本/构建变化会影响内存布局与可写可执行区选择。

## 检测与防御

- 检测：PHP 进程访问 `/proc/self/mem`、`/proc/self/exe`、`/proc/self/maps` 的异常行为；webshell 中出现 ELF 解析（`SHT_RELA`、`rel_plts`、`packlli`、`/proc/self/mem`）特征；进程中出现无 `bash -c` 前驱的 execve 子进程（syscall 级监控）；RASP 日志中 `www` 用户异常子进程。
- 防御：在 seccomp/ptrace/eBPF 等系统调用层监控 execve（不要只 hook libc/PHP 层）；限制 PHP 进程访问 `/proc/self/mem`（容器内 hidepid、只读 /proc、open_basedir 覆盖 /proc）；禁用不必要的文件函数/使用 Suhosin、snuffleupagus 等加固扩展；及时更新 PHP 与宝塔 RASP；发现 webshell 后立即隔离并按 IOC 排查持久化。
