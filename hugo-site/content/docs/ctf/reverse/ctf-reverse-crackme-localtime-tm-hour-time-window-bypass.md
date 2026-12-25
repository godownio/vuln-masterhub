---
id: ctf-reverse-crackme-localtime-tm-hour-time-window-bypass
title: CrackMe 时间窗校验：cur_hour() 取 localtime 的 struct tm 偏移 8（tm_hour），(hour-5)≤1 无符号比较只放行 5–6 点，把系统时间改到 05:00–06:59 即过时间条件
type: scenario
domain: ctf
path: ctf/reverse
technique: crackme-localtime-tm-hour-time-window
tags:
- ctf
- reverse
- crackme
- localtime
- tm-hour
- time-based
- radare2
- system-time
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T01:56:43+08:00'
  notes: 已对照原文 crackme07 小节核对：cur_hour 调 localtime 取 struct tm 偏移 8（tm_hour）、main 中 sub ebx,5; cmp ebx,1; jbe 0x985（小时 5-6 点，即 05:00-06:59）、argv[1] 与静态串比较、改系统时间通过均与原文一致；卡内 date -s / faketime 为通用绕过补充（原文建议熬夜或临时改系统时间）；dedup 除自身外 top 候选全为 new（fixed-timestamp-difftime 反调试 0.8649 等），dedup_review 成立；原文无受影响版本；未实机复现。
url: /docs/ctf/reverse/ctf-reverse-crackme-localtime-tm-hour-time-window-bypass/
draft: false
kb_aliases:
- localtime tm_hour 时间窗
- 时间锁 crackme 改系统时间
- cur_hour 校验 5 到 6 点
- struct tm 偏移 8 tm_hour
- 改系统时间 过 crackme
- faketime crackme
---

## 一句话结论

CrackMe 的 `sym.cur_hour` 调 libc `localtime` 后取 `struct tm` 偏移 8 的 `tm_hour`（当前小时），main 里 `sub ebx, 5; cmp ebx, 1; jbe` 做无符号 ≤1 比较——只在 5 点或 6 点（05:00–06:59）放行：把系统时间改到该窗口（或 `faketime`/hook localtime）即可满足时间条件，再配合逆出的静态串比较即可通过。

## 原理

- **struct tm 布局**：9 个 int 依次为 `tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst`，每个 4 字节 → `tm_hour` 在偏移 8。
- `sym.cur_hour`：`call localtime` 拿到 `struct tm *` 后返回 `[ptr + 8]`（四字节）即当前小时。
- main 里的判断：

  ```text
  call sym.cur_hour
  mov ebx, eax
  ...
  sub ebx, 5
  cmp ebx, 1
  jbe 0x985
  ```

  `jbe` 是无符号比较：`(hour - 5) <= 1`（无符号）⇔ hour ∈ {5, 6}，即 05:00–06:59。
- 另一个条件是把 argv[1] 与一个静态字符串比较；两者同时满足才成功 → 时间条件靠改时间绕过，字符串照常静态逆出。

## 触发条件

- CrackMe 用 `localtime`/`time`/`gettimeofday` 等取当前时间做成功条件（`tm_hour` 窗口或日期范围）；
- 可改本机系统时间（root/容器）或可用 `faketime`/LD_PRELOAD/gdb 改返回值。

## 利用步骤

1. radare2：`aaa` → `afl` 找 `cur_hour`（或 `localtime` 的交叉引用）→ `pdf`，确认取了 `[localtime 返回值 + 8]`。
2. `pdf main`：看到 `sub ebx, 5; cmp ebx, 1; jbe` → hour ∈ [5, 6]。
3. 改时间或伪造时间（`date -s "05:30"` / `faketime '05:30' ./crackme <串>`）。
4. 用逆出的静态串运行，时间窗 + 串比较都过 → 成功。

## PoC

```text
# 改到窗口内（容器/root 环境）
date -s "05:30"
./crackme <逆出的静态串>

# 不动系统时间：用 faketime 拦截 time/localtime
faketime '05:30' ./crackme <逆出的静态串>
```

```text
; radare2 看到的判断（(hour - 5) 无符号 <= 1 → hour 为 5 或 6）
sub ebx, 5
cmp ebx, 1
jbe 0x985
```

```c
/* struct tm 偏移 8 == tm_hour */
struct tm { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; };
```

## 变体与关联

- 同类时间门：[[code-analysis-reverse-anti-debug-fixed-timestamp-difftime-exit]]（localtime64 改写 tm → mktime → difftime 与当前时间比较后 ExitProcess）、[[ctf-reverse-prime-constrained-time-three-prime-rsa]]（时间范围约束 + RSA 变体）。
- 变体：时间来自 `time()`/`gettimeofday`/`clock_gettime`/`GetSystemTime`；判断可能是有符号 `jl/jle`（负数小时无意义，结论同）；也可能是 tm_yday/tm_min 等其它字段窗口。
- 边界：无 root 不能改系统时间时 → `faketime`/LD_PRELOAD 拦截 time/localtime，或 gdb 断点改 EAX；若时间来自服务端或带签名时间戳，本地改时间无效。
- 关联：[[ctf-reverse-crackme-cpuid-vendor-string-suffix-password]]（同文另一练习：口令随 CPU 厂商串变化）。

## 检测与防御

- CTF 视角：见到 `localtime`/时间比较先算窗口，能改时间就直接改（`date -s`/`faketime`），别硬逆时间库。
- 软件保护视角：不要用本机时间做许可/试用判断（易改）；如需时间限制，用服务端时间或签名时间戳。
