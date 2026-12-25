---
id: web-php-rce-appended-redirect-separator-visible-output
title: 命令执行代码在用户命令后追加「> /dev/null 2>&1」致无回显：用分号截断重定向让前置命令输出可见
type: scenario
domain: web
path: web/php/rce
technique: command-injection-appended-redirect-truncate-visible
tags:
- php
- rce
- command-injection
- blind-rce
- redirect
- semicolon
- backslash
- blacklist
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1092
  verified_at: '2026-12-12T21:50:08+08:00'
  notes: 已对照原文与截图02核对：system($cmd." > /dev/null 2>&1")追加重定向下注入ca\t /Fl@@@g;ls，分号前命令输出回显；反斜杠拆词绕过命令名黑名单与截图一致；未能复跑PoC，环境未验证
url: /docs/web/php/rce/web-php-rce-appended-redirect-separator-visible-output/
draft: false
kb_aliases:
- 追加输出重定向绕过
- dev/null 吞输出
- 分号截断重定向
- 无回显命令执行恢复输出
- 反斜杠拆 cat
---

## 一句话结论

当代码把用户输入拼进 `system()` 等 sink 并统一追加 `> /dev/null 2>&1` 时，页面「无回显」并非命令没执行，而是重定向只作用于命令列表的最后一段；注入 `;`、`&&`、`|`、换行等命令分隔符，把要观察的命令排在追加的重定向之前（如 `id;ls` 变成 `id;ls > /dev/null 2>&1`），第一条命令的标准输出就直接回到页面。

## 原理

- **shell 重定向的绑定范围**：在 `cmd1; cmd2 > file` 中，重定向只属于 `cmd2` 这条简单命令，不影响 `cmd1`。代码在拼接串末尾追加 `> /dev/null 2>&1`，实际只吞掉了「最后一条命令」的 stdout/stderr。
- **分隔符决定分句**：`;`（顺序执行）、`&&`/`||`（条件执行）、`|`（管道）、换行都是 shell 的控制操作符，会在追加的重定向之前把注入串切成多条命令。攻击者提交 `;ls` 后，拼接结果是 `;ls > /dev/null 2>&1`，`ls` 的输出没有被重定向，原样返回给 PHP 并输出到页面。
- **为什么看起来像盲执行**：开发者以为「拼接了 `> /dev/null 2>&1`，回显必然被丢弃」，但重定向语法的优先级/作用域只覆盖最后一条命令；只要注入点允许控制操作符，就能把命令放到重定向管辖范围之外。
- **与关键词过滤的关系**：本场景常与命令名黑名单同时出现，此时用 shell 反斜杠转义（`ca\t` 等价 `cat`、`fla\g` 等价 `flag`）等原文不含被禁子串的写法，既绕过滤又保持命令语义（过滤发生在 shell 解析之前，反斜杠在词法阶段被删除）。

## 触发条件

- 存在命令执行 sink，且代码把用户可控串与固定后缀 `> /dev/null 2>&1`（或类似 `2>&1 >/dev/null`、`> NUL` 等）拼接后交给 shell。
- 注入点未被过滤或可绕过控制操作符（`;`、`&&`、`|`、换行至少一个可用）。
- 目标 shell 为 sh/bash（Linux）或 cmd（Windows `&`、`|` 同理）。
- 无需文件读取或外带通道——命令输出直接回页面即可。

## 利用步骤

1. 先提交简单探测 `;id` 或 `;ls`，观察页面是否出现命令输出，确认「无回显」只是追加重定向造成。
2. 若命令名/文件名在黑名单中（如 `cat`、`flag`），用反斜杠拆词：`ca\t /flag`、`fla\g`，或以引号拼接、变量拼接、通配符等等价改写。
3. 组合成 `ca\t /flag;ls`（示例）：分号前读 flag 回显，分号后的命令继续被 `/dev/null` 吞掉，不影响页面输出。
4. 确认回显后，按需升级为写 webshell、反弹 shell 或外带数据。

## PoC

```http
GET /?sha256=<满足前缀校验的值>&cmd=ca\t /flag;ls HTTP/1.1
Host: target
```

服务端实际执行：

```sh
ca\t /flag;ls > /dev/null 2>&1
```

shell 解析为 `cat /flag` 与 `ls > /dev/null 2>&1` 两条命令：前者输出 flag 到页面，后者被静默。

## 变体与关联

- 分隔符变体：`;` 被拦时用 `&&`、`||`、`|`、换行（URL 编码 `%0a`），见 [[web-php-rce-command-separator-blacklist-partial-replace]]。
- 关键词拆词：反斜杠、引号、变量拼接、通配符等等价改写见 [[web-php-rce-command-name-blacklist-equivalent-rewrites]]；`$IFS$9` 顶空格的写马组合见 [[web-php-rce-ifs-backslash-filter-write-webshell]]。
- 真正的盲执行（输出确被吞且无分隔符可用）：改走写文件落盘回读或时间盲注，见 [[web-php-blind-rce-time-oracle-ifs-base64-char-bruteforce]]。
- 边界：若代码用 `escapeshellarg` 整体转义、或只允许单个命令且不允许控制操作符，本手法失效。

## 检测与防御

- 防御：不要拼接 shell 命令，改用参数数组 + `shell=False`/`escapeshellarg` + 白名单（如 IP 格式校验）；确需丢弃输出时也不要把用户串放在 `shell -c` 中解析。
- 防御：把 `;`、`&`、`|`、换行、反引号等控制符作为整体拒绝，而不是依赖追加 `> /dev/null` 掩盖输出。
- 检测：请求参数中出现 `;`、`&&`、`|`、`%0a`、`\` 夹在命令名中间等特征；命令执行日志中出现「多命令串联、末尾带重定向」的进程参数。
