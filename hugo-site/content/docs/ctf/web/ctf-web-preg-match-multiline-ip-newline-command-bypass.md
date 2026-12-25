---
id: ctf-web-preg-match-multiline-ip-newline-command-bypass
title: preg_match /im 多行锚点放行换行注入：合法 IP 行后 %0a 接命令，c\at /fl\ag 拆词过黑名单
type: scenario
domain: ctf
path: ctf/web
technique: preg-match-multiline-ip-newline-command-bypass
tags:
- ctf
- web
- php
- command-injection
- preg-match
- multiline
- newline
- blacklist-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1385
  verified_at: '2026-12-19T12:33:24+08:00'
  notes: 已对照原文源码核对 /im 正则、黑名单与 %0a + c\at /fl\ag PoC 一致；dedup 仅命中自身，related 为缺锚定/无 /s 等不同成因；未实机复现
url: /docs/ctf/web/ctf-web-preg-match-multiline-ip-newline-command-bypass/
draft: false
kb_aliases:
- preg_match /m 换行绕过
- IP 正则换行命令注入
- c\at /fl\ag 拆词
- 多行锚点 绕过 校验
- 换行符 %0a 绕过 IP 校验
---

## 一句话结论

接口先用 `preg_match("/^\d+\.\d+\.\d+\.\d+$/im", $ip)` 校验「像 IP」，再用黑名单 `preg_match("/\?|flag|}|cat|echo|\*/i", $ip)` 拦关键词后执行命令；因为 `/m` 修饰符让 `^`/`$` 按行匹配，只要**第一行**是合法 IP，换行后附加任意命令仍能通过第一道正则：`1.1.1.1%0a<cmd>`；命令里的 `cat`/`flag` 被黑名单拦时用反斜杠拆词 `c\at /fl\ag`（shell 会去掉反斜杠还原）即可读出 flag。

## 原理

- PHP `preg_match` 的 `/m`（multiline）让 `^` 和 `$` 匹配字符串中每一行的行首/行尾；`/^\d+\.\d+\.\d+\.\d+$/im` 只要求「存在某一行」是合法 IP → `1.1.1.1\n任意内容` 仍然匹配成功（返回 1）。
- PHP 里 `$` 默认也匹配末尾换行前；配合 `/m` 更让每一行都参与，所以正则不是整串校验，换行后内容不受格式约束。
- 校验通过后 `$ip` 进入 `system()`/`preg_match` 附近的命令拼接（如 ping 或直接 `system($ip)`）：`\n` 在 shell 里等价于命令分隔符，第二行成为独立命令。
- 第二道黑名单是子串匹配 `\?|flag|}|cat|echo|\*`：shell 反斜杠是转义符，`c\at` → `cat`、`/fl\ag` → `/flag`；正则匹配不到连续的 `cat`/`flag`，黑名单被绕过。`*` 被禁也可以不用通配符。
- 本质：**用错修饰符的锚点正则 + 没有拒绝换行**，使「格式校验」和「实际执行」看到的内容不是同一个整体（第一行合法、第二行任意）。

## 触发条件

- 输入先经过 `preg_match('.../im')` 的某格式校验（IP、URL、域名、数字等），通过后该输入被拼进 shell 命令或 `system` 类调用。
- 正则带 `/m`（或 `$` 只匹配末行）而没有用 `\A...\z` 做整串锚定，且未过滤 `\n`、`\r`。
- 存在关键词黑名单但只做简单子串匹配（可用反斜杠/引号/换行等拆分）。

## 利用步骤

1. 从源码确认校验为 `preg_match("/^\d+\.\d+\.\d+\.\d+$/im", $ip)`，黑名单含 `?|flag|}|cat|echo|*`。
2. 第一行填合法 IP，第二行放命令：`1.1.1.1\n<cmd>`；HTTP 表单/URL 中把换行写成 `%0a`。
3. 关键词 `cat`/`flag` 用反斜杠拆：`c\at /fl\ag`。
4. 提交 `ip=1.1.1.1%0ac\at /fl\ag` → 响应（或 whois 输出回显）返回 flag。

## PoC

```text
POST /  ip=1.1.1.1%0ac\at /fl\ag
# URL 解码后 $ip = "1.1.1.1\nc\at /fl\ag"
# 第一行匹配 /^\d+\.\d+\.\d+\.\d+$/im
# shell 执行: 1.1.1.1  (命令 not found 之类无妨) 然后 c\at /fl\ag -> cat /flag
```

```bash
curl -s 'http://<target>/' --data-urlencode $'ip=1.1.1.1\nc\\at /fl\\ag'
```

## 变体与关联

- 关联：[[web-php-rce-regex-backslash-escape-command-injection]]（`ca\t /fl\ag` 反斜杠拆词绕过黑名单的详细原理，本稿复用了该手法）、[[web-php-rce-preg-match-newline-singleline-blacklist-json-path-jail]]（相反情形：无 `/s` 时 `.` 不匹配换行，使 `^.*黑名单.*$` 失配放行）。
- 变体：用 `%0d%0a`；直接把命令接在合法格式后用 `|`/`;` 连接（若没被黑名单禁）；黑名单禁 `\` 时改用 `$@`（如 `c$@at`）、引号 `'c'at`、`${PATH:0:1}` 等；`$ip` 拼进 `ping -c 1 $ip` 时还可用换行后参数注入。
- 边界：代码用 `\A...\z` 或 `trim` 掉换行、或把 `\n` 显式过滤则失效；用 `escapeshellarg`/`escapeshellcmd` 或 `filter_var(FILTER_VALIDATE_IP)` 则换行进不来。

## 检测与防御

- 防御：格式校验用 `filter_var($ip, FILTER_VALIDATE_IP)` 之类的严格校验并拒绝换行（`preg_match('/[\r\n]/', $x)` 直接拒）；正则用 `\A...\z` 整串锚定，不要用 `/m`；绝不把用户输入拼进 `system()`/shell，必须用 `escapeshellarg`、参数数组形式执行（如 `proc_open` 数组）。
- 检测：请求参数中出现 `%0a`/`%0d` 或解码后有换行的单行格式字段；命令日志/告警里出现带反斜杠的命令词（`c\at`、`/fl\ag`）；审计 `/im` 正则校验 + 后续命令拼接的代码模式。
