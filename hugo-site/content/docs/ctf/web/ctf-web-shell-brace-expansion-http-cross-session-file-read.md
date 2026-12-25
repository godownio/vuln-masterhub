---
id: ctf-web-shell-brace-expansion-http-cross-session-file-read
title: 命令名中的字母被禁时用花括号序列展开拼词（py{o..u}hon、SimpleHTTPSe{q..v}ve{q..v}）启动 HTTP 服务，由同机另一低限制会话取回文件
type: scenario
domain: ctf
path: ctf/web
technique: brace-expansion-spelled-command-http-cross-session-read
tags:
- ctf
- command-injection
- waf-bypass
- shell
- bash
- brace-expansion
- http-server
- cross-session
- file-read
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1177
  verified_at: '2026-12-13T17:57:48+08:00'
  notes: 已对照原文核对：花括号拼词 double eval payload 与跨会话 urllib 读回流程一致；展开机制与两层 eval 解析推演成立
url: /docs/ctf/web/ctf-web-shell-brace-expansion-http-cross-session-file-read/
draft: false
kb_aliases:
- 花括号序列展开绕过字符黑名单
- 用 {o..u} 拼出被禁命令名
- 黑名单下启动 SimpleHTTPServer
- 跨会话经 loopback 读取文件
- 受限 shell 借 HTTP 服务取文件
- 双层 eval 触发花括号展开
---

## 一句话结论

当黑名单连命令名里的个别字母（如 t、r）和 `/ < > & $` 等符号都禁掉时，由于 bash 只在源码解析阶段做花括号展开、参数展开的结果不会再次展开，可以借双层 eval 的重新解析写 `py{o..u}hon`（展开出 python）和 `SimpleHTTPSe{q..v}ve{q..v}`（展开出 SimpleHTTPServer）拼出完整命令：用 `eval eval py{o..u}hon\\ -m\\ SimpleHTTPSe{q..v}ve{q..v}\\;` 启动静态 HTTP 服务把当前目录（含 flag）暴露在 127.0.0.1:8000，再用同一主机上限制更松的另一会话访问该端口把文件读回。

## 原理

- **花括号序列展开拼词**：`{o..u}` 展开为 o p q r s t u，`py{o..u}hon` 展开成 7 个词，其中恰有一个 `python`；`{q..v}` 为 q r s t u v，`SimpleHTTPSe{q..v}ve{q..v}` 展开成 36 个词，其中恰有 `SimpleHTTPServer`。其余拼错的词执行时报 command not found，被 jail 的 `&>/dev/null` 吞掉，不影响结果。原始输入中完全不出现被禁的字母 t、r。
- **为什么需要两层 eval**：bash 的展开顺序里花括号展开最先执行，且只对源码文本生效；`$input` 参数展开的结果不会再做花括号展开。因此必须把输入作为 `eval` 的参数字符串重新解析一次：第一层 eval 拼回字符串并触发花括号展开与去转义，第二层 eval 把结果当脚本再解析，让转义空格与 `;` 恢复为参数分隔符和命令分隔符。
- **反斜杠与 read**：终端 `read`（默认不带 `-r`）会剥掉一层反斜杠，所以输入写 `\\ `（存储为 `\ `）。第一层解析时 `\ ` 让空格不分割该词、花括号按词展开；第一层 eval 用空格把参数拼回字符串后，第二层解析时空格才成为参数分隔符。末尾 `\;` 同理在第二层还原成命令分隔符。
- **跨会话读取**：jail 的各"关卡"是同一主机上的不同低权用户/不同目录。127.0.0.1:8000 上的 HTTP 服务对同机所有会话可见，serve 的是启动者当前目录；限制更松的另一会话用 urllib 请求 `http://127.0.0.1:8000/flag.txt` 即读到严格受限目录中的文件。其输出同样借 `1>&0` 写回终端（见回显卡），在 stdout 被变量捕获的关卡里也能看到结果。
- SimpleHTTPRequestHandler 默认提供目录列表，连目标文件名未知时也能先列目录。

## 触发条件

- bash 且花括号展开开启（默认开启，`set +B` 可关闭）；黑名单允许 `{ } . , \`，被禁的只是命令名中的个别字母与重定向符号。
- 目标文件位于启动服务的当前工作目录（HTTP 服务默认 serve cwd），或可从该目录相对访问。
- 同一主机存在另一个可利用的、限制更松的会话（低关卡用户 shell），且它能访问 loopback 的监听端口；或攻击者网络本身可达该端口。
- 端口 8000 空闲；被占时可换端口（数字通常不在黑名单内）。

## 利用步骤与 PoC

1. 确认当前目录可读、目标文件名（常见 `flag.txt`），统计黑名单禁掉的字母与符号。
2. 在受限会话输入（注意 `read` 会剥一层反斜杠）：
   `eval eval py{o..u}hon\\ -m\\ SimpleHTTPSe{q..v}ve{q..v}\\;`
   服务启动后当前目录（含 flag）暴露在 0.0.0.0:8000。
3. 在同机低限制会话（其 stdout 若被捕获，用 `1>&0` 找回显）执行：
   `python3 1>&0`，再在交互解释器中
   `import urllib.request`，`urllib.request.urlopen("http://127.0.0.1:8000/flag.txt").read()`
   返回文件内容即完成跨会话读取。
4. 变体：用 `python3 -m http.server` 代替 py2 的 SimpleHTTPServer 时同样可用花括号拼词（如 `py{o..u}hon3`）；也可以让服务监听时间更长、把多份文件一起取走。

## 变体与关联

- 花括号拼词要求目标词能拆成"字面片段 + {区间}"且其余展开词执行失败无害；一个词里可同时用多个花括号（笛卡尔积），本例两个 `{q..v}` 生成 36 个候选。
- 若 `?`/`*` 未被禁，glob 通配（如 `/???/???` 指向 /bin/sh）是同类"展开期拼词"手法，见 `ai-security-agent-security-bash-expansion-glob-command-filter-bypass`（前波已验证卡，场景为绕过检测层）。
- 关联：同篇的编码/命令替换绕过见 `ctf-web-shell-eval-char-blacklist-expansion-reconstruct`；`1>&0` 回显原理见 `ctf-web-shell-captured-output-fd-tty-recovery`。

## 检测与防御

- 黑名单校验前先做花括号展开（或直接拒绝 `{`、`}`），并在受限 shell 里考虑 `set +B` 关闭 brace expansion。
- 不要用 eval 对用户输入做二次解析；按解析结果/命令白名单执行。
- 网络隔离：jail 各会话之间不共享 loopback 可访问面（独立 netns、防火墙阻断），限制受限会话监听端口的能力。
- 行为检测：受限输入中出现 `{..}` 区间写法、`python`/`http.server`/`SimpleHTTPServer` 的拼词形态、短时间内 8000 等端口开始监听、同机其它会话访问 loopback 等组合。
