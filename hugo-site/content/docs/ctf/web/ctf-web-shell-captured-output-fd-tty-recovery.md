---
id: ctf-web-shell-captured-output-fd-tty-recovery
title: 输出被捕获或丢进 /dev/null 的受限 shell：用 1>&2、>&0/2>&0、/dev/tty 与 $(tty) 把命令结果写回终端回显
type: scenario
domain: ctf
path: ctf/web
technique: captured-output-fd-tty-recovery
tags:
- ctf
- command-injection
- shell
- bash
- fd-redirect
- tty
- blind-rce
- output-recovery
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1177
  verified_at: '2026-12-13T17:57:42+08:00'
  notes: 已对照原文截图核对：level1 的 1>&2、dd of=/dev/tty 回显与原文一致；level3 的 >&0/2>&0 与 fd0 终端可见性推演成立
url: /docs/ctf/web/ctf-web-shell-captured-output-fd-tty-recovery/
draft: false
kb_aliases:
- 无回显命令执行回显恢复
- 文件描述符重定向回显
- 命令输出被变量捕获
- fd0 回显（>&0）
- stderr 复制（2>&0）
- $(tty) 重定向回显
- /dev/tty 写文件内容
- 半盲命令执行找回显
---

## 一句话结论

当交互脚本把命令 stdout 捕获进变量（`output=`$input``）、或把 stdout/stderr 重定向到 `/dev/null`、甚至把命令的 stdin 也接 `/dev/null` 时，只要进程仍有控制终端，就可以用 `1>&2`、`>&0`/`2>&0`、`> /dev/tty`、`> $(tty)`、`dd of=/dev/tty` 把命令结果复制到未被重定向的 fd 或直接写到终端设备，在"无回显"的受限 shell 里重新看到文件内容。

## 原理

- 交互式 shell 中 fd 0/1/2 默认都指向用户终端。脚本的"隐藏输出"通常只改其中一部分：反引号/`$()` 捕获只拿走 fd1；`&>/dev/null` 把 fd1、fd2 指向 `/dev/null`；末尾的 `< /dev/null` 只改变 fd0 的输入方向。总有通道被漏掉。
- fd 复制（`n>&m`，内核中等价于 dup2）让 fd n 与 fd m 指向同一个打开文件。把 stdout 复制到脚本未捕获的 stderr（`1>&2`），或复制到仍是终端的 fd0（`>&0`、`2>&0`），输出就绕开了被捕获/被置空的 fd1、fd2。
- `/dev/tty` 是"当前进程的控制终端"的设备别名，打开它与 fd0/1/2 当前指向什么无关，只要会话还有控制终端就能写回用户屏幕；`$(tty)` 返回控制终端路径（如 `/dev/pts/N`）作为重定向目标，效果与 `/dev/tty` 相同。
- 输出被变量捕获时（`output=`$input``）脚本从不 echo 该变量，stdout 通道看起来"无回显"；但 stderr、fd0、`/dev/tty` 都没被动过，构成替代回显通道。反过来，即使 fd0 也被 `< /dev/null` 接管，`/dev/tty` 仍能工作。

## 触发条件

- 攻击者能在交互式终端会话中让 shell 执行任意字符串（`read` + 反引号/`eval` 之类），脚本以交互方式运行、控制终端仍然存在（未 setsid、未脱离 tty 的容器）。
- 至少有一个 fd 未被重定向，或 `/dev/tty` 可打开；目标文件对当前用户可读。
- 若脚本把 0/1/2 全部指向 `/dev/null` 且进程无控制终端（例如通过管道批量喂输入），本手法失效，需改用盲注外带（时间/HTTP/DNS）或落盘回读。

## 利用步骤与 PoC

1. 先判断 jail 的捕获/重定向方式：stdout 是否进变量、stderr 是否被丢、`< /dev/null` 是否接管 stdin。
2. **只有 stdout 被捕获（stderr 仍直达终端）**：`cat /home/level1/flag.txt 1>&2`——把 stdout 复制到 stderr；或 `dd if=/home/level1/flag.txt of=/dev/tty`——直接把文件写到终端设备。
3. **stdout/stderr 都被指向 /dev/null，但 fd0 仍是终端**：`eval uniq flag.txt >&0`（`uniq` 对单个文件参数输出整份去重内容，`>&0` 复制到 fd0 显示）；`eval $(</home/level3/flag.txt) 2>&0`（`$(<file)` 把文件内容取成命令，执行失败的错误信息中带着 flag，stderr 复制到 fd0 显示）。
4. **连 fd0 都被 `< /dev/null` 接管时**：`cat flag.txt > $(tty)` 或 `cat flag.txt > /dev/tty`——直接写控制终端设备，不依赖任何已有 fd。
5. 若需要先脱离字符限制，可先把 `exec bash` 以十六进制形式打印进被捕获的变量、下一轮 `eval $output` 执行，拿到新 bash 后再 `cat flag.txt > $(tty)`（编码构造细节见关联卡）。
6. 回显打通后，逐文件读取 flag/源码，或据此确认下一步的过滤条件。

## 变体与关联

- `/dev/fd/0`、`/proc/self/fd/0` 与 `>&0` 等价；`/proc/self/fd/2` 与 `1>&2` 等价；`2>/dev/tty`、`>&2` 亦可组合。
- `>&0` 的可见性依赖 fd0 仍接终端；在 `ssh -T`、管道喂输入等无 tty 场景下退化为不可见。
- 关联：字符被禁时的命令构造见 `ctf-web-shell-eval-char-blacklist-expansion-reconstruct`；落盘+任意文件读取回读的盲注取数见 `ctf-web-file-path-cmdinj-output-drop-arbitread`（前波已验证卡）。
- 关联：花括号拼词启动服务、由另一会话读回的组合同见 `ctf-web-shell-brace-expansion-http-cross-session-file-read`。

## 检测与防御

- 输出重定向不是权限边界。受限执行应放在进程/内核层：独立低权限用户、只读挂载、seccomp、容器；不要依赖"不显示输出"来防取数。
- 若必须静默执行，去掉控制终端：`setsid`、0/1/2 全部重定向到管道或 `/dev/null`、不挂载或不可写 `/dev/tty`，并关闭可交互的会话通道。
- 监控受限输入中出现 `1>&2`、`>&0`、`2>&0`、`/dev/tty`、`/proc/self/fd`、`$(tty)`、`dd ... of=` 等模式。
