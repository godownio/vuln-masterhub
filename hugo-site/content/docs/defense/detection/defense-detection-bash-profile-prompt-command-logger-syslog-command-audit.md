---
id: defense-detection-bash-profile-prompt-command-logger-syslog-command-audit
title: Bash 交互式命令审计外发 syslog：/etc/profile 用 readonly PROMPT_COMMAND 调 logger 记录 command-tag（whoami/who am i/pwd/history），rsyslog 接收端按标签落盘集中留存
type: scenario
domain: defense
path: defense/detection
technique: bash-prompt-command-logger-syslog-command-audit
tags:
- defense
- detection
- bash
- command-audit
- prompt-command
- syslog
- rsyslog
- linux
- logging
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1482
  verified_at: '2026-12-21T17:12:58+08:00'
  notes: 已对照原文核对：/etc/profile 中 HISTTIMEFORMAT、PROMPT_COMMAND、readonly PROMPT_COMMAND+logger command-tag 片段与原文一致；rsyslog 接收端 :rawmsg contains command-tag[ 落盘 /data/log/bashlog 及按天切分提醒一致；PROMPT_COMMAND 每条命令触发、history 1 取最后一条、logger -i -t、readonly 防覆盖的原理说明准确；dedup 复核 top 候选为反弹 shell/历史取证类，非同链；domain 与 path 首段一致、cve 为 []、无 sources 字段、无赛事名；原文无受影响版本，affected_versions 留空正确。未验证点：未在实机 bash/rsyslog 上实际部署验证。
url: /docs/defense/detection/defense-detection-bash-profile-prompt-command-logger-syslog-command-audit/
draft: false
kb_aliases:
- PROMPT_COMMAND 记录命令
- bash 命令审计 syslog
- logger command-tag
- rsyslog 收集 bash 历史
- /etc/profile 命令监控
- 不改 bash 源码的命令监控
---

## 一句话结论

修改全局 `/etc/profile`，把 `PROMPT_COMMAND` 设为一段用 `logger -t "command-tag"` 上报的钩子：每条交互式 bash 命令执行完，就把当前有效用户（`whoami`）、原始登录用户（`who am i`）、当前目录（`pwd`）和刚执行的命令（`history 1`）拼成 syslog 消息发出，集中 rsyslog 服务器按 `command-tag[` 标签单独落盘。即使攻击者清掉本地 `~/.bash_history`，中心仍有交互式命令记录。

## 原理

- `PROMPT_COMMAND` 是 bash 在每次显示主提示符前执行的一段命令，即每条交互式命令执行完都会触发，相当于「每条命令都执行」的钩子，不必像原文提到的其它方案那样修改 bash 源码重新编译。
- `history 1` 取出当前 shell 历史的最后一条（即刚执行的命令）；`$(history 1 | { read x y; echo $y; })` 用 `read x y` 丢掉行首的历史编号，`echo $y` 输出命令文本。
- `logger -i -t "command-tag" "..."` 把消息写入本机 syslog（可被 rsyslog 转发到远端），`-t` 指定标签为 `command-tag`，`-i` 附带 PID，所以 syslog 原文会出现 `command-tag[pid]:`，接收端凭这个子串过滤。
- 消息同时记录 `whoami`（当前有效用户，su/sudo 后会变 root）与 `who am i`（登录时的原始用户）以及 `pwd`，用于还原「谁、以什么身份、在哪个目录、执行了什么命令」。
- `readonly export PROMPT_COMMAND=...` 使该变量在当前 shell 内不可被后续赋值覆盖，降低被普通用户随手 `PROMPT_COMMAND=` 清掉或改掉的可能（root 仍可直接改 /etc/profile 或换用其它 shell）。
- 接收端 `:rawmsg, contains, "command-tag[" /data/log/bashlog` 是 rsyslog 属性过滤：原始消息含 `command-tag[` 就写入独立文件，不混在系统日志里；原文提醒要按天切分，否则文件过大不方便查看。
- 边界：只覆盖经 `/etc/profile` 启动的交互式 bash 会话（ssh 登录等）；webshell、脚本、`bash -c` 等非交互式调用不会触发；它只做审计记录，不阻断命令。

## 触发条件

- 目标为主流 Linux 主机、用户 shell 为 bash；需要 root 修改 `/etc/profile`。
- 建议配套集中 rsyslog 服务器（本地 syslog 可被 root 改动），并配置日志切割/按天切分。
- 只对交互式 bash 生效：sh/dash/zsh 或 `exec bash --norc --noprofile` 等不走该钩子的会话不会记录（可用 auditd 兜底）。

## 部署步骤

1. 备份 `/etc/profile`，在末尾追加 PoC 中的配置。
2. 配置 rsyslog 把日志发往集中接收端（如 `*.* @@<log-server>:514`）；接收端加过滤规则，把含 `command-tag[` 的消息写到 `/data/log/bashlog` 并按天切分。
3. 重新登录，执行一条命令后检查本机 syslog 与集中日志，确认出现形如 `command-tag[pid]: #!#whoami=... #!#who am i=... #!#pwd=... #!#history=...` 的记录。
4. 配置 logrotate 或接收端按天切割，避免单文件过大。

## PoC

```bash
# /etc/profile 末尾追加
export HISTTIMEFORMAT="%Y.%m.%d %H:%M:%S "
export PROMPT_COMMAND="history -a"
export GREP_OPTIONS=--color=auto
readonly export PROMPT_COMMAND='{ msg=$(history 1 | { read x y; echo $y; }); logger -i -t "command-tag" "#!#whoami=$(whoami)"#!#who am i=$(who am i)#!#pwd=$(pwd)#!#history="$msg"#!#; }'
```

```text
# rsyslog 接收端：按标签单独落盘
:rawmsg, contains, "command-tag[" /data/log/bashlog
```

## 变体与关联

- 与 auditd 互补：原文指出 auditd 的 execve 审计可以完全覆盖 bash 命令监控的结果（bash/dash/zsh 都记），但日志处理不便，所以实际以 bash 日志为主、auditd 作补充，分别见 [[defense-detection-auditd-execve-cwd-webdir-command-execution]] 与 [[defense-detection-auditd-execve-audit-rules-rate-limit-backlog-noise-tuning]]。
- 绕过与对抗：攻击者可用 `unset PROMPT_COMMAND`（未 readonly 时）、`exec bash --norc --noprofile`、换 sh/zsh、清空 `~/.bash_history`、空格前缀命令等方式规避；所以须收紧 `/etc/profile` 写权限并用 auditd 兜底。攻击侧只清本地 history 的手法见 [[pentest-persistence-linux-shell-history-erase]]。
- 提权工具名黑名单：原文的小技巧——把常见内核提权漏洞利用工具的默认文件名加入命令日志告警黑名单，不少攻击者下载后不改名直接执行。
- 片段中的 `GREP_OPTIONS` 是原文环境设置，较新 GNU grep 已弃用该变量，可按需去掉；核心是 `PROMPT_COMMAND` 那一行。

## 检测与防御

- 检测：对集中日志中的 `command-tag` 消息做关键字告警（`wget/curl` 下载、`chmod u+s`、`useradd`、`crontab`、`base64 -d` 等）；`who am i` 与 `whoami` 不一致说明发生了身份切换/提权，重点复核。
- 防绕过：`/etc/profile` 只允许 root 写；用只读变量降低被改概率；用 sshd 日志、bash 命令日志、auditd 日志交叉核对。
- 日志留存：尽快转发到只读的集中日志服务器，避免本地日志被 root 篡改后失去证据。
