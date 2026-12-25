---
id: defense-detection-bash-compile-syslog-history-audit-elk
title: Bash 编译期开启 syslog 命令审计：改 bashhist.c 的 syslog 调用带上 PID/UID/User/Cmd、config-top.h 打开 syslog，rsyslog user.info 落 /var/log/bash.log 并转发 ELK
type: scenario
domain: defense
path: defense/detection
technique: bash-compile-syslog-history-command-audit-elk
tags:
- defense
- detection
- bash
- command-audit
- syslog
- rsyslog
- elk
- logstash
- linux
- logging
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1504
  verified_at: '2026-12-22T04:44:37+08:00'
  notes: 已对照原文全文核对：bash 4.1 起支持 syslog、bashhist.c 771/776 行 syslog 调用改为 PID=%d UID=%d User=%s Cmd=%s（参数 getpid/current_user.uid/current_user.user_name/line|trunc）、config-top.h 第 115 行取消注释、facility user/level info、./configure --prefix=/usr/local/bash && make && make install、mv /bin/bash /bin/bashbak 并放新 bash 755、rsyslog messages 规则加 user.none、user.info /var/log/bash.log 与 @10.110.1.33:3514、logstash syslog 3514/grok/date/mutate/ES 按天索引及 Kibana 截图、/bin/sh→bash 软链覆盖与 chmod 750 csh/tcsh/dash 均与原文一致（Kibana 外链图未落盘，卡内未依赖图内容）；dedup 为 append_scenario（likely_duplicate 1：/etc/profile PROMPT_COMMAND+logger 的既有卡 cos 0.9515），两者机制（改 bash 源码编译替换 vs 不改源码的 profile 钩子）、PoC 与部署环境明显不同，按规则 --force 独立成卡成立；原文仅说明测试 bash 4.4 源码，未给受影响版本，未设 affected_versions；cve 为空；domain=defense==path 第一段
url: /docs/defense/detection/defense-detection-bash-compile-syslog-history-audit-elk/
draft: false
kb_aliases:
- Bash 源码 syslog 审计
- bashhist.c syslog
- bash 4.4 SYSLOG 记录命令
- rsyslog user.info bash.log
- ELK 记录 bash 命令
- 编译 bash 记录历史到 syslog
---

## 一句话结论

默认 `~/.bash_history` 只记命令、无时间戳且可被清理：在 bash 源码（原文 bash 4.4）里改写 `bashhist.c` 两处 `syslog(...)` 调用为带 `PID=%d UID=%d User=%s Cmd=%s`、在 `config-top.h` 取消 syslog 宏注释后编译并替换 `/bin/bash`，之后每条交互式命令都会经 syslog 的 `user` facility（info 级）发出；rsyslog 用 `user.info /var/log/bash.log` 本地落盘或 `user.info @<日志机>:3514` 外发，logstash syslog 输入 + grok 进 Elasticsearch、Kibana 查看；`/bin/sh` 本就是 bash 软链因此一并覆盖，再把 csh/tcsh/dash `chmod 750` 禁用防止换 shell 逃避。

## 原理

- **历史命令审计的缺口**：默认 `history` 只记命令文本，没有执行时间、用户、PID；本地 `~/.bash_history` 可 `history -c`、截断或删除，加固脚本一般也只加时间/改条数（仍在本机）。
- **bash 源码自带 syslog 出口**：bash 4.1 起源码支持 syslog 记录历史（`config-top.h` 的 syslog 宏）。原文改 `bashhist.c` 第 771/776 行的 `syslog(...)` 调用，把消息格式换成 `PID=%d UID=%d User=%s Cmd=%s`（参数 `getpid(), current_user.uid, current_user.user_name, line/trunc`），并在 `config-top.h` 取消该宏注释；facility 为 `user`、级别 `info`。重新编译（`./configure --prefix=/usr/local/bash && make && make install`）后把编译产物替换 `/bin/bash`。
- **syslog → rsyslog 路由**：替换后每条交互命令入历史时就调用 `syslog(3)`，默认 `user.*` 会落到 `/var/log/messages`（原文把 messages 规则加上 `;user.none` 避免混入），新增 `user.info /var/log/bash.log` 本地留存或 `user.info @10.110.1.33:3514` 外发到日志服务器；日志形如 `Jul 25 16:22:15 localhost bash[18540]: PID=18540 UID=0 User=root Cmd=tail -f /var/log/bash.log`。
- **集中分析（ELK）**：logstash `syslog` input（port 3514）→ `grok` 正则 `PID=%{NUMBER:processid} UID=%{NUMBER:uid} User=%{WORD:user} Cmd=%{GREEDYDATA:cmd}` 解析，output 到 Elasticsearch 按天索引 `bash_%{+YYYY.MM.dd}`；ES 模板把 cmd/user 设为 keyword 便于聚合；Kibana 看板查询。
- **覆盖面与补漏**：`/bin/sh` 是 `bash` 的软链，sh 下的命令同样被记录；`chmod 750 /bin/csh /bin/tcsh /bin/dash` 禁用其他 shell，减少攻击者改用别的 shell 绕开 bash 审计。
- **为什么成立**：命令审计发生在 shell 进程内、随每条交互命令即时外发；日志进入集中服务器后本地清理无效，且带 PID/UID/User 可归因到登录会话。

## 触发条件

- 需要全量记录 Linux 交互式命令用于审计/取证，且具备 root 与编译环境（可编译 bash 并替换 `/bin/bash`）。
- rsyslog 可配置（本地落盘或外发），有集中日志/ELK 接收 syslog。
- 目标机 `/bin/sh` 指向 bash（常见）；其它 shell 可通过权限收紧。

## 利用步骤

1. 下载 bash 源码（原文 bash-4.4），进入源码目录。
2. 修改 `bashhist.c` 第 771、776 行的 syslog 调用，格式带 PID/UID/User/Cmd（见 PoC）。
3. 修改 `config-top.h` 第 115 行：取消注释打开 syslog 记录宏。
4. `./configure --prefix=/usr/local/bash && make && make install`，取出编译出的 bash。
5. 备份原 `/bin/bash` 为 `/bin/bashbak`，把新 bash 放入 `/bin/bash`，权限 755。
6. 配置 rsyslog：在 `*.info;mail.none;authpriv.none;cron.none;local6.none` 等规则上加 `;user.none` 防止混进 messages，新增 `user.info /var/log/bash.log`（本地测试）或 `user.info @10.110.1.33:3514`（外发），重启 rsyslog。
7. 验证：执行命令后 `tail -f /var/log/bash.log` 应看到 `PID=... UID=... User=... Cmd=...`。
8. 转发 ELK：logstash 配 syslog input（3514）、grok 拆分字段、output 到 ES 按天索引；向 ES 写入模板；Kibana 建索引查看。
9. 禁用其它 shell：`chmod 750 /bin/csh /bin/tcsh /bin/dash`；确认 `/bin/sh` 为 bash 软链。

## PoC

bash 源码改动（原文）：

```c
/* bashhist.c 第 771 行 */
syslog(SYSLOG_FACILITY|SYSLOG_LEVEL, "PID=%d UID=%d User=%s Cmd=%s",
       getpid(), current_user.uid, current_user.user_name, line);
/* bashhist.c 第 776 行 */
syslog(SYSLOG_FACILITY|SYSLOG_LEVEL, "PID=%d UID=%d User=%s Cmd=%s",
       getpid(), current_user.uid, current_user.user_name, trunc);
```

```text
# config-top.h 第 115 行附近：取消 syslog 宏的注释（打开 syslog 记录）
# 编译
./configure --prefix=/usr/local/bash && make && make install
mv /bin/bash /bin/bashbak
cp /usr/local/bash/bin/bash /bin/bash && chmod 755 /bin/bash
```

```text
# rsyslog 配置（发送端/收集端）
# 先给 messages 规则加 user.none，避免命令日志混入 messages
*.info;mail.none;authpriv.none;cron.none;local6.none;user.none    /var/log/messages
# 本地测试：
user.info /var/log/bash.log
# 或外发到 logstash：
user.info @10.110.1.33:3514
```

```text
# logstash（ELK）
input {
    syslog{
        port => "3514"
        type => "bash"
    }
}
filter {
    grok{
        match => { "message" => "PID=%{NUMBER:processid} UID=%{NUMBER:uid} User=%{WORD:user} Cmd=%{GREEDYDATA:cmd}" }
    }
    date {
        match => ["timestamp", "MMM dd HH:mm:ss"]
        target => "@timestamp"
        "locale" => "en"
        timezone => "UTC"
    }
    mutate { remove_field => [ "message" ] }
}
output {
   if "_grokparsefailure" not in [tags] {
        elasticsearch {
            hosts => "10.110.1.33:9200"
            index => "bash_%{+YYYY.MM.dd}"
        }
    }
}
```

```text
# 实测日志样例
Jul 25 16:22:15 localhost bash[18540]: PID=18540 UID=0 User=root Cmd=tail -f /var/log/bash.log
Jul 25 16:22:21 localhost bash[19033]: PID=19033 UID=0 User=root Cmd=whoami
```

## 变体与关联

- 不改 bash 源码的同类方案：[[defense-detection-bash-profile-prompt-command-logger-syslog-command-audit]]（`/etc/profile` 的 `PROMPT_COMMAND` + `logger` 打 command-tag 外发 syslog，覆盖交互命令；本卡为编译期 bash 内建 syslog 出口，不需要 profile 脚本）。
- 清理/伪造本地历史：[[pentest-persistence-linux-shell-history-erase]]；SSH 日志 + bash_history 取证：[[defense-forensics-sshd-log-bash-history-session-reconstruction]]。
- 与 auditd execve 审计互补：非交互命令、非 bash 进程不经过 bash syslog，需 [[defense-detection-auditd-execve-cwd-webdir-command-execution]] 类规则兜底。
- 边界：需编译替换系统 bash（升级 bash 要重新打补丁、替换失败可能影响 root 登录，务必留 `/bin/bashbak`）；原文 `bashhist.c` 行号对应 bash 4.4；只覆盖 bash（含 sh 软链），换 zsh/csh 等或直接 execve 不在记录范围，需配合 chmod 750 与 auditd。

## 检测与防御

- 检测：`/var/log/bash.log` 或 ELK 中按 `User/UID/Cmd` 检索可疑命令（`wget`/`curl` 下载、`chmod +x`、`crontab`、`history -c`、`chmod 777` 其它 shell）；`/bin/bash` 哈希/版本与基线不一致（被替换或降级）；其它 shell 权限被放宽。
- 防御：bash syslog 日志实时外发到不可登录的集中日志机（防本地篡改）；配合 auditd execve 与文件完整性监控；收紧编译工具（gcc/make）使用；`chmod 750` 其它 shell 并定期复核；把审计配置写入配置管理与基线。
