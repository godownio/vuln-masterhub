---
id: defense-detection-ossec-localfile-full-command-scheduled-script-etc-hash
title: OSSEC localfile full_command 定时调度自研安全检查脚本：ossec.conf 按 frequency 秒周期执行脚本并把输出交给规则分析，脚本放 /etc 借 OSSEC 默认文件哈希校验防篡改
type: scenario
domain: defense
path: defense/detection
technique: ossec-localfile-full-command-periodic-script-scheduling
tags:
- defense
- detection
- ossec
- hids
- localfile
- full-command
- linux
- integrity-monitoring
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1482
  verified_at: '2026-12-21T17:13:46+08:00'
  notes: 已对照原文核对：ossec.conf localfile full_command、command /usr/bin/python /etc/seccheck.py、frequency 5 与原文片段一致；frequency 默认单位秒、依赖 ossec 进程存活、脚本放 /etc 借 OSSEC 默认 hash 校验防篡改均与原文一致；command 与 full_command 语义差异为 OSSEC 通用文档知识，与原文用法相符；dedup 复核无同链候选（related 0）；domain 与 path 首段一致、cve 为 []、无 sources 字段、无赛事名；原文无受影响版本，affected_versions 留空正确。未验证点：未在实机 OSSEC 环境验证规则告警与 syscheck 行为。
url: /docs/defense/detection/defense-detection-ossec-localfile-full-command-scheduled-script-etc-hash/
draft: false
kb_aliases:
- OSSEC 定时执行脚本
- localfile full_command
- ossec localfile frequency
- OSSEC 自定义检查脚本
- OSSEC /etc hash 防篡改
- ossec.conf 定时调用脚本
---

## 一句话结论

已有 OSSEC 时，在 agent 的 `ossec.conf` 里用 `<localfile>` 配 `log_format=full_command` + `<command>` + `<frequency>`，让 OSSEC 每 N 秒执行一次自研安全检查脚本，并把脚本输出当作日志交给 OSSEC 规则匹配告警；把脚本放在 `/etc` 下还能借 OSSEC 默认对 `/etc` 的文件哈希监控，脚本被改动时自动告警——解决自研脚本「挂了没人知道、被改没人发现」的问题。

## 原理

- OSSEC 的 `<localfile>` 除了读日志文件，还支持 `command`/`full_command` 两种命令格式：`command` 逐行读取命令输出，`full_command` 把整段命令输出作为单条事件交给规则引擎；`<frequency>` 是执行间隔，原文说明默认单位是秒。
- 原文场景：早期自研的若干 Python 监控脚本（sssd 自修复、命令监控等）自身没有监控，挂掉也不知道；交给 OSSEC 周期调用后，只要 OSSEC 进程存活，脚本就会被执行，输出进入 OSSEC 解码/规则链，由已有规则或自定义规则匹配告警。
- OSSEC 默认的 syscheck（文件完整性监控）会覆盖 `/etc` 目录，文件 hash 变化会告警；把安全脚本放在 `/etc` 下，就等于借 OSSEC 自带的完整性校验看住脚本，防止被他人篡改。
- 边界：依赖 OSSEC agent 正常运行、服务端有能匹配脚本输出的规则；`full_command` 输出是整体一条事件，适合整体匹配结论。

## 触发条件

- 已部署 OSSEC（agent 端有 `ossec.conf`，服务端有配套规则）。
- 有自研检查脚本需要固定周期执行，且希望把结果接入 OSSEC 告警。
- 脚本放在 `/etc` 等 OSSEC 默认 syscheck 目录下（或把脚本目录显式加入 syscheck 的 directories）。

## 部署步骤

1. 把自研检查脚本放到 `/etc/`（如 `/etc/seccheck.py`），确认解释器路径正确。
2. 在 agent 的 `ossec.conf` 中加入 `<localfile>` 块（见 PoC）；也可在 manager 的 `agent.conf` 集中下发。
3. 重启 OSSEC agent，查看 `ossec.log`/`alerts.log`，确认脚本按 frequency 周期运行、输出能被规则命中。
4. 故意改一次脚本文件内容，确认 OSSEC 的 syscheck 给出 `/etc` 完整性变更告警。

## PoC

```xml
<localfile>
    <log_format>full_command</log_format>
    <command>/usr/bin/python /etc/seccheck.py</command>
    <frequency>5</frequency>
</localfile>
```

说明：`frequency` 为 5 表示每 5 秒执行一次 `/etc/seccheck.py`。

## 变体与关联

- `command` 与 `full_command`：`command` 按行读取输出（适合每行一条告警），`full_command` 把整体输出作为一条事件（适合把脚本结论整体交给规则）。
- 防篡改变体：脚本也可放其它目录，只要该目录在 OSSEC syscheck 的监控目录里；原文选 `/etc` 是因为 OSSEC 默认对 `/etc` 有 hash 检测。
- 同类完整性监控思路见 [[defense-detection-awd-webroot-realtime-integrity-monitor-auto-restore]]。
- 与主机命令审计的配合：脚本负责调度与告警，命令记录由 bash/auditd 方案承担，见 [[defense-detection-bash-profile-prompt-command-logger-syslog-command-audit]]、[[defense-detection-auditd-execve-audit-rules-rate-limit-backlog-noise-tuning]]。

## 检测与防御

- 检测：确认脚本输出能触发 OSSEC 告警；同时监控 OSSEC agent 在线状态，以及 syscheck 对 `/etc` 的变更告警。
- 防篡改：脚本与 `ossec.conf` 只允许 root 写；把脚本所在目录纳入 syscheck；用 manager 集中管理 `agent.conf`，避免本地被改。
- 若没有 OSSEC，可退回 cron/systemd timer + 本地日志 + 集中日志平台，并额外监控脚本自身的存活与输出。
