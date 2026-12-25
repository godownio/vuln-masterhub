---
id: defense-incident-response-centos-anacron-cron-daily-chain-hidden-persistence
title: CentOS 5/6 定时任务排查别漏 /etc/anacrontab：cron.hourly/0anacron → /usr/sbin/anacron -s 按 /var/spool/anacron 日期戳触发 period/delay/job-identifier/command 条目
type: scenario
domain: defense
path: defense/incident-response
technique: centos-anacron-cron-chain-hidden-persistence-triage
tags:
- defense
- incident-response
- persistence
- linux
- centos
- cron
- anacron
- triage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1504
  verified_at: '2026-12-22T04:44:55+08:00'
  notes: 已对照原文全文核对：用户级 /var/spool/cron/{user} 与系统级 /etc/crontab、cron.hourly/daily/weekly/monthly、CentOS 5 /etc/crontab run-parts 四行与各目录 0anacron 调 anacron -u、anacron 配置文件 /etc/anacrontab 的 period/delay/job-identifier/command 与 /var/spool/anacron 日期戳、-s/-f/-n/-u 参数、CentOS 6 /etc/cron.d/0hourly → cron.hourly/0anacron（比对 cron.daily 日期与 on_ac_power）→ /usr/sbin/anacron -s、RANDOM_DELAY=45 与 START_HOURS_RANGE=3-22、原文测试改 RANDOM_DELAY=1 并加 1 1 cron.test echo 1 >> /tmp/1.txt 后 /var/spool/anacron/cron.test=20170719 与 /tmp/1.txt 出现——均与原文一致；原文无受影响版本（CentOS 5/6 为测试环境），未设 affected_versions；cve 为空；dedup 候选均为攻击侧卡（XorDDoS init.d/cron.hourly、cron 反弹 shell、Redis 写 cron 等，new），非同链；domain=defense==path 第一段
url: /docs/defense/incident-response/defense-incident-response-centos-anacron-cron-daily-chain-hidden-persistence/
draft: false
kb_aliases:
- anacron 定时任务排查
- /etc/anacrontab 后门
- CentOS 定时任务隐藏点
- cron.hourly 0anacron
- /var/spool/anacron 时间戳
- crontab 排查
---

## 一句话结论

定时任务排查除了用户级 `/var/spool/cron/{user}`（`crontab -l`）和系统级 `/etc/crontab`、`/etc/cron.d`、`/etc/cron.{hourly,daily,weekly,monthly}`，还藏着一条容易被漏掉的 anacron 链：CentOS 6 的 `/etc/cron.d/0hourly` 每小时 `run-parts /etc/cron.hourly`，其中的 `/etc/cron.hourly/0anacron` 调 `/usr/sbin/anacron -s`，anacron 读 `/etc/anacrontab` 的 `period delay job-identifier command` 条目并与 `/var/spool/anacron/<job-identifier>` 里的日期戳比较决定是否运行（还受 `RANDOM_DELAY`、`START_HOURS_RANGE` 影响）；CentOS 5 则由 `/etc/crontab` 的 run-parts 直接跑四个目录，附带 `0anacron` 调 `anacron -u` 仅更新时间戳。往 `/etc/anacrontab` 写一条就能定点启动任意命令。

## 原理

- **cron 常规位置**：用户级 `crontab -e` 写 `/var/spool/cron/{user}`（每个用户一份）；系统级 `/etc/crontab` 只有 root 可改；周期目录 `/etc/cron.hourly`、`/etc/cron.daily`、`/etc/cron.weekly`、`/etc/cron.monthly` 放可执行脚本即按周期执行（run-parts 遍历第一层）。
- **CentOS 5 的链**：`/etc/crontab` 有 `01 * * * * root run-parts /etc/cron.hourly`、`02 4 * * * root run-parts /etc/cron.daily`、`22 4 * * 0 ... cron.weekly`、`42 4 1 * * ... cron.monthly`；四个目录里各有 `0anacron`，检查 `/var/run/anacron.pid` 不存在时执行 `anacron -u cron.daily` 等——只用来更新 anacron 时间戳。
- **anacron 是什么**：给不是 24 小时开机的系统补跑 crontab 任务；配置 `/etc/anacrontab`，每行 `period delay job-identifier command`：`period` 为轮回天数（1=每天、7=每周、30=每月），`delay` 为启动后等待分钟数（`-s` 串行时还会等前一个任务完成），`job-identifier` 对应 `/var/spool/anacron/<id>` 文件（内容是上次执行的日期如 `20170719`），`command` 为命令。常用参数 `-s` 串行、`-f` 强制、`-n` 立刻、`-u` 只更新时间戳。
- **CentOS 6 的链**：`/etc/crontab` 默认是空的；`/etc/cron.d/0hourly` 是 `01 * * * * root run-parts /etc/cron.hourly`；`/etc/cron.hourly/0anacron` 先比对 `/var/spool/anacron/cron.daily` 的日期（当天已跑过就 `exit 0`，并检查电源/`on_ac_power`），否则执行 `/usr/sbin/anacron -s`；`/etc/anacrontab` 多了 `RANDOM_DELAY=45`（随机延迟，原文测试改为 1 可加快）和 `START_HOURS_RANGE=3-22`（只在该时段启动），条目变为 `1 5 cron.daily nice run-parts /etc/cron.daily` 等。
- **为什么是排查盲点**：anacron 任务既不在 `/var/spool/cron` 也不在 `/etc/crontab` 里，容易被只看 `crontab -l` 的排查漏掉；攻击者用 `/etc/anacrontab` 加一条 `1 1 cron.test echo ...` 即可每次开机/每日定点执行。原文验证：改 `RANDOM_DELAY=1` 并在 `/etc/anacrontab` 加 `1 1 cron.test echo 1 >> /tmp/1.txt`，`/usr/sbin/anacron -s` 后约 1 分钟 `/var/spool/anacron/cron.test` 与 `/tmp/1.txt` 出现。

## 触发条件

- 目标为 CentOS 5 或 CentOS 6（anacron 链存在）；要排查持久化/异常定时执行。
- 攻击者有过 root（写 `/etc/anacrontab`、`/etc/cron.d`、cron.* 目录）或普通用户（写自己 `/var/spool/cron/{user}`）。

## 利用步骤

1. 列全定时任务：`crontab -l`（当前用户）、逐个看 `/var/spool/cron/` 下文件、`cat /etc/crontab`、`ls /etc/cron.d/`。
2. 看周期目录第一层可执行脚本：`ls -la /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly`；对 `0anacron` 等脚本 `cat` 确认是否被改。
3. 关键：`cat /etc/anacrontab`，核对每行的 period/delay/job-identifier/command 是否为业务已知任务；检查 `RANDOM_DELAY`、`START_HOURS_RANGE` 是否被改动。
4. 看 `/var/spool/anacron/` 下文件内容（日期）与文件名，是否多出未知 job-identifier。
5. 交叉验证文件 mtime（`ls -la --time-style=full-iso` 或用 stat）与软件包校验（rpm -Va 对 anacrontab 属 crontabs/anacron 包文件）。
6. 对可疑条目保留证据后清理并复盘入口（弱口令/Web 漏洞等）。

## PoC

```text
# CentOS 5 /etc/crontab（cron.* 目录由它 run-parts，目录内 0anacron 调 anacron -u）
01 * * * * root run-parts /etc/cron.hourly
02 4 * * * root run-parts /etc/cron.daily
22 4 * * 0 root run-parts /etc/cron.weekly
42 4 1 * * root run-parts /etc/cron.monthly

# CentOS 6 /etc/cron.d/0hourly
01 * * * * root run-parts /etc/cron.hourly
# /etc/cron.hourly/0anacron 末尾：/usr/sbin/anacron -s
```

```text
# /etc/anacrontab（CentOS 6 常见内容）
SHELL=/bin/sh
PATH=/sbin:/bin:/usr/sbin:/usr/bin
MAILTO=root
RANDOM_DELAY=45
START_HOURS_RANGE=3-22
1    5    cron.daily    nice run-parts /etc/cron.daily
7    25   cron.weekly   nice run-parts /etc/cron.weekly
@monthly 45 cron.monthly nice run-parts /etc/cron.monthly
```

```text
# 原文验证：在 /etc/anacrontab 加一条并立即触发
1    1    cron.test    echo 1 >> /tmp/1.txt
$ /usr/sbin/anacron -s
# 约 1 分钟后：
$ cat /var/spool/anacron/cron.test    -> 20170719
$ cat /tmp/1.txt                     -> 1
```

```bash
# 排查命令
cat /etc/anacrontab
ls -la /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d
ls -la /var/spool/anacron/ && cat /var/spool/anacron/*
```

## 变体与关联

- 通用 Linux 排查清单（crontab 概览）：[[defense-incident-response-linux-web-intrusion-triage-checklist]]；开机启动项：[[defense-incident-response-centos5-6-boot-persistence-inittab-upstart-rclocal]]。
- 挖矿类应急卡里常见 cron 冗余路径（/var/spool/cron/root、/etc/cron.d/*、crontabs 等）可结合本卡补查 anacrontab。
- 边界：CentOS 7 + 一般用 systemd timer/cronie，anacron 机制不同；`anacron -u` 只更新时间戳不执行；`RANDOM_DELAY`/`START_HOURS_RANGE` 让实际执行时间带随机性，抓时序时需考虑。

## 检测与防御

- 检测：对 `/etc/anacrontab`、`/etc/cron.d`、`/etc/cron.*`、`/var/spool/cron`、`/var/spool/anacron` 做 FIM/审计（新增 job-identifier 文件、mtime 变化）；`rpm -Va` 核对 crontab/anacron 包文件；auditd 监控对上述路径的写入；集中日志里查异常命令周期执行。
- 防御：关键 cron/anacron 文件 `chattr +i` 或只读挂载、收紧 root；清理无用周期任务；anacron 条目纳入配置管理基线；最小化可写面与最小权限。
