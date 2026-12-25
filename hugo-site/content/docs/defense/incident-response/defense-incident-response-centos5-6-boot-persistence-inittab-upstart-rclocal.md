---
id: defense-incident-response-centos5-6-boot-persistence-inittab-upstart-rclocal
title: CentOS 5/6 开机启动项排查：SysV /etc/inittab 的 id:runlevel:action:process 可直接挂进程（如 0:235:once:/bin/vinc），CentOS 6 upstart 只在 /etc/init/*.conf 生效（inittab 仅剩默认 runlevel），再核对 rc.sysinit、init.d 与 rc.local
type: scenario
domain: defense
path: defense/incident-response
technique: centos5-6-boot-persistence-inittab-upstart-rc-sysinit-rclocal-triage
tags:
- defense
- incident-response
- persistence
- linux
- centos
- inittab
- upstart
- rclocal
- initd
- triage
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1504
  verified_at: '2026-12-22T04:44:45+08:00'
  notes: 已对照原文全文核对：CentOS 5 sysvinit 读 /etc/inittab（id:runlevel:action:process，wait/respawn/initdefault/sysinit 语义）、0:235:once:/bin/vinc 示例及 /bin/vinc 把 /etc/issue 写到 /tmp/version 的验证、/etc/rc.d/rcN.d 的 Sxx/Kxx 与 chkconfig auditd off --level 3 变 K88auditd、/etc/rc.local→rc.d/rc.local 与 rc3.d/S99local、CentOS 6 upstart 中 /etc/inittab 仅剩默认 runlevel（注释原文一致）、/etc/init/*.conf（rcS.conf/rc.conf/tty.conf）追加 exec /bin/vinc 及重启后 /tmp/vinc 验证、rc.sysinit、init.d、rc.local 排查点均与原文一致；原文无受影响版本（CentOS 5/6 为测试环境），未设 affected_versions；cve 为空；dedup 候选均为攻击侧持久化卡（new），既有 Linux 排查清单卡仅泛提 rc*.d/init.d/rc.local，非同卡；domain=defense==path 第一段
url: /docs/defense/incident-response/defense-incident-response-centos5-6-boot-persistence-inittab-upstart-rclocal/
draft: false
kb_aliases:
- CentOS 开机启动后门排查
- /etc/inittab 后门
- upstart /etc/init 排查
- rc.local 自启后门
- rc.sysinit 排查
- init.d 启动脚本排查
- S99local
---

## 一句话结论

CentOS 5 的 sysvinit 直接读 `/etc/inittab`（格式 `id:runlevel:action:process`），在其中加一行 `0:235:once:/bin/vinc` 就能开机执行任意程序；CentOS 6 改用 upstart 后，`/etc/inittab` 只剩默认 runlevel 有效（写其它配置不生效），真正的配置在 `/etc/init/*.conf`（如在 `/etc/init/tty.conf` 追加 `exec /bin/vinc`）。开机启动项排查要按目标系统覆盖：inittab（CentOS 5）或 `/etc/init/*.conf`（CentOS 6）、`/etc/rc.d/rc.sysinit`、`/etc/rc.d/init.d`（含 rcN.d 的 S/K 链接与 chkconfig）、`/etc/rc.d/rc.local`（`S99local` 软链）。

## 原理

- **SysV（CentOS 5）**：init 读 `/etc/inittab`，每条格式 `id:runlevel:action:process`：`id` 为入口标识；`runlevel` 为运行级别 0–6；`action` 常见 `wait`（切到该级别时运行一次）、`respawn`（终止就重启）、`initdefault`（设默认级别，process 省略）、`sysinit`（如 `si::sysinit:/etc/rc.d/rc.sysinit`）；`process` 是要执行的程序。默认还有 `l0:0:wait:/etc/rc.d/rc 0` … `l6` 和 `1:2345:respawn:/sbin/mingetty tty1` 等 getty 行。`/etc/rc.d/rc N` 执行 `/etc/rc.d/rcN.d/` 下的链接：`Sxx*` 以 start、`Kxx*` 以 stop 调用 `/etc/rc.d/init.d/` 里的脚本，按 xx 从小到大；`chkconfig` 只是改 S/K 前缀（如 `chkconfig auditd off --level 3` 把 `S11auditd` 变 `K88auditd`）。`/etc/rc.local` 软链到 `/etc/rc.d/rc.local`，经 `rc3.d/S99local -> ../rc.local` 在 runlevel 2/3/5 最后执行。
- **upstart（CentOS 6）**：`/etc/inittab` 注释明确 "ADDING OTHER CONFIGURATION HERE WILL HAVE NO EFFECT ON YOUR SYSTEM"，它只提供 `id:3:initdefault:` 默认运行级别；系统初始化在 `/etc/init/rcS.conf`、各运行级别服务在 `/etc/init/rc.conf`、终端在 `/etc/init/tty.conf` 等 `/etc/init/*.conf`。攻击者直接在某个 conf 追加 `exec /bin/vinc`（如 tty.conf）即可开机执行——原文验证重启后 `/tmp/vinc` 被创建。
- **仍要核对的其它点**：`/etc/rc.d/rc.sysinit`（sysinit 脚本，末尾插入调用会被执行）、`/etc/rc.d/init.d/` 下的服务脚本、`/etc/rc.d/rc.local`。
- **为什么是安全问题**：这些开机脚本/systemd 之前的老机制都以 root 在启动早期执行，是持久化常见落点；新旧 init 混布（CentOS 5 sysvinit、CentOS 6 upstart）容易漏查。

## 触发条件

- 目标为 RHEL/CentOS 系 Linux：CentOS 5（sysvinit，`/etc/inittab` 生效）或 CentOS 6（upstart，`/etc/init/*.conf` 生效）。
- 攻击者已有 root（或写这些文件的权限）并需重启后仍执行；应急人员已获主机 shell 需排查持久化。
- 可通过 mtime、与软件包校验（rpm -Va）比对找出被改文件。

## 利用步骤

1. 识别 init：`cat /etc/issue`（CentOS 5/6）、看 `/etc/init/*.conf` 是否存在、`ls -l /etc/inittab`。
2. CentOS 5：`cat /etc/inittab`，找非默认的 `id:runlevel:action:process` 行（如 `0:235:once:/bin/vinc`），按 runlevel/action 语义判断是否开机可执行、process 是否指向 /tmp、/bin 或异常名。
3. CentOS 6：`ls /etc/init/`、`grep -rnE 'exec |script' /etc/init/*.conf`，重点看 tty.conf 等被追加的启动命令。
4. 看 `/etc/rc.d/rc.sysinit` 是否被插入调用（自下往上看末尾新增行）。
5. 看 `/etc/rc.d/init.d/` 脚本与 `rc*.d/` 的 S/K/新增链接、mtime 异常；核对 `chkconfig --list`。
6. 看 `/etc/rc.d/rc.local`（及其软链 `/etc/rc.local`）。
7. 可疑文件核对时间与包哈希（`rpm -qaV`/`rpm -Va`），保留证据。

## PoC

```text
# CentOS 5 /etc/inittab 追加一行即可开机执行（原文验证：/bin/vinc 把 /etc/issue 写到 /tmp/version）
0:235:once:/bin/vinc
```

```text
# CentOS 6 /etc/init/tty.conf 末尾追加（原文验证：重启后 /tmp/vinc 被创建）
exec /bin/vinc
```

```bash
# 排查命令
grep -v '^#' /etc/inittab | grep -v '^$'
ls -l /etc/init/ && grep -rn 'exec ' /etc/init/
tail -n 30 /etc/rc.d/rc.sysinit
ls -la /etc/rc.d/rc3.d/ /etc/rc.d/init.d/
cat /etc/rc.d/rc.local
```

## 变体与关联

- 通用 Linux Web 入侵排查清单（含 rc*.d/init.d/rc.local 概览）：[[defense-incident-response-linux-web-intrusion-triage-checklist]]。
- 定时任务另一条隐藏链（anacron）：[[defense-incident-response-centos-anacron-cron-daily-chain-hidden-persistence]]。
- 攻击侧持久化视角的同类手法可从 `pentest/persistence` 目录检索（rc.local/cron/systemd）；本卡聚焦 CentOS 5/6 两代 init 的排查点差异。
- 边界：CentOS 7 起改用 systemd（unit 文件/`systemctl list-unit-files`），不适用本卡；原文 CentOS 5 的 `once` 动作、inittab 解析以 sysvinit 实现为准；upstart 中 `/etc/init/*.conf` 的 `exec`/`script` 段都要看。

## 检测与防御

- 检测：对 `/etc/inittab`、`/etc/init/*.conf`、`/etc/rc.d/rc.sysinit`、`/etc/rc.d/init.d/*`、`/etc/rc.d/rc.local`、`rc*.d` 做文件完整性监控（mtime/哈希/新增文件）；`rpm -Va` 比对包文件；systemd-analyze/启动日志核对。
- 防御：最小化 root 权限与可写面；对关键启动文件 `chattr +i`（原文权限章节：`chattr +i /etc/resolv.conf` 后无法改写）或只读挂载；`setfacl` 收紧权限；把启动项纳入配置管理与基线巡检；发现后门行需在干净环境核对后清理并复盘入口。
