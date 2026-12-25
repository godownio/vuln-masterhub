---
id: defense-incident-response-pkill-u-euid-uid0-shared-account-ssh-selflock-cleanup-order
title: 共享 UID 0 账号清理自锁：pkill -u <账号> 按 effective UID 匹配等价杀全部 root 进程（sshd 断），正确顺序是备份→取证→删条目→核验
type: scenario
domain: defense
path: defense/incident-response
technique: pkill-u-euid-uid0-shared-account-selflock-cleanup-order
tags:
- incident-response
- linux
- pkill
- uid0
- sshd
- self-lock
- cleanup-order
cve: []
severity: medium
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/incident-response/defense-incident-response-pkill-u-euid-uid0-shared-account-ssh-selflock-cleanup-order/
draft: false
kb_aliases:
- pkill -u 杀掉所有 root 进程
- pkill -u UID 0
- SSH 自锁
- userdel 进程占用
- 删除 UID 0 账号正确顺序
- 业务活着 SSH 死了
- pkill -u 等价 kill -9 -1
---

## 一句话结论

对共享 UID 0 的隐藏账号执行 `pkill -u <账号名>` 时，pkill 按 effective UID 匹配（先查 `/etc/passwd` 把账号名解析成 UID 0，再扫 `/proc/*/status` 的 Uid 字段），等价于 `pkill -u 0` / `pkill -u root`，向全部 root 进程发 TERM：sshd、vmtoolsd 退出、SSH 管理通道断开；容器业务因 containerd-shim 托管而存活（ping 通、业务端口通、22 不通）。删除账号的正确顺序是 备份→取证→删条目→核验，pkill 不在链上。

## 原理

- pkill 三步：① 解析：查 `/etc/passwd`，`svc-systemd-resolvd → 0`；② 遍历：扫 `/proc/*/status` 读 `Uid:` 字段；③ 命中：UID = 0 全部匹配，TERM 发给每个进程。
- 等价关系：`pkill -u svc-systemd-resolvd` ≡ `pkill -u 0` ≡ `pkill -u root` ≡ `kill -9 -1`（最后范围更大，会对所有可见进程发信号）。内核线程（kthreadd 等）不可被信号杀死，PID 1 对 TERM 的处理取决于 init，不影响结论。
- 为什么业务活着、SSH 死了：容器进程的父进程是 containerd-shim，不是 systemd——杀 root 进程不等于杀容器（网络栈由内核负责）；sshd 被 TERM 命中后没有自动拉起，取决于单元配置：`systemctl show ssh -p Restart -p RestartUSec` → `Restart=no`（本次环境单元里没有 `Restart=on-failure`）。所以现象是 ping 通、业务端口通、22 不通，容易误以为主机没事。
- 为什么会走到这一步：`userdel` 因"进程占用"拒绝删除共享 UID 0 账号（见关联卡），清理者自然转向"先杀进程再删号"。

## 触发条件

- 被清理的账号与 root 共享 UID 0（`useradd -o -u 0`），或目标 UID 解析后为 0。
- 清理者在未列出命中集合的情况下执行 `pkill -u <账号>`（或 `kill -9 -1`）。
- 主机以 SSH 为唯一管理通道，且 sshd 单元未配置 `Restart=on-failure`。

## 利用步骤

（处置步骤，按正确顺序）

1. 备份：`cp -a /etc/passwd /root/ir_evidence/passwd_$(date +%s)`，`/etc/shadow`、`/etc/group` 同理。
2. 取证（重启前）：`journalctl -u ssh --since "-2 days" --no-pager | tail -50`；`last -Fai | head -20`；`grep -E 'useradd|userdel|usermod' /var/log/auth.log* | tail -20`。
3. 删条目：`userdel -f <账号>` 或手工 `sed` 删 `/etc/passwd`、`/etc/shadow`、`/etc/group` 对应行（先 `chattr -i` 若被锁）。
4. 核验：`awk -F: '$3==0 {print $1}' /etc/passwd` 只剩 root；`wc -l /root/.ssh/authorized_keys`；`systemctl list-timers --all | grep -v systemd`；`lsattr /etc/passwd /etc/shadow /etc/group`；`docker ps --format '{{.Names}}\t{{.Status}}'`。
5. 若确需杀进程：先 `ps -eo pid,uid,comm,args --sort=uid | awk '$2==0'` 或 `pgrep -u <账号> -a | head -20` 列出命中集合，再按 PID 处理。

## PoC

```bash
# 误操作（会杀掉全部 root 进程，含 sshd）：
pkill -u svc-systemd-resolvd     # 等价 pkill -u 0 / pkill -u root / kill -9 -1

# 先看命中集合再决定：
ps -eo pid,uid,comm,args --sort=uid | awk '$2==0'
pgrep -u svc-systemd-resolvd -a | head -20

# 复现现象：sshd 是否自愈
systemctl show ssh -p Restart -p RestartUSec
# Restart=no
# RestartUSec=100ms

# 事后恢复核对
awk -F: '$3==0 {print $1}' /etc/passwd
wc -l /root/.ssh/authorized_keys
systemctl list-timers --all | grep -v systemd
lsattr /etc/passwd /etc/shadow /etc/group
docker ps --format '{{.Names}}\t{{.Status}}'
```

## 变体与关联

- 变体：`kill -9 -1`；`pkill -u root`；`userdel -f` 前先 `chattr -i` 解锁账号表。
- 关联：[[pentest-persistence-linux-dup-uid0-hidden-account-userdel-anti-cleanup]]（隐藏账号与反清理设计）、[[defense-incident-response-backdoor-user-watchdog-kill-userdel-loop]]（watchdog 复活账号导致 userdel 循环）、[[defense-incident-response-linux-web-intrusion-triage-checklist]]（Linux Web 入侵排查清单，含 UID 0 排查与 usermod -L / userdel -r）。
- 边界：不同发行版 sshd 单元文件不同，不能推广成"sshd 永远不会自愈"；带外通道（虚拟化 console/串口）是恢复的关键。

## 检测与防御

- 主机层：`/etc/systemd/system/sshd.service.d/override.conf` 设 `Restart=on-failure`、`RestartSec=5s`；关键单元加 `KillMode` 与重启策略。
- 工具层：对 `pkill -u <x>` 先解析 UID，UID 0 拒绝并打印命中列表（见 [[ai-security-agent-security-ssh-mcp-ops-guardrail-uid-resolve-dryrun]]）。
- 会话层：保留独立于 AI 会话的带外管理通道（console/跳板机/串口）。
- 审计：`auditctl -a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k ai_ops_exec`。
