---
id: defense-incident-response-backdoor-user-watchdog-kill-userdel-loop
title: 后门账户被守护进程反复重建：先定位并杀死 watchdog，再循环删除账户并复核
type: scenario
domain: defense
path: defense/incident-response
technique: backdoor-account-watchdog-kill-repeated-userdel
tags:
- incident-response
- linux
- backdoor-account
- persistence
- watchdog
- userdel
- sudo
- suid
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1107
  verified_at: '2026-12-13T02:52:11+08:00'
  notes: 已对照原文与图17-22核对：find -perm -u=s 中 /usr/sbin/userdel 为 SUID、sudo -l 显示 (ALL) NOPASSWD /usr/bin/kill、ps aux 定位 /bin/bash 拉起的 watchdog（/bin/b）、vim 编写 while true; do userdel -rf backdoor; done 循环脚本、/checklog 显示 Check1/Check2 fix ok 并出 flag，与原文处置流程一致；无比赛名/来源泄漏；未在真实主机执行
url: /docs/defense/incident-response/defense-incident-response-backdoor-user-watchdog-kill-userdel-loop/
draft: false
kb_aliases:
- 后门用户删除不掉
- watchdog 重建账户
- 循环 userdel 清理后门
- SUID userdel 应急清理
- 受限 sudo kill 杀守护进程
- 账户复活守护进程
---

## 一句话结论

应急处置时若删除后门账户后它立刻“复活”，通常是有 root 权限的 watchdog/守护进程在周期性地重建账户：先用 `ps aux` 找到可疑常驻进程（如启动脚本拉起的 `/bin/bash <脚本>`），借受限环境中被允许的 `kill`（sudo NOPASSWD 或等价特权）将其杀死，再循环执行 `userdel -rf <账户>` 覆盖残留的竞争窗口，最后用系统检查项（如 `/checklog`、`/etc/passwd`）确认账户不再出现；在低权限 shell 中，若 `userdel` 被配置为 SUID root，可直接借它修改账户数据库。

## 原理

- **账户复活机制**：入侵者常留下守护进程/定时任务，周期检查后门账户是否存在，不存在则重新 `useradd`/写 `/etc/passwd`。只删账户不杀进程，删除动作会在下一个周期被覆盖。
- **为什么需要循环删除**：即使杀掉主要 watchdog，可能还有短暂的在途周期或次级拉起；`while true; do userdel -rf backdoor; done` 用高频重试赢得竞争，一旦守护进程停止，账户即保持删除状态。
- **特权来源**：清理账户需要 root 权限。受限环境常见两种可用途径——`/usr/sbin/userdel` 被错误设置为 SUID root（`find / -perm -u=s` 可见），或 sudoers 允许 `kill`（`sudo -l` 显示 `(ALL) NOPASSWD: /usr/bin/kill`）。前者直接获得账户数据库写权限，后者用于终止 root 守护进程。
- **定位 watchdog**：`ps aux` 中关注无终端（`?`）、由 `bash`/启动脚本拉起、路径可疑（如 `/bin/b`、`/tmp`、随机名）的 root 进程；结合 `pstree -p`、`/proc/<pid>/cmdline`、`/proc/<pid>/cwd` 与启动脚本定位。
- **复核**：删除后用 `id <user>`、`grep <user> /etc/passwd /etc/shadow`、`lastlog` 检查；题目/演练环境可用自带检查脚本输出（示例 `/checklog` 显示两项 fix ok）。
- **残余持久化**：账户清理只是第一步，watchdog 的启动来源（cron、systemd、rc.local、init 脚本、其他守护进程）必须一并清除，否则重启后复活。

## 触发条件

- 已获得低权限 shell，且 `userdel` 为 SUID root 或 sudo 允许 `kill`（受限环境中的常见配置缺陷/题目设定）。
- 存在周期性重建后门账户的 root 进程或定时任务。
- 可执行 `ps aux`/`ls /proc` 观察进程；可在账户删除后观察其是否复活以确认 watchdog 行为。
- 需要 root 权限的账户数据库写入能力（SUID userdel 或等价）。

## 利用步骤

1. 确认特权面：`find / -perm -u=s -type f 2>/dev/null` 找 SUID 程序（如 `userdel`）；`sudo -l` 查看被允许的命令（如 `kill`）。
2. 观察复活：`userdel -rf backdoor` 后立即 `id backdoor`，若账户重现则存在重建机制。
3. 枚举进程：`ps aux`，重点看 root 用户、无 TTY、由脚本/`bash` 拉起的常驻进程；记录 PID 与命令行。
4. 杀死 watchdog：用允许的特权执行 `sudo /usr/bin/kill -9 <pid>`（或对可疑进程组逐个处理）；必要时先 `strace`/查看 `/proc/<pid>/` 确认其行为。
5. 循环删除：编写并执行 `while true; do userdel -rf backdoor; done` 脚本，持续数秒至账户稳定消失；期间可并行检查 `/etc/passwd`。
6. 复核并清理持久化：确认账户不存在、无同名进程/cron/systemd 单元/启动脚本；按需锁定或审计其他可疑账户。

## PoC

```bash
# 1) 发现特权面
find / -perm -u=s -type f 2>/dev/null
sudo -l

# 2) 观察复活并定位 watchdog
userdel -rf backdoor; id backdoor
ps aux | grep -E 'bash|/bin/' | grep -v grep

# 3) 用受限允许的 kill 杀掉守护进程（PID 以实际为准）
sudo /usr/bin/kill -9 <watchdog_pid>
pkill -9 -f '/bin/b'   # 若允许

# 4) 循环删除赢得竞争
while true; do userdel -rf backdoor; done
```

（验证：`id backdoor` 应返回不存在；`grep -n backdoor /etc/passwd /etc/shadow` 无输出。）

## 变体与关联

- **watchdog 多层**：主守护进程被杀后由 cron/systemd 重新拉起；需先 `crontab -l`、`systemctl list-units`、检查 `/etc/rc.local`、`/etc/init.d` 与启动脚本，再逐步清除。
- **账户替代形态**：不改 `/etc/passwd` 而通过 SSH `authorized_keys`、sudoers 文件、PAM 模块维持访问；删除账户后仍需清理这些位置。
- **持久化关联**：与 `pentest-persistence-*` 系列（cron、systemd、rc.local、SSH key）对应；防守方按同一清单排查。
- **受限环境**：`userdel` SUID 是配置缺陷本身；正常系统应移除 SUID 位并仅允许 root 管理账户。

## 检测与防御

- 监控账户变更：审计 `useradd`/`userdel`/`usermod` 执行（Linux audit `-w /etc/passwd -p wa`、`-w /etc/shadow -p wa`）与对应进程创建事件；账户“删除后短时间重现”是强告警。
- 进程监控：对由脚本拉起的 root 常驻进程、异常路径（`/tmp`、`/bin` 下非常规名）建立基线告警；EDR/HIDS 关注 `userdel` 被非 root 用户通过 SUID 调用的行为。
- 加固：移除不必要的 SUID 位（尤其 `userdel`/`useradd` 等账户管理工具）；sudoers 最小化，禁止 NOPASSWD 的 `kill` 等可终止任意进程的命令；启用 auditd、完整性监控（AIDE）守护 `/etc/passwd`、`/etc/shadow`、`/etc/sudoers`。
- 应急流程：先保全证据（进程、启动项、网络连接），再按“杀 watchdog → 循环删账户 → 清理启动项 → 复核”顺序处置，避免只删账户导致反复。
