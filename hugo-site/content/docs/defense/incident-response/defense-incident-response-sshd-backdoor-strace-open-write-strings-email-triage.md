---
id: defense-incident-response-sshd-backdoor-strace-open-write-strings-email-triage
title: sshd 后门应急排查：比对 sshd 版本与 /usr/sbin/sshd 时间戳 + strings 查后门邮箱（外发登录信息）+ strace -ff 跟踪 open 写操作定位 /tmp/ilog 类密码记录文件
type: scenario
domain: defense
path: defense/incident-response
technique: sshd-backdoor-strace-open-write-strings-email-triage
tags:
- defense
- incident-response
- sshd
- backdoor
- strace
- strings
- linux
- triage
- credential-theft
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1504
  verified_at: '2026-12-22T04:44:31+08:00'
  notes: 已对照原文全文核对：登录成功/失败统计（/var/log/secure 的 Accepted/Failed + awk $11 | sort | uniq -c | sort -nr、last 读 wtmp、lastb 读 btmp）、ssh -V 版本比对、stat /usr/sbin/sshd 时间检查、strings /usr/sbin/sshd 查邮箱、ps axu 找 sshd 后 strace -o aa -ff -p 跟踪、grep open aa* | grep -v -e No -e null -e denied | grep WR 与原文命中的 open("/tmp/ilog", O_WRONLY|O_CREAT|O_APPEND, 0666) 均与原文一致；PoC 中 strings 管道的 grep -E 为原文「看是否有邮箱信息」的最小化写法，不改变语义；原文无受影响版本，未设 affected_versions；cve 为空；dedup 10 条 related 均为攻击侧持久化/凭据窃取卡（源码重编译 sshd 后门、strace attach 抓口令等），非同一链；正文 wikilink 目标均已存在；domain=defense==path 第一段
url: /docs/defense/incident-response/defense-incident-response-sshd-backdoor-strace-open-write-strings-email-triage/
draft: false
kb_aliases:
- sshd 后门排查
- strace 跟踪 sshd 读写文件
- strings sshd 邮箱
- SSH 登录密码记录文件定位
- sshd 被替换检测
- Linux SSH 后门应急
---

## 一句话结论

怀疑 SSH 服务被植入后门时，按这几步排查：`ssh -V` 与包版本比对、`stat /usr/sbin/sshd` 看二进制时间是否与安装时间一致；`strings /usr/sbin/sshd` 搜邮箱地址（带邮件外发功能的 sshd 后门会靠邮箱字符串发登录信息）；找到 sshd 进程后 `strace -o aa -ff -p <pid>` 跟踪其文件操作，`grep open aa* | grep WR` 找出后门把登录密码记录到哪个文件（原文命中 `open("/tmp/ilog", O_WRONLY|O_CREAT|O_APPEND, 0666)`）；登录成功/失败记录再用 `/var/log/secure` 的 Accepted/Failed 聚合或 `last`/`lastb` 核对。

## 原理

- **sshd 后门常见的两种外泄面**：登录凭据要落地——要么写到本地文件（如 `/tmp/ilog`）等攻击者取，要么通过邮件/网络外发。所以排查着眼点就是「sshd 进程打开/写了什么文件」和「sshd 二进制里有没有可疑邮箱/地址字符串」。
- **版本与时间**：被替换/重编译的 sshd 往往版本字符串或文件时间与系统包不一致——`ssh -V` 看客户端/服务端版本，`stat /usr/sbin/sshd` 看 mtime/ctime 是否近期被改。
- **strings**：`strings /usr/sbin/sshd` 能把二进制里的可读字符串（邮箱、路径、命令）导出；后门若写死了发信邮箱，会在这里暴露。
- **strace 跟踪运行中的 sshd**：`ps axu | grep sshd | grep -v grep` 拿到监听 sshd 的 pid → `strace -o aa -ff -p <pid>` 把每个线程的系统调用按线程分文件写到 `aa.<tid>` → 让一个 SSH 登录发生 → 用 `grep open aa* | grep -v -e No -e null -e denied | grep WR` 过滤出以写方式 `open` 的文件，即后门记录登录信息的落地文件。
- **登录日志聚合**：`/var/log/secure` 中 `grep 'Accepted'` 取成功登录来源 IP 并 `sort | uniq -c | sort -nr` 排序，`grep 'Failed'` 看失败爆破；`last` 读 `/var/log/wtmp`（成功登录名单）、`lastb` 读 `/var/log/btmp`（失败登录名单）。

## 触发条件

- 已有主机 shell/应急权限（root），目标为 Linux。
- 目标运行 sshd，怀疑 sshd 二进制被替换/重编译或存在登录凭据记录后门（例如发现异常 `/tmp` 文件、异常 ssh 版本、告警指向 SSH）。
- 可以 `strace` attach 到 sshd 进程（需要 ptrace 权限/SELinux 放行），并可在观察窗口内让一次登录发生。

## 利用步骤

1. 版本比对：`ssh -V`，与系统包管理器/发行版预期版本对照。
2. 时间检查：`stat /usr/sbin/sshd`，看 mtime/ctime 是否在非更新时间被改过。
3. 字符串筛查：`strings /usr/sbin/sshd`，搜邮箱（如 `@`、`mail`）或可疑路径/域名。
4. 找 sshd 进程：`ps axu | grep sshd | grep -v grep`，记录 pid。
5. `strace -o aa -ff -p <pid>` 跟踪；期间进行一次 SSH 登录（自查/待测）。
6. `grep open aa* | grep -v -e No -e null -e denied | grep WR`，查看被写方式打开的文件（原文命中 `/tmp/ilog`）。
7. 核对登录记录：`grep 'Accepted' /var/log/secure | awk '{print $11}' | sort | uniq -c | sort -nr`、`grep 'Failed' ...`、`last`、`lastb`。
8. 确认后门后保留证据（二进制、aa*、/tmp/ilog），再处置（停 sshd、还原干净 sshd、清理记录文件）。

## PoC

```bash
# 1) 版本与时间
ssh -V
stat /usr/sbin/sshd

# 2) 二进制里的邮箱/可疑字符串
strings /usr/sbin/sshd | grep -E '@|mail|pass'

# 3) 跟踪运行中的 sshd 的文件操作（按线程拆分输出到 aa.<tid>）
ps axu | grep sshd | grep -v grep
strace -o aa -ff -p <sshd_pid>
# 期间做一次 SSH 登录，然后：
grep open aa* | grep -v -e No -e null -e denied | grep WR
# 原文命中示例：
# aa.102586:open("/tmp/ilog", O_WRONLY|O_CREAT|O_APPEND, 0666) = 4

# 4) 登录记录聚合
grep 'Accepted' /var/log/secure | awk '{print $11}' | sort | uniq -c | sort -nr
grep 'Failed'   /var/log/secure | awk '{print $11}' | sort | uniq -c | sort -nr
last
lastb
```

## 变体与关联

- 攻击侧对照：[[pentest-persistence-linux-openssh-source-recompile-credential-backdoor]]（OpenSSH 源码植入凭据后门重编译替换 sshd）、[[pentest-persistence-linux-ssh-strace-alias-keylogger]]（`.bashrc` 用 alias 把 ssh 包成 strace 记录管理员去连别的机器的明文口令）。
- 其他 SSH/sshd 后门形态：[[pentest-persistence-linux-sshd-authorizedkeysfile-hidden-key]]（AuthorizedKeysFile 指向隐藏文件）、[[pentest-persistence-linux-ssh-pam-rootok-symlink-backdoor]]；xz/liblzma 后门排查见 [[defense-detection-xz-liblzma-backdoor-sshd-triage]]。
- 静默 sshd 日志取证的通用方法：[[defense-forensics-sshd-log-bash-history-session-reconstruction]]（sshd.log + bash_history 关联还原会话）。
- 边界：strace attach 需要权限，生产可能受 ptrace_scope 限制；若 sshd 后门只在下次连接时激活或通过 LD_PRELOAD/内核模块隐藏，strace 可能看不到；strings 仅覆盖写死的字符串，混淆/加密的后门需结合文件哈希比对（rpm -Va）与重装。

## 检测与防御

- 检测：`/usr/sbin/sshd` 的 mtime/哈希与软件包（`rpm -Va`/`dpkg --verify`）不一致；`strings sshd` 出现异常邮箱/外域；auditd 监控 sshd 对非常规路径的写（或 strace 排查）；`/var/log/secure` 中登录来源异常/IP 排名突变；出现 `/tmp/ilog` 类可疑文件。
- 防御：sshd 保持最小权限与完整性校验（FIM/包校验）、只允许必要账号与密钥登录（关闭密码登录）、限制 SSH 来源、systemd 限制 sshd 写文件目录（ProtectSystem/ReadOnlyPaths）、开启 auditd execve/open 审计；发现后门后立即断网、还原 sshd、更换所有经该机登录过的凭据。
