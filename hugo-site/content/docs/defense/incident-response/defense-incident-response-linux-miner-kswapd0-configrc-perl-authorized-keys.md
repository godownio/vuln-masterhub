---
id: defense-incident-response-linux-miner-kswapd0-configrc-perl-authorized-keys
title: Linux 挖矿木马应急响应：伪装 kswapd0 的 .configrc 脚本组、cron 驻留与 base64/perl 后门改写 authorized_keys
type: scenario
domain: defense
path: defense/incident-response
technique: linux-miner-kswapd0-configrc-cron-perl-backdoor-authorized-keys-triage
tags:
- incident-response
- linux
- mining
- kswapd0
- configrc
- cron
- authorized-keys
- perl
- base64
- msr
- ssh-bruteforce
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V912
  verified_at: '2026-11-17T16:35:45+08:00'
  notes: 11 张图全部读取并与原文核对：腾讯云告警 /tmp/.X25-unix/.rsync/c/run、ps 中 PID 3124 ./kswapd0 98.2%、/proc exe -> /root/.configrc/a/kswapd0*、.configrc/a/b/cron.d 目录（b/run 46.3KB）、[kswapd0] PID 34 与 ./kswapd0 对比、crontab -l 五条定时项、netstat 45.9.148.129:80 ESTABLISHED 3124/./kswapd0、IP 归属荷兰、家族攻击链示意图，均与卡片一致。脚本内容（run→stop/init0→kswapd0/anacron、a/upd 中 crontab -r+vm.nr_hugepages+modprobe msr+wrmsr、init0 竞品查杀、b/run base64|perl 后门+authorized_keys 写入 mdrfckr 公钥、cron.d aptitude 条目）与原文逐段相符。非组件类无 affected_versions 正确；未实测。dedup 与 kinsing 等卡非同链（持久化与样本不同），dup-scan 无涉及本篇 pair。
url: /docs/defense/incident-response/defense-incident-response-linux-miner-kswapd0-configrc-perl-authorized-keys/
draft: false
kb_aliases:
- WachtdogsMiner
- dota3 变种
- .configrc 挖矿木马
- kswapd0 伪装挖矿
- X25-unix rsync 木马
- mdrfckr 公钥
---

## 一句话结论

服务器 CPU 100% 且云厂商告警 `/tmp/.X25-unix/.rsync/c/run` 木马时，按"非方括号的 kswapd0 高 CPU 进程 + `/proc/<pid>/exe` 指向 `/root/.configrc/a/kswapd0`"可定位挖矿进程；其脚本组驻留在 `/root/.configrc/{a,b}`，通过 crontab 与 `@reboot` 的 upd/sync 拉起 run→stop/init0（先杀竞品矿工）→kswapd0 挖矿，同时 b/run 用 `base64 --decode | perl` 执行混淆后门并重写 `~/.ssh/authorized_keys` 植入攻击者公钥；处置需删目录、杀进程、清 crontab、移除公钥并检查 /tmp。该样本与 WachtdogsMiner（dota3 变种）手法相似，入口疑为 root 弱口令 SSH 爆破。

## 原理

- **进程伪装**：真的内核交换守护线程在 `ps` 中显示为 `[kswapd0]`（带方括号、PID 很小、无用户态路径）；木马以 `./kswapd0` 运行，`ps auxw` 中 CPU 近 100%、`/proc/<pid>/exe` 指向 `/root/.configrc/a/kswapd0*`，据此可区分真假 kswapd0。落地目录名 `.configrc` 用于与正常的 `.config` 混淆。
- **目录与脚本组**：`/root/.configrc/` 下有 `a`、`b` 两个工作目录与 `cron.d`；a 内含 `a`、`bash.pid`、`dir.dir`、`init0`、`kswapd0`、`run`、`stop`、`upd`；b 内含 `a`、`dir.dir`、`run`（46KB 混淆后门）、`stop`、`sync`。`dir.dir` 记录自身绝对路径，`bash.pid` 用于判断 run 是否已启动。
- **cron 驻留**：crontab 与 cron.d 中写入 `1 1 */2 * * /root/.configrc/a/upd`、`@reboot /root/.configrc/a/upd`、`5 8 * * 0 /root/.configrc/b/sync`、`@reboot /root/.configrc/b/sync` 以及 `/tmp/.X25-unix/.rsync/c/aptitude` 等条目，实现定时与开机自启。
- **运行链与竞品清理**：a/upd 生成 upd 执行体（依 bash.pid 判断避免重复拉起）、`crontab -r` 清空业务计划任务、设置 `vm.nr_hugepages`、`modprobe msr` 并按 CPU 厂商写 MSR 寄存器（Intel `0x1a4`、AMD Ryzen `0xc001102x`）以提升挖矿性能；run 先执行 stop/init0——init0 是竞品清理脚本，按进程名/路径/CPU 占用与矿池域名字符串杀掉其它挖矿木马（xmrig、ddg、wnTKYg、sustes、ld-linux 等），保证独占算力；随后按架构执行 32 位 `anacron` 或 64 位 `kswapd0` 矿工。
- **后门与 SSH 持久化**：b/run 把 Base64 字符串 `base64 --decode | perl` 交给 Perl 执行（混淆的 Perl 后门），之后 `rm -rf ~/.ssh && mkdir ~/.ssh` 并写入攻击者的 `ssh-rsa` 公钥（注释 `mdrfckr`），`chmod -R go= ~/.ssh`，使攻击者可持续免密登录；cron.d 另有 `/tmp/.X25-unix/.rsync/c/aptitude` 计划任务作为第二持久化点。
- **入口与归因**：`lastb` 可见大量来自不同国家 IP 的 SSH 登录失败记录，root 曾被成功登录，`netstat` 显示 kswapd0 进程与境外 IP（荷兰 45.9.148.129）的 80 端口保持 ESTABLISHED；样本行为与 WachtdogsMiner（dota3 变种）公开分析吻合，推测入口为 root 弱口令爆破。

## 触发条件

- 云主机 CPU 长期 100%、云安全中心告警 `/tmp/.X25-unix/.rsync/c/run`、出现异地登录/未知 SSH 登录告警。
- 主机以 root 直接暴露 SSH 且使用弱口令（爆破入口），或其它途径已获得 root。
- 排查时具备 root/镜像访问权限，可查看 `/proc`、crontab、`~/.ssh` 与 /tmp。

## 利用步骤

1. **定位异常进程**：`ps auxw|head -1; ps auxw|sort -rn -k3|head -10` 找高 CPU 进程；`ls -ail /proc/<pid>` 看 `exe -> /root/.configrc/a/kswapd0*` 确认落地路径。
2. **识别伪装**：`ps -ef | grep kswapd0` 对比 `[kswapd0]` 内核线程与 `./kswapd0` 用户态进程。
3. **清点脚本组**：检查 `/root/.configrc/a`、`b`、`cron.d` 内所有脚本与 `dir.dir`/`bash.pid`；`crontab -l` 与 `/etc/cron.d` 核对 upd/sync/aptitude 条目。
4. **查外联与入口**：`netstat -antlp` 查矿池/C2 连接（本例 45.9.148.129:80）；`last`/`lastb`、`/var/log/auth.log` 查爆破与成功登录。
5. **处置**：删除 `/root/.configrc`、`kill -9` 恶意进程；备份后 `crontab -r` 清除计划任务（木马也会执行 `crontab -r`，业务计划任务需重建）；删除 `~/.ssh/authorized_keys` 中攻击者公钥；清理 `/tmp/.X25-unix` 等目录与未知文件；排查其它用户与授权密钥。
6. **加固**：修改 root 及其它账号口令，禁止 SSH 密码登录/限制来源，检查系统文件完整性与 MSR/内核模块状态。

## PoC

排查命令（按原文顺序整理）：

```bash
ps auxw|head -1; ps auxw|sort -rn -k3|head -10   # 找高 CPU 进程
ls -ail /proc/<pid>                              # exe -> /root/.configrc/a/kswapd0*
ps -ef | grep kswapd0                            # 区分 [kswapd0] 与 ./kswapd0
crontab -l                                       # upd/sync/aptitude 计划任务
netstat -antlp                                   # 矿池/C2 外联
lastb                                            # 爆破来源
```

```bash
# 处置（确认后执行）
rm -rf /root/.configrc
kill -9 <pid>
crontab -r        # 注意：会删除全部计划任务，先备份
# 删除 ~/.ssh/authorized_keys 中的攻击者公钥；清理 /tmp 下 .X25-unix 等目录
```

```text
# 关键 IOC
# 路径：/root/.configrc/{a,b,cron.d}；/tmp/.X25-unix/.rsync/c/{run,aptitude}
# 进程：./kswapd0 / ./anacron（高 CPU、路径在 /root/.configrc 下）
# cron：*/2 天 1:01 a/upd、每周日 8:05 b/sync、@reboot 两条、*/3 天 /tmp/.X25-unix/.../aptitude
# SSH：authorized_keys 新增 ssh-rsa 公钥（注释 mdrfckr）
# 系统：modprobe msr；wrmsr Intel 0x1a4=6 / AMD Ryzen 0xc0011022 等
# 外联：45.9.148.129:80（荷兰）
```

## 变体与关联

- 与 [[defense-incident-response-linux-ssh-bruteforce-sshd-backdoor-mining-kinsing]] 对比：同为 SSH 爆破→挖矿，但 kinsing 家族替换 `/usr/sbin/sshd` 留后门并以 dnsmasq 日志溯源；本样本以 `.configrc` 脚本组 + Perl 后门 + authorized_keys 公钥持久化，IOC 与处置点不同。
- 与 [[defense-incident-response-linux-miner-dotidea-lolminer-mine-doge-pool-wallet]]、[[defense-forensics-xmrig-monero-payment-id-pool-tracking]] 同属 Linux 挖矿应急，矿工二进制与矿池/钱包侧取证可复用这些卡的思路。
- 与 [[pentest-persistence-linux-systemdminer-cron-private-timestomp-pidfile]] 的攻击侧视角互补：systemdminer 用 systemd+cron 驻留，本样本用 `@reboot` + 周期 cron + 隐藏目录。
- 文中提到该样本与 dota3 变种、WachtdogsMiner 家族手法相似；同类病毒会互相查杀，init0 中的竞品进程名单可作为其它挖矿木马的 IOC 参考。

## 检测与防御

- **进程检测**：告警非内核线程的 `kswapd0`/`anacron` 高 CPU 进程、`/proc/<pid>/exe` 位于 `/root`、`/tmp` 等用户目录；对比 `[kswapd0]` 方括号特征。
- **文件与计划任务监控**：监控 `~/.configrc` 等伪装隐藏目录、crontab/cron.d 变更、`authorized_keys` 写入与 `chmod -R go=` 操作；审计 `modprobe msr` 与 `wrmsr` 调用。
- **网络**：阻断并告警已知矿池/矿工相关域名与 IP；NTA 监控高 CPU 主机的异常 80/443/3333/5555 等外联。
- **入口防护**：SSH 禁止 root 密码登录、强制密钥+口令双因素、fail2ban/云安全组限制来源；定期轮换口令与密钥。
- **恢复注意**：木马的 `crontab -r` 会清空业务计划任务，需检查并重建；处置后复扫 `/tmp`、其它用户家目录与 SSH 授权文件，确认无残留。
