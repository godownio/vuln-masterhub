---
id: defense-incident-response-linux-offline-image-fake-systemd-journaled-service
title: Linux 离线镜像溯源：qemu-img raw→vmdk 启动进 init=/sysroot/bin/sh 重置密码抓外连，按相似 systemd 单元与硬链接定位伪装 systemd-journald 的后门进程
type: scenario
domain: defense
path: defense/incident-response
technique: offline-image-boot-init-shell-fake-systemd-service-triage
tags:
- incident-response
- forensics
- linux
- systemd
- masquerade
- virtualization
- persistence
- trojan
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1026
  verified_at: '2026-12-10T04:59:08+08:00'
  notes: 已对照原文核对：qemu-img raw→vmdk、grub 追加 rw init=/sysroot/bin/sh（img/20）、remount+chroot（img/22）、tcpdump 外连 156.238.230.167:46578（img/25）、ps 定位 /usr/local/systemd/journaled（img/26）、systemd-journald 与 journaled 并存（img/27/28）、hsperfdata_root/2233 硬链接同源（img/30）均与正文一致；单元配置与 flag 路径 /usr/local/systemd/journaled 正确；无 sources/author/文章URL；路径 defense/incident-response 合法。未验证点：未实机复现离线启动；小偏差——img/31 显示被删的是 nacos-server-2.2.2.tar.gz，卡中写作 nacos-server 目录，不影响结论。
url: /docs/defense/incident-response/defense-incident-response-linux-offline-image-fake-systemd-journaled-service/
draft: false
kb_aliases:
- raw 镜像转 vmdk 取证
- init=/sysroot/bin/sh 单用户
- 伪装 systemd-journald
- journaled 相似服务名
- /usr/local/systemd/journaled
- 离线镜像抓外连
---

## 一句话结论

拿到云主机磁盘镜像（raw）做离线溯源时，可用 `qemu-img convert -f raw -O vmdk` 转 vmdk 后挂到 VMware，启动内核时按 e 把参数改成 `rw init=/sysroot/bin/sh` 进入 init shell，`mount -o remount,rw /sysroot`+`chroot` 后重置 root 密码，重启登录抓包定位异常外连；进程排查时用 `systemctl status` 对比发现与标准 `systemd-journald.service` 仅差一个字母的 `journaled` 单元（ExecStart=`/usr/local/systemd/journaled`、Restart=always），该二进制又与 `/root/tmp/hsperfdata_root/2233`、已删除的 tomcat 临时目录中的副本为同一文件，从而定位伪装成系统日志守护进程的后门。

## 原理

- **离线启动为什么可行**：raw 是裸磁盘镜像，qemu-img 转 vmdk 后 VMware 可直接挂载为虚拟磁盘；CentOS/RHEL 的 initramfs 支持在内核命令行用 `init=/sysroot/bin/sh` 把 PID 1 换成 shell（`rd.break` 类思路），此时真实根在 `/sysroot`。删除虚拟机的静默模式（quiet）与多余 console/串口参数可避免启动卡住。
- **重置密码链路**：`mount -o remount,rw /sysroot` 让真实根可写；`chroot /sysroot` 进入目标系统；`touch /.autorelabel` 让 SELinux 下次启动重打标签（避免改密后被拒）；`passwd` 设置新密码后 `exit`、`reboot`。这样无需破解原密码即可登录镜像系统做在线排查。
- **为什么不在原机操作**：离线镜像副本可反复挂载、快照，不受攻击者反制/定时清理影响，也便于用 R-Studio 等工具恢复删除文件（如被删除的业务系统 nacos-server 目录与临时路径）。
- **伪装服务的识别要点**：
  - 单元名近似：`journaled` 与系统自带的 `systemd-journald` 只差一个字母，肉眼容易漏；
  - 可执行文件路径非常规：`ExecStart=/usr/local/systemd/journaled`（系统组件不应放在 `/usr/local/systemd`）；
  - `Restart=always` + `RestartSec=120` + `EnvironmentFile=-/etc/sysconfig/systemd-journaled` 表现出保活与外部配置特征；
  - 同一二进制在多个路径出现（`/root/tmp/hsperfdata_root/2233`、tomcat 临时目录），删除其中一些副本后仍可由服务路径恢复，用 inode/内容对比可确认同源；
  - 文件时间线（R-Studio）显示单元文件明显晚于系统安装时间。
- **外连定位**：重启后 `ifconfig` 确认网卡，`ps` 按 CPU 占用排序可疑进程，`tcpdump`/ss 抓包观察异常外连（本例 `156.238.230.167:46578`）；结合服务单元与二进制定位进程绝对路径。
- **边界**：镜像为 LVM/LUKS 加密卷时需先解锁；SELinux 未按流程 relabel 会导致登录异常；`init=` 参数在部分发行版/安全启动下不可用，可改用挂载镜像+chroot；服务可能使用内核模块/其他持久化，需同时检查 cron、systemd timer、rc.local、ld.so 等。

## 触发条件

- 有云主机磁盘镜像（raw/vmdk/qcow2）或可离线挂载的磁盘副本；知道或可重置系统 root 密码。
- 存在可疑外连/异常进程，需要在不受攻击者干扰的环境反复排查。
- 允许使用虚拟化与取证工具（qemu-img、VMware、R-Studio/Autopsy 等）。

## 利用步骤

1. `qemu-img convert -f raw image.raw -O vmdk out.vmdk`，VMware 新建虚拟机（对应发行版）挂载该磁盘。
2. 启动时按 `e` 编辑内核行：删掉 quiet 与多余 console/串口参数，追加 `rw init=/sysroot/bin/sh`，Ctrl+X 启动进入 shell。
3. `mount -o remount,rw /sysroot`；`chroot /sysroot`；`LANG=C`；`touch /.autorelabel`；`passwd` 改 root 密码；`exit`；`reboot`。
4. 重启后用新密码登录（ssh 或控制台），`ifconfig`/`ip a` 确认网卡，`tcpdump -i any -nn` 或 `ss -antp` 观察异常外连地址与端口。
5. `ps aux --sort=-%cpu` 找高占用/可疑进程；`systemctl status` 与 `systemctl list-units --type=service` 逐个核对单元名，注意与系统服务近似的名称（journaled vs journald）及 `ExecStart` 路径。
6. 对可疑二进制做 inode/哈希/内容比对（`ls -li`、`stat`、`sha256sum`），确认与已删除路径的副本同源；用 R-Studio/Autopsy 对未分配空间恢复被删除的应用目录（如 nacos-server）与时间线。
7. 结合外连、服务单元、二进制与恢复出的应用（如 Nacos）判定入侵入口，输出完整 IOC 与时间线。

## PoC

```bash
# 1) 镜像转换与虚拟化挂载
qemu-img convert -f raw ./system.raw -O vmdk ./solar-3.vmdk

# 2) 启动参数（grub 菜单按 e）
#    rw init=/sysroot/bin/sh   （并删除 quiet 与多余 console/ttyS 参数）

# 3) init shell 内
mount -o remount,rw /sysroot
chroot /sysroot
LANG=C
touch /.autorelabel
passwd
exit
reboot

# 4) 登录后排查
ip a
tcpdump -i any -nn not port 22        # 观察外连，如 156.238.230.167:46578
ps aux --sort=-%cpu | head
systemctl status | grep -i journal    # 对比 systemd-journald 与 journaled
systemctl cat journaled.service
ls -li /usr/local/systemd/journaled /root/tmp/hsperfdata_root/2233
```

```ini
# 伪装单元示例（journaled 而非 systemd-journald）
[Unit]
Description=journaled
ConditionFileIsExecutable=/usr/local/systemd/journaled
[Service]
ExecStart=/usr/local/systemd/journaled
Restart=always
RestartSec=120
EnvironmentFile=-/etc/sysconfig/systemd-journaled
[Install]
WantedBy=multi-user.target
```

说明：命令按文章流程整理；镜像与 IP 为赛题环境值，实际以现场为准。未在真实案件环境复跑。

## 变体与关联

- LVM/加密卷：先 `vgchange -ay`/`cryptsetup luksOpen` 再挂载；或直接走 chroot 救助流程。
- 无法改内核参数时，改用 `guestfish`/`libguestfs` 或挂载后 `chroot` 修复。
- 在线场景的同类改密技巧（GRUB 注入 `init=/bin/bash`）见 [[pentest-privilege-escalation-linux-grub-init-bash-password-bypass]]；伪装系统守护进程的持久化样本见 [[pentest-persistence-linux-gomir-install-adaptive-syslogd-cron]]。
- 删除应用恢复（Nacos）对应的漏洞利用见 [[web-java-deser-hessian-nacos-raft-abstractprocessor-entry]]（Nacos JRaft Hessian 反序列化，CNVD-2023-45001）。
- 更多 Linux 主机排查流程见 [[defense-incident-response-linux-web-intrusion-triage-checklist]]、[[defense-incident-response-linux-c2-watchdog-cleanup-order]]。
- 边界：伪装可能同时覆盖 unit 文件、二进制路径、进程名与时间戳；单一迹象不足，需 inode/时间线/网络多源交叉。

## 检测与防御

- **检测**：`systemctl list-units` 比对与系统服务近似的单元名；审计 `/usr/local`、`/tmp`、`/dev/shm` 下带 systemd 字样的可执行文件；用 `rpm -Va`/包管理器校验系统路径；检查 unit 的 `ExecStart` 是否指向非发行版路径；对 `Restart=always` 的服务做基线白名单；监控异常外连与可疑 CPU 占用。
- **防御**：启用文件完整性监控与 AIDE；限制 `WantedBy=multi-user.target` 的自定义服务创建权限；及时修补暴露的中间件（如 Nacos）并最小化外网暴露；保留集中式日志与镜像快照以便离线溯源。
