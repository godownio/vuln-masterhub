---
id: iot-runit-var-service-run-overwrite-control-restart-root
title: 嵌入式 Linux 的 runit 服务目录 /var/service 可写：覆盖 /var/service/<svc>/run 启动脚本，再向 supervise/control 命名管道写 k、u 让 runsv 用新脚本重启服务，以 root 执行任意命令
type: scenario
domain: iot
path: iot
technique: runit-writable-service-dir-run-overwrite-control-restart-root
tags:
- iot
- runit
- runsvdir
- embedded-linux
- privilege-escalation
- persistence
- dropbear
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1506
  verified_at: '2026-12-22T05:07:24+08:00'
  notes: 已对照原文 runit 段核对：/etc/init.d/prepare_services 的 cp -r /etc/init.d/services/* /var/service 与 runsvdir /var/service &、supervise/control 写 k 再写 u、run 脚本 mount -o remount,rw / 与 exec dropbear -F、root 权限与原文一致；无厂商/型号/FCC ID/域名/作者名；dedup 仅 related（同族可写服务目录提权），非同链；未本地复现。
url: /docs/iot/iot-runit-var-service-run-overwrite-control-restart-root/
draft: false
kb_aliases:
- runit 服务目录提权
- runsvdir 可写 /var/service
- supervise/control 写 k u 重启服务
- /var/service/sshd/run 覆盖
- runsv 控制管道 k u
- runit 任意代码执行
---

## 一句话结论

设备的 `/etc/init.d/prepare_services` 把服务目录从只读的 `/etc/init.d/services/*` 复制到可写的 `/var/service` 再 `runsvdir /var/service &` 启动 runit；因此 `/var/service/<svc>/run` 与 `supervise/` 下的控制管道都可被写。若能任意写文件（本文通过下载守护进程的 CSV 目录遍历），覆盖 `/var/service/sshd/run` 后向同名目录的 `supervise/control` 写入 `k` 再写入 `u`，runsv 就会杀掉旧服务并按新 `run` 脚本以 root 重新拉起（原文脚本里 `mount -o remount,rw /`、写 `/etc/shadow`、`exec dropbear -F`），直接得到 root SSH。

## 原理

- runit 的进程监督模型：`runsvdir /var/service` 扫描 `/var/service` 下每个子目录作为一个服务，每个子目录内由 `runsv` 监督；`run` 文件是启动脚本（execve 执行），`supervise/` 目录下是 runsv 的控制文件与 FIFO。
- 关键配置：`/etc/init.d/prepare_services` 中：
  - `mkdir -p /var/service`
  - `cp -r /etc/init.d/services/* /var/service`（把服务脚本复制到可写目录，注释写明 “so the directories can be writable”）
  - `ulimit -c 10000`
  - `runsvdir /var/service &`
- 因为 `/etc` 只读而 `/var/service` 可写，服务的 `run` 脚本被替换后：runsv 不会自动重读——`run` 只在服务启动时执行一次。要让它重新执行，必须触发服务重启。
- 重启机制：`/var/service/<svc>/supervise/control` 是 runsv 的命令 FIFO；向它写 `k` 表示 kill 当前服务，写 `u` 表示 up（重新拉起）。原文先 `echo k > .../control` 再 `echo u > .../control`，runsv 便用被篡改的 `run` 脚本重新启动服务。
- 权限：runsvdir/runsv 由 init 以 root 启动，`run` 脚本以 root 执行——所以写 `run` 等价于以 root 执行任意命令（原文脚本里顺带 `mount -o remount,rw /` 把只读根分区重挂为读写，再覆盖 `/etc/shadow` 并 `exec dropbear -F`）。
- 为什么必须写 `control`：覆盖 `run` 本身不会让服务立刻重跑（原文“这个脚本只在引导时启动一次，根本来不及覆盖它”），所以需要 control 管道触发 kill+restart。

## 触发条件

- 设备用 runit（runsvdir）管理服务，且 `/var/service`（或其下的 `run`、`supervise/control`）对攻击者可达/可写（原文是通过任意文件写落地）。
- 目标服务目录结构与权限允许写入 `run` 与控制管道（原文 `/var/service/sshd/` 下 `down`、`run`、`supervise/{control,lock,ok,pid,stat,status}`）。
- runsv 以 root 运行目标服务（root 才能执行 remount 与写 `/etc/shadow`）。
- 写 `run` 的新脚本需可执行权限（`chmod +x`，原文由下载落盘/后续操作保证；也可在脚本前保留 shebang）。

## 利用步骤

1. 读 `/etc/init.d/prepare_services`（或等价启动脚本）确认服务由 `runsvdir /var/service` 监督，且服务目录被复制到可写位置。
2. 列出 `/var/service/`，查看目标服务（原文 `sshd`）的 `run` 与 `supervise/control`。
3. 用任意文件写（原文是下载守护进程的 CSV 目录遍历）把新的 `run` 脚本写到 `/var/service/sshd/run`，内容如：remount rw → 覆盖 `/etc/shadow`/写授权公钥 → `exec dropbear -F`（或任意反连命令）。
4. 向 `/var/service/sshd/supervise/control` 写入 `k`（kill 旧进程），再写入 `u`（up 重新启动）；原文用两条 CSV 行分别投递单字节 `k`、`u`。
5. runsv 按新 `run` 以 root 重启服务；原文得到 SSH root 访问（dropbear 监听、shadow 已被替换为已知口令）。
6. 如需持久化：新 `run` 脚本本身在 `/var/service` 下（开机时 `prepare_services` 会从 `/etc/init.d/services/*` 重新复制覆盖）——若要跨重启持久化需改只读之外的来源或 `prepare_services`/`/etc`（重新挂 rw 后可写）。

## PoC

无完整利用脚本（原文提供的是 CSV 载荷与 `run` 内容；利用链前半段见关联卡）。关键载荷：

```text
#name;is_mandatory;filename;md5;filesize;
WAKEUP_5;1;../../../var/service/sshd/run;672a1e6b4a9b2ce8ebef3755217faf8b;720
WAKEUP_6;1;../../../var/service/sshd/supervise/control;8ce4b16b22b58894aa86c421e8759df3;720
WAKEUP_7;1;../../../var/service/sshd/supervise/control;7b774effe4a349c6dd82ad4f4f21d34c;720
```

投递的 `run` 脚本（原文）：

```sh
#!/bin/sh

mount -oremount,rw /
echo "Your shadow comes here" > /etc/shadow

exec dropbear -F &> /dev/null
```

等价的手工触发：

```sh
echo k > /var/service/sshd/supervise/control
echo u > /var/service/sshd/supervise/control
```

（原文说明：第一次命中 control 写 `k`，第二次写 `u`。）

## 变体与关联

- 关联 [[iot-daemon-csv-filename-path-traversal-arbitrary-write]]：前置的任意文件写原语（本卡为其后续提权链）。
- 关联 [[iot-ota-http-mitm-firmware-image-capture]]：同文的流量 MITM 背景。
- 变体：其他服务管理器也有“可写配置目录 + 重载/重启接口”的同构问题：sysvinit 的可写 `/etc/init.d` + `service x restart`、systemd 的可写 unit + `daemon-reload`/`systemctl restart`、supervisord 的可写配置 + `supervisorctl update`、cron 的可写 `/etc/cron.d`。
- 变体：如果 `supervise/control` 不可写，还可尝试向 `supervise/` 下其他控制文件（如 `term`/`hup`）、`kill` runsv 进程（`TERM` 会让 runsvdir 重新拉起 runsv → 执行 `run`）、或利用 `down` 文件配合重启。
- 边界：`/var/service` 若每次都从只读 `/etc/init.d/services/*` 重新复制，重启后篡改会丢；foreground 的 `run` 需 `exec` 或者保持前台进程由 runsv 监管，否则会被反复拉起。

## 检测与防御

- 不要把服务脚本放到可写目录再由 runsvdir 加载；`/var/service` 应只读（或放在只读挂载/只允许 runsv 读）。
- 服务目录的 `run` 与控制文件只允许 root 写；服务降权（专用用户）运行，runsv 不用 root 直接执行服务脚本。
- 文件完整性监测（对 `/var/service` 下 `run`、`supervise/control` 修改告警）；只读 rootfs 保持只读，避免 `mount -o remount,rw /` 被利用。
- 日志：runsv 重启/新进程启动记录、`/etc/shadow` 修改审计、异常 `dropbear -F` 启动。
