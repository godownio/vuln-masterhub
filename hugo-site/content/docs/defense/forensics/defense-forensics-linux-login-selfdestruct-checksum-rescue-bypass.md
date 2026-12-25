---
id: defense-forensics-linux-login-selfdestruct-checksum-rescue-bypass
title: 服务器取证镜像登录自毁防护绕过：profile.d 比对 shadow 哈希，rd.break 进救援模式 chroot 后执行同步更新基准的改密脚本
type: scenario
domain: defense
path: defense/forensics
technique: linux-login-selfdestruct-shadow-checksum-rescue-mode-bypass
tags:
- forensics
- linux
- login-check
- self-destruct
- anti-forensics
- shadow
- sha256
- rd-break
- chroot
- rescue-mode
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1108
  verified_at: '2026-12-13T02:52:09+08:00'
  notes: 已对照原文与全部43图核对；check-system.sh的shadow sha256与/etc/.cadpc比对及自毁动作、passwd.sh的chpasswd后重算哈希写回基准、GRUB追加rd.break进dracut紧急shell、chroot /sysroot执行脚本改密后登录成功均与图01-10一致；无比赛名
url: /docs/defense/forensics/defense-forensics-linux-login-selfdestruct-checksum-rescue-bypass/
draft: false
kb_aliases:
- 登录自毁校验绕过
- shadow 哈希校验自毁
- rd.break 救援模式取证
- profile.d 自毁脚本
- 取证镜像改密脚本
---

## 一句话结论

当服务器镜像在登录时通过 `/etc/profile.d/` 下的自毁脚本校验“当前 `/etc/shadow` 的 SHA-256 是否等于隐藏基准文件（如 `/etc/.cadpc`）”，不一致就删除容器、隧道、历史等全部证据时，取证不能直接登录或手工改密；应先对镜像做只读静态分析，找到自毁脚本与配套的改密脚本（该脚本在 `chpasswd` 后会把新的 shadow 哈希写回基准文件），再在 GRUB 中追加 `rd.break` 进入 initramfs 紧急 shell，`chroot /sysroot` 后执行该改密脚本，使密码与校验基准同步变化，登录即可绕过自毁。

## 原理

- **登录时自动执行**：bash 登录 shell 会读取 `/etc/profile`，后者遍历 `source /etc/profile.d/*.sh`；把校验脚本放在 `profile.d` 即可在每次交互登录（包括 root）时执行，无需用户操作。
- **校验与自毁逻辑**：典型脚本计算 `CURRENT=$(cat /etc/shadow | sha256sum | awk '{print $1}')`，与隐藏基准 `OLD=$(cat /etc/.cadpc)` 比较；不相等即判定“非法登录”，随后执行删除：删除校验脚本自身、`docker rm -f $(docker ps -aq)` 与 `docker image prune -af`、`/opt/proxy`、安装脚本、隧道文件、`/home/*`、docker 配置文件，并清空 `.bash_history`/`.bashrc`、重置 hostname、`history -c`。其目的既是反取证，也是防篡改。
- **隐藏基准文件**：基准文件（点号前缀、常规 `ls` 看不到）保存的是镜像制作完成时 `/etc/shadow` 的哈希。只要 shadow 内容发生任何变化（包括改密、加用户），校验即失败。
- **为什么不能直接 `chpasswd`**：手工改密只改 `/etc/shadow`，基准文件不变 → 下次登录自毁。必须同时更新基准。
- **配套改密脚本是关键**：镜像维护者通常提供 `/opt/.../passwd.sh` 这类脚本：`echo root:$PASSWD | chpasswd` 之后重新计算 `sha256sum /etc/shadow` 并写回基准文件。执行它即可让密码与校验基准保持一致，自毁条件不成立。
- **救援模式进入方式**：在 GRUB 菜单按 `e` 编辑内核启动行，在 `linux` 行末尾追加 `rd.break`（必要时再加 `console=tty0`），`Ctrl+X` 启动后进入 dracut/initramfs 的紧急 shell（此时真实根在 `/sysroot`，尚未切换根）；`chroot /sysroot/` 进入镜像系统，即可执行改密脚本。也可用 `init=/bin/bash`、`single` 等替代。
- **静态分析先行**：直接仿真登录会触发自毁，因此先用取证工具只读解析镜像（E01/QCOW 等），读出 `/etc/profile.d/*.sh`、隐藏基准文件与改密脚本，弄清校验对象与更新方式，再在可丢弃的仿真副本上操作。
- **为什么可行**：校验只发生在“正常启动后的登录”阶段，救援模式绕过了 `profile.d` 的登录流程；只要最终影子文件与基准一致，正常登录时校验即通过。

## 触发条件

- 目标为 Linux 服务器镜像/虚拟机，使用 bash 登录 shell 且 `/etc/profile.d/` 自动加载（systemd + bash 发行版常见）。
- 存在登录自毁校验脚本（比对 shadow 哈希与基准文件，或类似双文件一致性校验）。
- 攻击者/取证人员可对镜像做只读静态分析，并能在仿真环境中修改 GRUB 启动参数（`rd.break`/`init=/bin/bash`）。
- 存在同步更新基准的改密脚本，或能自行把新 shadow 的哈希写回基准文件。
- 镜像未启用会阻断该路径的保护（GRUB 密码、全盘加密、安全启动、校验在 initramfs/PAM 中等）。

## 利用步骤

1. 对镜像做只读副本与静态解析，定位 `/etc/profile.d/` 下的校验脚本、隐藏基准文件与被校验对象（多为 `/etc/shadow`）。
2. 在同一镜像中寻找维护脚本（如 `/opt/.../scripts/passwd.sh`），确认其“改密 + 重算并写回基准哈希”的行为。
3. 启动仿真副本，出现 GRUB 菜单时按 `e`，在 `linux` 行末尾追加 `rd.break`，`Ctrl+X` 进入 initramfs 紧急 shell。
4. `chroot /sysroot/` 进入真实系统（SELinux 环境可在退出前 `touch /.autorelabel`）。
5. 执行改密脚本并设置已知口令（或手工 `chpasswd` 后把新的 `sha256sum /etc/shadow` 写回基准文件）。
6. `exit` 两次或重启，正常登录；自毁校验因影子文件与基准一致而不触发，镜像证据保持完整。
7. 登录后继续常规取证（容器、数据库、应用日志等）。

## PoC

```text
# GRUB 编辑内核行，在 linux 行末尾追加：
rd.break

# 启动后进入 initramfs 紧急 shell（switch_root:/#）
switch_root:/# chroot /sysroot/
sh-4.2# sh /opt/proxy/scripts/passwd.sh     # 改密并同步更新基准哈希
Enter New Password For root > <已知口令>
Done
sh-4.2# exit
# 重启后使用新口令登录，校验通过
```

```bash
# 无配套脚本时的手工等价操作（在 chroot 内）：
echo 'root:<已知口令>' | chpasswd
sha256sum /etc/shadow | awk '{print $1}' > /etc/.cadpc   # 同步基准文件
```

## 变体与关联

- 引导方式变体：`rd.break` 不可用时用 `init=/bin/bash`、`systemd.unit=emergency.target`，或挂载镜像到 LiveCD 直接编辑 shadow 与基准文件。
- 校验对象变体：可能校验 `/etc/passwd`、应用配置、容器数据目录的哈希；关键是找到“基准文件 + 谁维护它”的配套脚本。
- 自毁动作变体：删除证据、停止容器、清空历史只是常见组合，也可能加密/覆盖文件；操作前务必用只读副本与快照，不要直接在原始检材上启动。
- 关联：[[pentest-privilege-escalation-linux-grub-init-bash-password-bypass]]（GRUB 改 init 绕过 root 口令的通用手法）；[[defense-incident-response-linux-offline-image-fake-systemd-journaled-service]]（离线镜像中识别伪造 systemd 服务的取证场景）。
- 边界：GRUB 密码保护、BIOS/安全启动限制、全盘加密（LUKS）未解密、校验逻辑放在 initramfs 或 PAM 层、校验不依赖可写文件时，本方法需相应调整或失效。

## 检测与防御

- 取证侧：先静态分析再仿真；对原始检材只读、在快照/副本上操作；记录 GRUB 启动参数修改与登录行为。
- 防御侧：登录自毁脚本是弱保护——离线静态分析与救援模式均可绕过；真正保护证据应使用全盘加密、可信启动与物理管控。
- 企业侧：若部署了类似的篡改检测脚本，应把基准与校验逻辑放入更底层（initramfs、TPM 度量），并避免脚本内含 `rm -rf` 式自毁，防止误触发造成业务损失。
- 检测信号：`profile.d` 中出现 shadow/hash 比对与 `docker rm -f`、`rm -rf /home/*`、`history -c` 组合；隐藏点号基准文件（如 `/etc/.cadpc`）与 sha256 校验脚本周期的变化。
