---
id: code-analysis-reverse-linux-ransomware-grub-menu-40custom-update-grub
title: Linux 勒索样本篡改 GRUB 启动菜单投放勒索信息：写 /etc/grub.d/40_custom、删除其余 grub.d 脚本并 update-grub，旧系统改 menu.lst/loader.rc
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: linux-ransomware-grub-menu-40custom-update-grub
tags:
- linux
- ransomware
- grub
- boot
- malware-analysis
- reverse
- ttp
- file-tampering
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1533
  verified_at: '2026-12-22T13:57:36+08:00'
  notes: 已对照原文核对：GRUB 菜单篡改机制（/etc/grub.d/40_custom、删除其余 grub.d 脚本、update-grub、旧系统 menu.lst/loader.rc）与原文一致，未含厂商/组织/IOC；原文图片未下载，依据正文文字核对
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-ransomware-grub-menu-40custom-update-grub/
draft: false
kb_aliases:
- GRUB 启动菜单勒索信息
- grub.d 40_custom 勒索
- update-grub 篡改
- /etc/grub.d 脚本删除
- menu.lst 篡改
- loader.rc 篡改
- GRUB 菜单项注入
- KillDisk Linux 勒索 GRUB
---

## 一句话结论

Linux 勒索样本（KillDisk 的 Linux 变种，root 权限 ELF）在 `main` 中先 `daemon(0, 0)` 转后台守护进程，再由 `print_bnr()` 篡改 GRUB 启动配置：新式系统把自定义 menuentry 写入 `/etc/grub.d/40_custom`（老系统改 `/boot/grub/menu.lst` 或 `/boot/loader.rc`），随后遍历 `/etc/grub.d` 删除除 `40_custom` 外的所有脚本并执行 `update-grub`，使系统重启后 bootloader 菜单直接显示勒索信息。

## 原理

- **样本形态**：原文样本为未加壳、未加密的 Linux 64 位 ELF，IDA 反编译可见 `main` 先调用 `daemon(0, 0)` 创建独立守护进程执行恶意代码（脱离终端在后台运行）。
- **GRUB 菜单注入点**：`print_bnr()` 拼接字符串作为 GRUB 启动菜单项显示内容（原文以截图展示拼接过程，未给出勒索文字原文）。样本按系统情况选择改动目标：原文提到判断 `/etc/default/grub` 是否存在，会修改 `/boot/grub/menu.lst` 或 `/boot/loader.rc`（用于兼容老的或其它类型的 Linux 版本）；在新版 Linux 上这些启动文件已不存在，则只修改 `/etc/grub.d/40_custom`。原文对该判断分支的表述较简略，未给出伪代码。
- **为什么删 `/etc/grub.d` 其余脚本**：`update-grub` 会把 `/etc/grub.d/` 下各可执行脚本（发行版默认的 10_linux、30_os-prober 等，原文未列名）生成的菜单片段汇总进 `grub.cfg`；样本遍历 `/etc/grub.d` 把不是 `40_custom` 的文件全部删除，重新生成的启动菜单里便不再有发行版默认条目，只剩攻击者写入 `40_custom` 的条目。
- **生效时机**：修改启动项后执行 `update-grub` 重新生成 GRUB 配置，重启时 bootloader 就显示写入的字符串菜单项（原文动态调试验证了重启后 bootloader 显示该菜单项）。样本在完成文件加密后重启，让受害者在开机阶段直接看到勒索信息。
- **执行顺序**：原文样本流程为 `daemon(0, 0)` → `print_bnr()` 改 GRUB → 两个加密函数加密文件 → 重启。

## 触发条件

- 样本以 root 权限运行（需写 `/etc/grub.d`、`/boot`、`/etc` 并执行 `update-grub`）。
- 目标为 GRUB 引导的 Linux：新式系统有 `/etc/default/grub` 与 `/etc/grub.d/`；老式系统存在 `/boot/grub/menu.lst` 或 `/boot/loader.rc`。
- `/etc/grub.d`、`/boot` 可写，系统未启用完整性保护/只读挂载，`update-grub` 可用。
- 需要一次重启才会在 bootloader 菜单看到结果。

## 利用步骤

1. `daemon(0, 0)` 转守护进程。
2. `print_bnr()` 拼接勒索菜单文字，判断 `/etc/default/grub` 是否存在（原文表述：存在走新式路径，对老的或其它 Linux 版本走旧式路径）。
3. 新式路径：把 menuentry 内容写入 `/etc/grub.d/40_custom`；旧式路径：修改 `/boot/grub/menu.lst` 或 `/boot/loader.rc`。
4. 遍历 `/etc/grub.d`，删除除 `40_custom` 外的所有文件。
5. 执行 `update-grub` 重新生成 GRUB 配置。
6. 加密文件后重启，bootloader 菜单显示勒索信息（原文实测重启后 bootloader 显示写入的字符串菜单项）。

## PoC

无 PoC：原文为样本逆向分析，只给出反编译/动态调试截图，未提供可直接运行的脚本。按原文还原的关键行为：

```text
daemon(0, 0)
if exists("/etc/default/grub"):        # 原文判断分支表述较简略
    write menuentry -> /etc/grub.d/40_custom
else:
    modify /boot/grub/menu.lst or /boot/loader.rc
for f in /etc/grub.d/*:
    if f != "/etc/grub.d/40_custom": unlink(f)
update-grub
# 之后加密文件并 reboot，bootloader 菜单显示勒索文字
```

## 变体与关联

- 同一样本紧接着的加密行为：[[code-analysis-reverse-linux-ransomware-3des-per-file-key-4096-block-encrypt]]
- 同 sink 对比：[[pentest-privilege-escalation-linux-grub-init-bash-password-bypass]]（在 GRUB 菜单编辑内核命令行 `rw init=/bin/bash` 绕过登录拿 root；本卡是写 `/etc/grub.d/40_custom` 改菜单内容，目的与手法不同）。
- 引导层对比：[[bootkit-signed-driver-rawdisk-grub2-bootloader-persistence]]（Windows 下借签名驱动把 GRUB2 磁盘镜像写入物理磁盘实现引导级持久化；本卡只在既有 GRUB 配置层写 `40_custom` 并 `update-grub`，不写引导扇区）。
- 勒索行为链与应急：[[defense-incident-response-petya-variant-ransomware-behavior-chain]]、[[defense-incident-response-wannacry-behavior-chain-attack-mapping]]、[[defense-incident-response-ransomware-family-fingerprint-triage]]。
- 边界：需 root 与可写 `/boot`；`update-grub` 不可用、`/etc/grub.d` 只读或使用其它引导器时该手法失效（原文未展开）。

## 检测与防御

- 检测：`/etc/grub.d/40_custom` 出现非发行版内容（勒索文字/menuentry）；`/etc/grub.d` 下发行版默认脚本（10_linux、30_os-prober 等）被删除；`/boot/grub/grub.cfg`、`/boot/grub/menu.lst`、`/boot/loader.rc` 被修改；`update-grub` 被执行；重启后 bootloader 菜单出现异常条目。
- 防御：限制 root；`/boot`、`/etc/grub.d` 只读挂载或做文件完整性监控（AIDE 等）；对 `/etc/grub.d` 文件增删与 `update-grub` 调用告警；启用 GRUB 密码保护、UEFI Secure Boot 与度量启动；保留 GRUB 配置的离线备份。
- 处置：用救援介质恢复 `/etc/grub.d` 默认脚本与 `grub.cfg` 后重跑 `update-grub`。
