---
id: iot-protocol-tr069-easycwmp-cpe-acs-config-push
title: TR-069/CWMP 管理面模拟：从路由器固件提取 ACS 配置后用 easycwmp 模拟 CPE 接入 ACS，接收 SetParameterValues 下发（改 root 密码）
type: scenario
domain: iot
path: iot/protocol
technique: tr069-easycwmp-cpe-acs-config-push
tags:
- iot
- router
- tr-069
- cwmp
- easycwmp
- acs
- cpe
- firmware
- config-push
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1284
  verified_at: '2026-12-15T03:52:55+08:00'
  notes: 已对照原文 homerouter 节（正文，外链图未落地本地）核对：binwalk 取 easycwmp ACS 配置、PandoraBox opkg 安装与 OpenWRT x86 虚拟机两种路线、easycwmp -f -b、logread -f、ca-bundle、system_set_password root 改 root 密码为 flag 均一致；原文外链图未核；未实机复现。
url: /docs/iot/protocol/iot-protocol-tr069-easycwmp-cpe-acs-config-push/
draft: false
kb_aliases:
- TR-069 ACS 模拟
- CWMP CPE 模拟
- easycwmp 客户端接入 ACS
- 路由器固件 ACS 配置
- TR-069 配置下发
- easycwmp -f -b
---

## 一句话结论

TR-069/CWMP 是运营商/厂商管理路由器的远程管理协议：CPE 设备主动连接 ACS（Auto Configuration Server），由 ACS 向其下发配置（SetParameterValues、Download 等）。路由器固件里通常内嵌开源 CPE 客户端 easycwmp 及其 ACS 地址/串号配置；binwalk 拆出固件拿到这些配置后，用 easycwmp 客户端在路由器/OpenWRT 虚拟机上把 ACS 地址与串号指向目标，运行 `easycwmp -f -b` 即可作为一台 CPE 注册到该 ACS，接收其下发的配置——原文场景中 ACS 下发的配置直接把 root 密码改成了目标值（flag），随后即可用该密码 SSH/LuCI 登录。

## 原理

- **TR-069 交互模型**：CWMP（TR-069）用 HTTP(S) + SOAP 承载：CPE 被动管理方主动向 ACS 发起连接（Inform），ACS 在其后下发 RPC（如 SetParameterValues 改配置、Download 升级固件）。谁掌握了 ACS，谁就对设备配置有近乎完全的控制权——这既是运维通道，也是攻击面。
- **固件里的线索**：对路由器固件 `binwalk` 解包后，`/etc/config/easycwmp`、`/usr/share/easycwmp/functions/*` 等位置会有 easycwmp（GPLv2 开源的 TR-069 CWMP 实现）的配置文件与参数映射，包含 ACS URL（及可能的用户名/密码、周期 Inform 间隔等）与串号；`functions/system` 等脚本定义了 ACS 能改哪些系统参数（如 `system_set_password root`）。
- **模拟 CPE**：用同样的 easycwmp 客户端（OpenWrt 的 opkg 包或源码编译）修改 `/etc/config/easycwmp` 的 acs 配置，把串号改成任意值，启动 `easycwmp -f -b`（前台 + 后台）；客户端按 TR-069 流程连上 ACS 并接受其下发的配置。日志（syslog：`logread -f`）里能看到 ACS 下发了 SetParameterValues 修改 root 密码。
- **为什么有效（原文边界）**：TR-069 的信任模型依赖 ACS 侧的认证（Digest/证书）与串号识别；原文挑战中的 ACS 接受任意串号的新 CPE 并下发配置。真实环境是否成立取决于 ACS 对该串号的认证策略（串号白名单、ACS 侧凭证、HTTPS 证书校验等），原文未验证绕过 ACS 认证的情形，故 confidence 标 medium。

## 触发条件

- 能拿到路由器固件（或固件镜像/已解包文件系统）并从中提取出 easycwmp 的 ACS 地址、串号等配置。
- 能运行 easycwmp 客户端：一台可刷 OpenWrt/PandoraBox 的路由器、或 OpenWRT x86 虚拟机（Host-only + NAT 网卡）。
- ACS 可达且接受该 CPE（原文场景接受任意串号；对认证严格的环境需配合 ACS 侧的弱认证/CVE 或凭证泄露）。
- 目标 ACS 下发的配置包含值得关注的参数（管理密码、PPPoE/上网凭证、WiFi 密码等）。

## 利用步骤

1. `binwalk` 解包固件，定位 `/etc/config/easycwmp`（或含 easycwmp 字符串的文件），拿到 ACS URL、串号、认证信息；查看 `/usr/share/easycwmp/functions/system` 确认支持 `system_set_password root` 这类下发参数。
2. 准备 CPE 环境（原文两条路）：
   - 刷了 PandoraBox 的 Phicom K2 路由器：`opkg update; opkg install easycwmp`；
   - OpenWRT x86 虚拟机：`VBoxManage convertfromraw --format VDI openwrt-x86-64-combined-squashfs.img ...vdi`，VirtualBox 新建虚拟机（网卡1 仅主机、网卡2 NAT），`uci show network` 检查并用 `uci set network.lan.ipaddr='192.168.56.2'; uci commit; reboot` 修正；装 easycwmp 的 ipk（含 libmicroxml）或从 openwrt/package 源码 `make menuconfig` 后编译。
3. 编辑 `/etc/config/easycwmp` 的 acs 配置（ACS 地址），串号随意改一个；若已有 easycwmp 在跑先用 `ps` 找出来 `kill` 掉。
4. `logread -f &` 开日志，再跑 `easycwmp -f -b`；若日志报 `Error reading ca cert file`，`opkg install ca-bundle` 后重试。
5. 日志中出现 ACS 下发的配置（如 `system_set_password root ...`，root 密码被改为目标值）→ 用新密码 SSH/LuCI 登录，取得目标信息。

## PoC

关键配置/命令形态：

```
# /etc/config/easycwmp（要点）
config device
    option acs_url 'http://<acs-host>/...'   # 来自固件提取
    option serial_number '<任意串号>'

# 启动并观察
logread -f &
easycwmp -f -b
```

（OpenWRT 上也可用 ipk 安装：`opkg install libmicroxml_*.ipk easycwmp_*.ipk`；源码编译需把 easycwmp-openwrt、libmicroxml 解压进 `openwrt/package/` 后 `make menuconfig` 选 Utilities → easycwmpd。）

## 变体与关联

- ACS 侧自身漏洞（如 GenieACS 命令注入）见 [[iot-genieacs-cve-2021-46704-ping-host-command-injection]]。
- 固件解包/逆向方法见 code-analysis/reverse/firmware 下相关卡片（binwalk、文件系统提取）。
- 变体：不重刷固件，只在局域网 DNS/DHCP 层面把固件的 ACS 域名劫持到自建 ACS（rogue ACS），可直接向原厂设备下发配置——需要能影响固件的域名解析。

## 检测与防御

- 检测：ACS 侧对 CPE 串号/凭证做白名单和审计（新串号首次 Inform 告警）；网络侧监控设备向非预期 ACS 域名的连接；固件中禁止出现明文 ACS 配置/默认凭证。
- 防御：TR-069 走 HTTPS 并强制 CPE 校验 ACS 证书、ACS 对 CPE 做双向认证（Digest + 串号白名单）；关闭不必要的 TR-069 管理面；设备侧限制修改串号/ACS URL。
