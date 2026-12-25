---
id: iot-vehicle-wifi-tbox-ssh-lateral
title: 车机 Wi-Fi 与 TBOX 管理网未隔离：ping/traceroute 定位 TBOX 内网 IP，非标端口 SSH 直达 root
type: scenario
domain: iot
path: iot/vehicle
technique: vehicle-wifi-tbox-ssh-lateral
tags:
- iot
- vehicle
- tbox
- network-segmentation
- ssh
- lateral-movement
- default-credential
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1135
  verified_at: '2026-12-13T08:39:18+08:00'
  notes: 已对照原文与全部15张幻灯片核对：img09确认ping 172.16.21.1后ssh root@172.16.21.1 -p 22323成功且id为uid=0(root)，幻灯片明确归因于网段隔离不严；口令具体来源原文未展开，卡中已按固件/默认口令等渠道表述
url: /docs/iot/vehicle/iot-vehicle-wifi-tbox-ssh-lateral/
draft: false
kb_aliases:
- Wi-Fi 访问 TBOX
- TBOX SSH 22323
- 车机网段隔离
- traceroute 找 TBOX IP
- 172.16.21.1
- 车联网横向
---

## 一句话结论

当车机 IVI 的 Wi-Fi 网络与 TBOX 管理网络之间没有严格隔离时，接入车机 Wi-Fi 的攻击者可以用 ping/traceroute 发现 TBOX 的内网地址（如 172.16.21.1），并直连其非标端口 SSH（如 22323）；配合从固件、默认口令或其他渠道获得的 root 凭据，即可登录 TBOX 获得车联网网关的控制权。

## 原理

- **TBOX 是车云网关**：TBOX 负责 4G/5G 与车云通信、远程控制、OTA 等，通常位于车内独立管理网段（案例为 172.16.x），与 IVI 娱乐系统、诊断网络之间应做防火墙/路由隔离。
- **隔离缺失导致横向可达**：若 IVI 的 Wi-Fi 网络与 TBOX 管理网共用路由或被放行，Wi-Fi 客户端即可直接访问 TBOX 的 SSH 端口；TBOX 上常为便于运维开放 SSH（常见 22，也常见 22323 等非标端口）。
- **发现方式**：从已接入 Wi-Fi 的主机/车机 shell 对网关与相邻网段做 ping 扫描、traceroute，观察 172.16.x 等内网地址的响应；再对候选 IP 做端口探测，识别 SSH banner。
- **口令来源**：TBOX 的 root 口令常来自固件中的硬编码/默认值、供应商运维手册或弱口令；一旦口令有效且允许 root 直接登录，即获得网关的完整控制权（可读车辆配置、证书、远程控制接口与密钥）。
- **危害**：控制 TBOX 可影响远程车控、OTA 与车云身份，进一步可能触达车厂云端（在授权范围内验证时应止步于网关）。

## 触发条件

- 攻击者已接入车辆 Wi-Fi（IVI 热点/车内网络）或在车机侧获得 shell。
- 车内网络未对 IVI 与 TBOX 管理网做隔离，TBOX 的 SSH 端口从 Wi-Fi 侧可达。
- 已获得或可猜解 TBOX 的 root 凭据（固件硬编码、默认口令、弱口令）。
- TBOX 允许密码登录/root 登录，未限制来源 IP。

## 利用步骤

1. 接入车机 Wi-Fi，确认本机网段与网关（如 `ip route`），对网关及相邻网段做存活探测：`ping 172.16.21.1`、`traceroute 172.16.21.1`。
2. 对发现的候选内网 IP 做端口探测（22、22323、2222 等），识别 SSH 服务与 banner。
3. 用已获得的 root 凭据连接：`ssh root@172.16.21.1 -p 22323`；成功后 `id` 确认 `uid=0(root)`。
4. 在 TBOX 上做只读信息收集：网络配置、车云证书与密钥、远程控制服务、日志与 OTA 配置；评估是否可作为进入车云/其他 ECU 的跳板。
5. 授权测试时止步于此并恢复现场，不修改 TBOX 配置或下发车控指令。

## PoC

```bash
# 1) 从 Wi-Fi 侧探测 TBOX 内网地址
ping -c 4 172.16.21.1
traceroute 172.16.21.1

# 2) 识别 SSH 端口（案例为非标 22323）
nc -nv 172.16.21.1 22323

# 3) 用获取的 root 凭据登录（口令来自固件/默认/弱口令，按授权范围验证）
ssh root@172.16.21.1 -p 22323
id      # uid=0(root) gid=0(root) ...
ip addr # 查看 TBOX 所在网段与接口
```

## 变体与关联

- 变体：TBOX SSH 只对内网开放时，先攻下 IVI 或利用其路由/NAT 做端口转发。
- 变体：SSH 换成 Telnet、ADB over TCP 或厂商调试服务；口令来自固件 unpack 后的配置/脚本。
- 关联：车机固件解包获取文件系统与凭据、车机 Wi-Fi 仿冒入口、OTA 日志泄露固件包；与通用内网横向卡组合。
- 边界：网络隔离严格、TBOX 仅允许密钥/证书登录、口令已轮换或来源 IP 白名单生效时，本路线不成立。

## 检测与防御

- 网络侧：将 IVI Wi-Fi、诊断网与 TBOX 管理网分段隔离，默认拒绝 IVI 到 TBOX 管理端口的访问，仅放行必要车云回连。
- 主机侧：关闭 TBOX 不必要的 SSH/Telnet，禁止 root 密码登录，改用密钥与跳板机；定期轮换凭据。
- 检测：IVI 网段出现对 TBOX 22/22323 等端口的扫描与登录尝试；TBOX 出现异常来源 IP 的 root 登录；车内流量中出现 SSH 协议特征。
