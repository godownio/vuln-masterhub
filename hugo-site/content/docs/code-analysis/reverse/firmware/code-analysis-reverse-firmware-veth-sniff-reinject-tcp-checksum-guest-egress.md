---
id: code-analysis-reverse-firmware-veth-sniff-reinject-tcp-checksum-guest-egress
title: veth 嗅探重算并注回 TCP 校验和：两层 QEMU 仿真 guest 出向包在 tap 上被重写 IP/L4 checksum 后经 veth 对端进桥，解决 ping 通但 TCP 不完整
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: veth-sniff-reinject-tcp-checksum-guest-egress
tags:
- firmware
- emulation
- qemu
- veth
- tap
- bridge
- checksum
- tcp
- tcpdump
- packet-injection
- router
- reverse
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1548
  verified_at: '2026-12-25T19:25:59+08:00'
  notes: 已对照原文及 fix_tx 日志截图核对；拓扑、FIX_IN/FIX_OUT、FIX TCP 日志与结论一致；厂商/系统名已匿名化。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-veth-sniff-reinject-tcp-checksum-guest-egress/
draft: false
kb_aliases:
- fix_tx.py 校验和修正
- ping 通 TCP 不完整 仿真
- veth 对端注回 guest 出向包
- QEMU tap 嗅探 重算校验和
- FIX_IN qemu4325b-lan FIX_OUT pkopeer4325b
- 嵌套 TCG 仿真 TCP 校验和
---

## 一句话结论

两层 QEMU 仿真下路由器系统的 guest 出向包会出现「ICMP ping 看起来正常、TCP 却始终不完整」的情况，单看 IP 和路由会误判为 Web 服务问题；`fix_tx.py` 在 tap `qemu4325b-lan` 上嗅探 guest 出方向流量，重新计算 IP/L4 校验和，再通过 veth 对端 `pkopeer4325b` 注入回 `br-lan4325b` 桥（其 peer `pkoport4325b` 在桥内），日志逐条打印 `FIX TCP <sport>→80 <len>B`，加上这一步后 Web 的 TCP 会话才可用。

## 原理

- **现象与误判**：原文在两层仿真中遇到 ping 看起来正常、TCP 却始终不完整；只检查 IP/路由/服务会误以为是 Web 服务的问题，实际上是 guest 出向 TCP 帧的校验和问题（原文未展开是 virtio-net offload、嵌套 TCG 还是固件实现所致，属于经验修复）。
- **为什么要在宿主侧重算**：在 guest 外部把被捕获的 guest 出向帧的 IP 头校验和与 TCP/UDP（L4）校验和按实际内容重算，再以修正后的帧送回桥，主机侧/对端收到的是校验和正确的副本；原卡说明这一步「不能省」。
- **拓扑如何配合注入**：
  - `br-lan4325b`（第一层 `192.168.1.3/24`）上挂着 guest LAN 的 tap `qemu4325b-lan`（QEMU `-netdev tap,ifname=qemu4325b-lan`）；
  - `pkoport4325b` 作为 slave 加入同一座桥，`pkopeer4325b` 是它的 veth peer 且处于 up、不在桥内——从 `pkopeer4325b` 注入的帧经 veth 到 `pkoport4325b` 后进入桥，从而能被转发到 guest 方向；
  - `sysctl -qw net.ipv4.conf.all.rp_filter=0` 关闭反向路径过滤，避免注入帧因源地址/入接口不一致被丢。
- **脚本接口与证据**：环境变量 `FIX_IN=qemu4325b-lan`、`FIX_OUT=pkopeer4325b`；启动日志 `fix_tx: sniffing qemu4325b-lan, injecting via pkopeer4325b`；随后逐条 `FIX TCP 59872→80 74B`、`FIX TCP 59872→80 54B`、`FIX TCP 59872→80 141B`……以及 `FIX TCP 46238→80 74B`，说明它在处理真实 TCP 流而不是 ICMP。
- **与运行时补丁的先后**：先启动第二层 QEMU、等控制台稳定并执行 `patch4325b.py`（gdbstub 写 flags/local_ip），再启动 `fix_tx.py`；之后再验收 `http://192.168.1.1/weblogin.htm`。

## 触发条件

- 已按两层 QEMU 方案运行第二层，第一层内有 `br-lan4325b`、tap `qemu4325b-lan`（及 wan/ctrl tap）以及 veth `pkopeer4325b`/`pkoport4325b`（`pkoport4325b` 入桥、两端 up），`net.ipv4.conf.all.rp_filter=0`。
- 现象为 guest 的 ping/ICMP 可达但 TCP 连接不完整、HTTP 轮询一直非 200；第二层控制台初始化稳定且已完成 gdbstub 运行时补丁。
- 有 `python3` 可运行 `fix_tx.py`（原文未给出脚本源码与依赖，只说明其嗅探/重算/注入功能及日志）。
- 只在本地隔离的桥/虚机网络中使用。

## 利用步骤

1. 建桥与 veth：`ip link add br-lan4325b type bridge`；`ip addr add 192.168.1.3/24 dev br-lan4325b`；`ip link set br-lan4325b up`；`ip tuntap add dev qemu4325b-lan mode tap` 并 up、`ip link set qemu4325b-lan master br-lan4325b`；`ip link add pkopeer4325b type veth peer name pkoport4325b`；`ip link set pkoport4325b master br-lan4325b`；`ip link set pkopeer4325b up`、`ip link set pkoport4325b up`；`sysctl -qw net.ipv4.conf.all.rp_filter=0`。
2. `ip -br link | grep 4325b` 确认 tap 与 veth 状态（`qemu4325b-lan`、`pkopeer4325b`、`pkoport4325b` 等）。
3. 第二层 QEMU 启动并稳定，执行 `patch4325b.py`（见 gdbstub 补丁卡）。
4. 启动修正脚本：`nohup env FIX_IN=qemu4325b-lan FIX_OUT=pkopeer4325b python3 -u /opt/router4325b/fix_tx.py >>/var/log/router4325b/fix_tx.log 2>&1 & echo $! > /run/router4325b-fix_tx.pid`。
5. `cat /var/log/router4325b/fix_tx.log`：确认 `fix_tx: sniffing qemu4325b-lan, injecting via pkopeer4325b`，并看到 `FIX TCP 59872→80 74B` 等真实 TCP 流行。
6. 轮询 `curl -m5 -s -o /dev/null -w '%{http_code}' http://192.168.1.1/weblogin.htm` 直到 200；仍不通按「进程 → 控制台/补丁日志 → fix_tx 与网卡 → HTTP」顺序查。
7. 重跑前清理：`pkill -f "python3 -u .../fix_tx.py"`，并连同 QEMU/recvCmd/routerivshmem 与 `br-lan4325b`/tap/veth/`/dev/shm/ivshmem` 一起清掉再起。

## PoC

```bash
# 拓扑（第一层 VM 内）
ip link add br-lan4325b type bridge
ip addr add 192.168.1.3/24 dev br-lan4325b
ip link set br-lan4325b up
ip tuntap add dev qemu4325b-lan mode tap
ip link set qemu4325b-lan up
ip link set qemu4325b-lan master br-lan4325b
ip link add pkopeer4325b type veth peer name pkoport4325b
ip link set pkoport4325b master br-lan4325b
ip link set pkopeer4325b up
ip link set pkoport4325b up
sysctl -qw net.ipv4.conf.all.rp_filter=0
ip -br link | grep 4325b

# 启动校验和修正
nohup env FIX_IN=qemu4325b-lan FIX_OUT=pkopeer4325b \
  python3 -u /opt/router4325b/fix_tx.py >>/var/log/router4325b/fix_tx.log 2>&1 &
echo $! > /run/router4325b-fix_tx.pid
tail -f /var/log/router4325b/fix_tx.log
# fix_tx: sniffing qemu4325b-lan, injecting via pkopeer4325b
# FIX TCP 59872→80 74B
# FIX TCP 59872→80 54B
# FIX TCP 59872→80 141B
```

原文未给出 `fix_tx.py` 源码，PoC 只包含网络拓扑命令与脚本调用；嗅探/重算/注入需按原文描述实现。

## 变体与关联

- **关联**：[[code-analysis-reverse-firmware-two-layer-qemu-vendor-qemu-system-aarch64-emulation]]（桥/tap/veth 拓扑与第二层 QEMU）、[[code-analysis-reverse-firmware-qemu-gdbstub-runtime-patch-globals-port-table]]（前置的 gdbstub 运行时补丁）、[[code-analysis-reverse-firmware-qemu-system-mips-tap-chroot-soreuseport-patch-dhcp6c]]（同样在仿真侧绕过 guest 网络协议栈问题，但那里是改 socket 分支）。
- **变体**：先试更干净的替代——在 guest 内执行 `ethtool -K <if> tx off` 关校验和 offload、换网卡型号（如 e1000 代替 virtio-net-pci）、换 QEMU 版本或关闭校验和 offload；`fix_tx` 的 veth 嗅探-注回是原环境验证可用的兜底。注入端也可换成另一 tap/macvtap 或 AF_PACKET 原始套接字。
- **边界**：原文未解释坏校验和的根因（仅现象 + 修复），未公开 `fix_tx.py` 内部实现（候选是 AF_PACKET 嗅探 + 重算 + 原始套接字发送）；脚本会向桥注入帧，只能用于隔离网络；不是攻击手法，而是仿真环境的数据面修复。

## 检测与防御

- **研究侧**：桥、veth、tap 只接隔离实验环境；保留 `fix_tx.log` 与 pid 文件；重跑前全部清理，避免残留注入干扰后续实验。
- **防御/运维视角**：无直接对应的攻击面；检测重点是实验宿主机出现异常 veth 对与向桥内注入修正帧的进程。
- **检测信号**：第一层存在 `pkopeer4325b`/`pkoport4325b` veth、`qemu4325b-lan` tap 与 `br-lan4325b` 桥；`/proc/sys/net/ipv4/conf/all/rp_filter=0`；`fix_tx.py` 进程与 `/var/log/router4325b/fix_tx.log` 中 `FIX TCP` 行；宿主抓包可见同一连接配对出现的重复 TCP 帧（一份由 tap 捕获、一份由 veth 注入）。
