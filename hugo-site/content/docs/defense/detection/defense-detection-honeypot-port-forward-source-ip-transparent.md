---
id: defense-detection-honeypot-port-forward-source-ip-transparent
title: 蜜罐轻量部署的端口转发与攻击者源 IP 透传：rinetd/haproxy/nginx/iptables/GRE 五方案对比与 TPROXY 回程路由
type: scenario
domain: defense
path: defense/detection
technique: honeypot-port-forward-source-ip-transparent
tags:
- defense
- detection
- honeypot
- port-forward
- source-ip
- transparent-proxy
- tproxy
- haproxy
- nginx
- iptables
- gre
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V945
  verified_at: '2026-11-18T02:56:45+08:00'
  notes: 已对照原文与全部8张图核对：拓扑(图01)、haproxy 默认转发源IP为40.147(图02)、USE_LINUX_TPROXY=1+source 0.0.0.0 usesrc clientip+蜜罐网段路由后源IP为原始客户端192.168.45.193/36(图03/08)、nginx stream tcp9999+udp10000(图04)与nmap验证(图05)、iptables DNAT/SNAT规则(图06)及默认转发源IP为40.147(图07)、GRE隧道回程策略路由均与原文一致。评估：该卡为带具体配置参数与实测结果(非空泛部署调研)的五方案对比防御工程参考卡，defense/detection 路径与蜜罐类既有卡相符，判重成立，保留。测试环境为作者Linux虚机，软件版本(haproxy 2.1.5/nginx 1.10.3)非受影响区间，未设 affected_versions。未复现文中配置。
url: /docs/defense/detection/defense-detection-honeypot-port-forward-source-ip-transparent/
draft: false
kb_aliases:
- 蜜罐端口流量转发
- 源 IP 透传
- TPROXY 透明代理
- haproxy usesrc clientip
- nginx proxy_bind transparent
- iptables DNAT 透传
- GRE 隧道透传
---

## 一句话结论

多节点蜜罐想"边缘机器只监听端口并转发、蜜罐集中记录，同时拿到攻击者原始 IP"，普通端口转发（rinetd、默认 haproxy/nginx、iptables DNAT+SNAT）都会让蜜罐看到的是转发节点 IP；只有做透明代理/策略路由——haproxy 以 USE_LINUX_TPROXY=1 编译并配 `source 0.0.0.0 usesrc clientip`、nginx stream 用 `proxy_bind $remote_addr transparent`、或 iptables + GRE 隧道——并同步解决"蜜罐应答包必须回到转发节点"的回程路由，源 IP 才会原样到达蜜罐（各方案均有实测对比）。

## 原理

- **普通转发的源 IP 必然变成本机**：rinetd、haproxy/nginx 默认模式、iptables `DNAT + SNAT` 本质是代理或地址转换，建立到蜜罐的连接来自转发节点，蜜罐日志记录的源 IP 是转发节点而非攻击者。
- **透传（transparent / TPROXY）的核心**：转发节点把客户端的原始源地址保留到与蜜罐的连接上（不 SNAT）；但蜜罐的应答包原地址是攻击者，若按蜜罐默认路由直接回公网，客户端会收到来自蜜罐 IP 的包而拒绝连接（TCP 握手不对称）。因此必须把回程流量引回转发节点：或改蜜罐默认路由/网段路由指向转发节点，或在转发节点用策略路由把"本地代理产生的、发往蜜罐的包"标记并走 lo（`iptables mangle DIVERT + MARK`、`ip rule fwmark 1 lookup 100`、`ip route add local 0.0.0.0/0 dev lo table 100`）让内核透明代理接管回包。
- **haproxy 方案**：编译加 `USE_LINUX_TPROXY=1`；配置 `defaults` 中 `source 0.0.0.0 usesrc clientip`；蜜罐侧 `route add -net <网段> gw <proxy>`；proxy 侧配 DIVERT/mangle + 策略路由。实测蜜罐看到的源 IP 为原始客户端。限制：不支持 UDP，且必须改蜜罐机路由。
- **nginx stream 方案**：`listen 9999; proxy_bind $remote_addr transparent; proxy_pass upstream;`（旧版 nginx 报 `invalid number of arguments in proxy_bind` 需升级）；边缘 A 机默认网关指向蜜罐机；蜜罐机配 `ip rule`/`ip route local ... table 100` 与 mangle MARK 回包。支持 TCP 与 UDP stream 转发，同样要改路由。
- **纯 iptables 方案**：`DNAT` 到蜜罐 + `POSTROUTING SNAT` 成自身即可转发（源 IP 丢失）；若要透传需保持源地址并调整蜜罐默认路由，否则回包不对称。
- **iptables + GRE 隧道方案**：A/B 两端各建 gre 接口，A 上 `DNAT` 端口到隧道对端，蜜罐机只把"来自自身地址的答复包"经隧道回 A（`ip route add default via A dev gre-x table 1111` + `ip rule add pref 1000 from <蜜罐IP> lookup 1111`），对蜜罐默认网络影响最小，实测源 IP 透传成功，是最可扩展的方案。
- **落地边界**：文章作者尝试把该架构用于 T-Pot/HFish 等 docker 化蜜罐未成功——容器各自独立网络，透明转发与路由改造复杂；即方案在主机/虚机层面验证可行，容器化蜜罐仍需额外网络设计。

## 触发条件

- 有多节点（A/B/C）蜜罐部署需求，希望在边缘节点只监听端口转发、蜜罐集中部署。
- 边缘节点与蜜罐机均为 Linux（可改内核参数、iptables、路由）；有 root 权限。
- haproxy 需自行编译开启 TPROXY 支持；nginx 版本需支持 `proxy_bind ... transparent`。
- 需要蜜罐记录真实攻击者 IP 用于溯源；网络路径允许修改蜜罐默认路由/策略路由。

## 利用步骤

1. 先验证基线：rinetd（或默认 haproxy/nginx/iptables DNAT+SNAT）转发后，在蜜罐机监听端口查看对端地址——应为转发节点 IP（间接验证"未透传"）。
2. haproxy 透传：重编译 `make -j $(nproc) PREFIX=/home/ha/haproxy TARGET=linux-glibc USE_LINUX_TPROXY=1 USE_NS=`；`defaults` 加 `mode tcp` 与 `source 0.0.0.0 usesrc clientip`；蜜罐机 `route add -net 192.168.0.0/16 gw <proxy-ip>`；proxy 机部署 DIVERT/mangle 与策略路由后复测源 IP。
3. nginx 透传：`stream { upstream m { server <蜜罐>:port; } server { listen 9999; proxy_bind $remote_addr transparent; proxy_pass m; } }`；边缘默认网关指向蜜罐机、蜜罐机配 `ip rule`/`ip route local 0.0.0.0/0 dev lo table 100` 与 mangle MARK 回包规则。
4. iptables + GRE：两端 `ip link add gre-y type gre local <A> remote <B>` 并配地址；A 上 `DNAT --to-destination <隧道对端>:port`；蜜罐机仅把答复包引回隧道（table 1111 + ip rule from），复测 tcpdump/蜜罐日志中的源 IP。
5. 用 tcpdump 在蜜罐机抓包、查看蜜罐访问日志的源 IP 是否等于测试客户端 IP，对比透传前后结果。

## PoC

```conf
# haproxy（透传关键行）
defaults
  mode tcp
  source 0.0.0.0 usesrc clientip
frontend name-in
  bind *:10000
  default_backend name-out
backend name-out
  server server1 <honeypot-ip> maxconn 20480
```

```bash
# proxy 机透明回程
iptables -t mangle -N DIVERT
iptables -t mangle -A PREROUTING -p tcp -m socket -j DIVERT
iptables -t mangle -A DIVERT -j MARK --set-mark 1
iptables -t mangle -A DIVERT -j ACCEPT
ip rule add fwmark 1 lookup 100
ip route add local 0.0.0.0/0 dev lo table 100

# nginx stream 透传关键
#   listen 9999; proxy_bind $remote_addr transparent; proxy_pass upstream;

# GRE 透传（蜜罐侧仅答复包走隧道）
ip link add gre-x type gre local <honeypot-ip> remote <proxy-ip> ttl 64
ip link set gre-x up
ip addr add <honeypot-ip>/24 dev gre-x
ip route add default via <proxy-ip> dev gre-x table 1111
ip rule add pref 1000 from <honeypot-ip> lookup 1111
```

## 变体与关联

- 关联：[[defense-detection-honeypot-salience-traffic-diversion]]——公网蜜罐的甜度与引流运营；本卡解决多节点部署的流量回传与源 IP 保真，两者是蜜罐体系的不同环节。
- 关联：[[defense-detection-honeytoken-breadcrumb-deception-deployment]]——内网蜜币面包屑部署，侧重诱饵放置。
- 变体：Windows 边缘节点可用 netsh portproxy（同样丢失源 IP）或第三方代理；容器化蜜罐（T-Pot/HFish）需 CNI/宿主网络层额外设计，作者未打通。
- 限制：haproxy 不支持 UDP；nginx/haproxy 透明模式需改蜜罐机路由；iptables 纯 DNAT 方案不调整路由则回包不对称；所有方案要求转发节点与蜜罐网络路径可控。

## 检测与防御

- 该卡本身是防御侧（检测基础设施）建设方法：部署后用蜜罐日志/tcpdump 验证源 IP 是否为真实攻击者，避免溯源数据失真。
- 运维侧：透明转发涉及修改蜜罐默认路由与 ip rule，需评估对蜜罐机其它服务的影响（多网卡/多路由环境易互相干扰），变更前备份路由与 iptables 规则。
- 安全边界：蜜罐不得承载真实业务凭据与数据；转发规则只放行蜜罐端口，避免边缘节点变成开放代理。
- 对抗视角：攻击者可通过 traceroute/延迟、蜜罐指纹识别转发架构；多节点转发机需隐藏代理特征（结合蜜罐甜度卡）。
