---
id: defense-incident-response-k8s-coredns-log-nsenter-tcpdump-malicious-dns-pod
title: k8s DNS 应急响应：开启 CoreDNS log 或 nsenter 进入 CoreDNS 网络命名空间 tcpdump 53 端口，按源 IP 定位发起恶意域名查询的 Pod
type: scenario
domain: cloud
path: cloud/k8s
technique: k8s-dns-malicious-domain-pod-attribution
tags:
- incident-response
- kubernetes
- coredns
- dns
- nsenter
- tcpdump
- pod-attribution
- forensics
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1061
  verified_at: '2026-12-11T04:44:39+08:00'
  notes: 已对照原文与全部18张图核对：minikube v1.32.0建集群(图07)、web-service三副本与NodePort 32702(图08-10)、告警场景示意告警主机实为CoreDNS非真正发起者(图11)、默认无log的CoreDNS启动日志(图12)、edit configmap加log(图13)、pod内curl eval.venom.com(图14)、CoreDNS日志client 10.244.0.50查询eval.venom.com.* NXDOMAIN(图15)、kubectl get pods -A -o wide按IP反查web-service Pod(图16)、节点ps取PID 646919并nsenter -t 646919 -n bash后ifconfig得10.244.0.52(图17)、tcpdump -i any port 53抓到10.244.0.50.57783>10.244.0.52.domain查询响应(图18)，均与卡片一致。卡片id用defense-incident-response前缀但path为cloud/k8s、domain=cloud与path首段一致，符合要求。dedup首选仅本卡自身，其余为不同k8s场景卡related；dup-scan未涉及。原文未涉受影响版本，affected_versions未设置正确；卡片无来源/作者/URL泄漏字段。
url: /docs/cloud/k8s/defense-incident-response-k8s-coredns-log-nsenter-tcpdump-malicious-dns-pod/
draft: false
kb_aliases:
- k8s DNS 应急响应
- CoreDNS 日志定位恶意域名
- nsenter tcpdump DNS 溯源
- Pod IP 反查 Pod
- 恶意域名解析来源 Pod 定位
- eval.venom.com 溯源
---

## 一句话结论

k8s 中所有 Pod 的外部 DNS 查询都经 CoreDNS 转发，主机安全告警显示“某主机解析恶意域名”时，真正的发起者往往只是告警主机上的 CoreDNS 代理、而非恶意进程本身；开启 CoreDNS 的 `log` 插件后从日志按恶意域名拿到 client Pod IP，再用 `kubectl get pods -o wide` 按 IP 反查 Pod；若不便修改 CoreDNS（性能/重载顾虑），在节点上用 `nsenter -t <CoreDNS PID> -n bash` 进入其 Network Namespace，`tcpdump -i any port 53` 抓真实查询，同样按源 IP 定位发起查询的 Pod。

## 原理

- **解析链**：Pod 的 `/etc/resolv.conf` 指向 kube-dns Service，查询进入 CoreDNS（Deployment 形式运行）后，内部域名由 kubernetes 插件解析，外部域名经 `forward . /etc/resolv.conf` 转发到集群外 DNS。因此 CoreDNS 是集群所有 Pod 外部域名解析的唯一出口，主机侧看到的“解析恶意域名”流量来自 CoreDNS 的 Pod/节点，告警源主机不等于恶意进程所在主机；真正发起者的 IP 是 Pod IP，只在 CoreDNS 的查询日志或抓包里可见。
- **方案 A（CoreDNS 日志）**：CoreDNS 默认 Corefile 不含 `log` 插件，`kubectl logs` 只有启动/ reload 信息。`kubectl edit configmap coredns -n kube-system`，在 `.:53 {` server 块内加一行 `log` 并保存，CoreDNS 自动重载配置；之后每条查询输出 `clientIP:port - qname qtype rcode`（示例中 client 为 `10.244.0.50`，qname 带 search 后缀如 `eval.venom.com.default.svc.cluster.local`）。按域名关键字 grep 得到 client IP，再 `kubectl get pods -A -o wide | grep <IP>` 反查 Pod 与节点。
- **方案 B（nsenter + tcpdump）**：业务量大的集群开 `log` 有性能开销，且修改 ConfigMap 会触发 CoreDNS 重载、短暂影响解析；容器基础镜像（Alpine 等）又常缺少 tcpdump/ping 等工具。此时在 Pod 所在节点上找到 CoreDNS 进程 PID（`ps -aux | grep coredns`，或 crictl/docker inspect 容器内 PID），`nsenter -t <PID> -n bash` 进入其 Network Namespace（nsenter 只切换命名空间，tcpdump 用的是宿主机上的工具，不受容器镜像影响），`tcpdump -i any port 53 -vvv` 抓包；在可疑业务触发查询的瞬间即可看到 `源 Pod IP > CoreDNS IP:53` 的 DNS 请求与响应，按源 IP 反查 Pod。
- **为什么必须看 CoreDNS 侧**：主机 agent 只能看到节点上 CoreDNS/CNI 的出站，Pod 之间的 DNS 流量在容器网络内转发；只有从 CoreDNS 视角（日志的 client 字段或在其 netns 内抓包）才能把查询归因到具体 Pod。
- **注意点**：CoreDNS 多副本时查询分散，需逐个副本查日志或抓包；Pod IP 随调度/重建变化，定位后立即取证并记录；qname 常带 `.<namespace>.svc.cluster.local` 等 search 后缀，匹配时用关键字而非全等；方案 B 需要节点 root，且要在查询发生时抓包（可先抓包再触发/等待）。

## 触发条件

- k8s 集群（含 minikube 等单节点或生产多节点），能访问 API/kubectl 与目标节点。
- 主机安全产品告警“解析/访问恶意域名”，来源主机承担集群 DNS（CoreDNS）或节点本身，需要定位集群内真正发起者。
- 方案 A：有 `kube-system` ConfigMap 编辑权限，且能容忍 CoreDNS 重载的短暂影响。
- 方案 B：能登录 Pod 所在节点执行 nsenter/tcpdump（root），并能在抓包期间触发或等待可疑 DNS 查询发生。

## 利用步骤

1. 摸清 DNS 架构：`kubectl -n kube-system get cm coredns -o yaml` 查看 Corefile 是否已有 `log`、forward 目标；`kubectl -n kube-system get pods -o wide` 记录 CoreDNS 副本与所在节点。
2. 方案 A：`kubectl edit configmap coredns -n kube-system` 在 `.:53 {` 块添加 `log` 保存；确认 CoreDNS 重载后，在可疑 Pod/业务入口触发对恶意域名的访问（如容器内 `curl eval.venom.com`）；`kubectl -n kube-system logs <coredns-pod>` grep 恶意域名，记录 client IP；`kubectl get pods -A -o wide | grep <client-ip>` 定位 Pod 名称与节点。
3. 方案 B：在 Pod 所在节点 `ps -aux | grep coredns`（或 `crictl ps`/`docker inspect`）取得 CoreDNS PID；`nsenter -t <PID> -n bash`；`tcpdump -i any port 53 -vvv | tee /tmp/dns.log`；触发查询后从抓包中找到 `源 IP > CoreDNS:53` 的 qname 与源 IP；回到集群 `kubectl get pods -A -o wide | grep <源IP>` 定位 Pod。
4. 处置：隔离/驱逐该 Pod 并保留镜像与进程证据，检查其启动命令、环境变量、持久化与外连；封禁恶意域名/IP；排查同节点其他 Pod 是否被横向；保存 CoreDNS 日志/tcpdump 作为时间线证据。

## PoC

```bash
# 方案 A：开启 CoreDNS 查询日志并反查 Pod
kubectl -n kube-system get cm coredns -o yaml
kubectl -n kube-system edit configmap coredns   # 在 .:53 {} 内加: log
kubectl -n kube-system logs <coredns-pod> | grep 'eval.venom.com'
# 日志示例: 10.244.0.50:43327 - 8680 "A IN eval.venom.com... udp 58 false 512" NXDOMAIN ...
kubectl get pods -A -o wide | grep 10.244.0.50

# 方案 B：不进容器、在节点上进入 CoreDNS 的 Network Namespace 抓 53
ps -aux | grep coredns            # 取得 /coredns 进程 PID
nsenter -t <PID> -n bash
tcpdump -i any port 53 -vvv | tee /tmp/dns.log
# 抓包示例: 10.244.0.50.57783 > 10.244.0.52.domain: A? eval.venom.com.default.svc.cluster.local
```

## 变体与关联

- 同类“DNS 日志溯源恶意域名”思路：[[defense-incident-response-linux-ssh-bruteforce-sshd-backdoor-mining-kinsing]]（dnsmasq 日志溯源矿池域名），区别是本卡把查询归因到容器网络中的具体 Pod。
- 容器环境入侵排查：[[defense-incident-response-docker-tomcat-mining-triage]]（Docker 容器内 Tomcat 挖矿溯源）。
- 变体：云厂商 VPC DNS 查询日志、CoreDNS 接入 Prometheus 指标（按 client 维度监控）、eBPF/Falco 按进程-域名关联；方案 B 也可换 `crictl exec` 进容器 netns 或 `kubectl debug` 临时容器。
- 边界：CoreDNS 日志未开启且无法登录节点时只能依赖既有 pcap/网络设备日志；Pod 重建导致 IP 复用会让反查指向新 Pod，需要结合时间窗与 UID；TLS/DoH 场景 CoreDNS 只看到明文域名，加密 DNS 需其他手段。

## 检测与防御

- 预防：为 CoreDNS 配置 `log`/Prometheus 指标并接入集中日志（按 client IP 维度监控）；用 NetworkPolicy 限制 Pod 出站 DNS 仅允许 kube-dns；部署 DNS 防火墙/域名白名单与恶意域名情报匹配；对容器镜像保持最小化但保留 node 侧抓包能力。
- 检测：CoreDNS 日志出现异常 client 查询恶意/新注册域名；Pod 出站 53 流量突增或高频 NXDOMAIN；容器内进程发起与业务无关的域名解析。
- 响应：按本卡两法定位 Pod 后立即隔离并取证（镜像、进程、启动参数、挂载、日志），封禁域名/IP，排查同节点与同镜像的其他工作负载，必要时重建节点。
