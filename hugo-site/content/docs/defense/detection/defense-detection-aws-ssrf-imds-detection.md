---
id: defense-detection-aws-ssrf-imds-detection
title: AWS 上检测 SSRF 访问 EC2 IMDS：GuardDuty 与流量镜像的盲区、主机层 iptables/auditd 与 Zeek/Suricata 规则
type: scenario
domain: defense
path: defense/detection
technique: detect-ssrf-ec2-imds
tags:
- defense
- detection
- aws
- ec2
- imds
- ssrf
- zeek
- suricata
- iptables
- auditd
- guardduty
- traffic-mirroring
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1221
  verified_at: '2026-12-14T06:00:33+08:00'
  notes: 已对照原文全文及12张图片核对；Zeek与Suricata规则、iptables与auditd命令及saddr编码均与原文一致；去重结论成立
url: /docs/defense/detection/defense-detection-aws-ssrf-imds-detection/
draft: false
kb_aliases:
- AWS SSRF 检测
- EC2 IMDS 检测规则
- VPC Traffic Mirroring SSRF
- Zeek SSRF 签名
- Suricata EC2 IMS 规则
- auditd connect 元数据
- GuardDuty 元数据盲区
---

## 一句话结论

SSRF 打 EC2 元数据（`169.254.169.254`）时，GuardDuty 因数据源不含 payload 且链路本地流量不进 VPC Flow Logs/DNS 日志而看不到攻击本身（只在凭证被实例外部使用后才报 `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration`），VPC Traffic Mirroring 也抓不到本机到 IMS 的链路本地请求；能在凭证被盗用前发现 SSRF 的只有主机层 iptables/auditd，以及能解封装 VXLAN 的 Zeek/Suricata 对镜像出的外部请求/响应做 payload 匹配。

## 原理

- **GuardDuty 盲区**：GuardDuty 的分析源只有 VPC Flow Logs、CloudTrail 事件日志和 DNS 日志三类元数据，不含 payload 内容。SSRF 打 `169.254.169.254` 是实例内部链路本地通信，不出现在 VPC Flow Logs 中，也不产生 DNS 解析，因此"枚举角色名"和"读取凭证"两个请求都不会被它发现。实验中被盗凭证在实例外部调用 `s3:ListBuckets` 约 6 分钟后，GuardDuty 才报 `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration`（HIGH），即只检测到 SSRF 之后的凭证滥用；若攻击者就在同一实例内用凭证调 API（如经命令注入），IP 与正常调用一致，则可能完全没有告警。
- **VPC Traffic Mirroring 的边界**：流量镜像是把挂载在 source ENI 上的出入流量复制到 target ENI，只提供原始流量、不做分析，且被镜像流量包在 VXLAN 头里。本机发往 `169.254.169.254` 的链路本地请求不经过 ENI，镜像里看不到；但攻击者发来的外部 HTTP 请求（URL 参数里带着 `http://169.254.169.254/latest/meta-data/iam/...`）和应用回显的响应（含 `"SecretAccessKey"` 的 JSON）会经过 ENI，因此 IDS 的实际检测点是这两段外部流量，而不是 IMS 连接本身。
- **为什么需要解 VXLAN**：Snort 2.9.14.1 不能解封装 VXLAN，流预处理器用不上；Zeek 3.0+ 与 Suricata 4.1.5+ 支持 VXLAN 解封装后可把镜像流量还原成 TCP 流做签名匹配。
- **主机层 iptables**：iptables 可按目标地址、端口和包创建者 UID/GID/PID 匹配。若不同服务进程用不同 UID（principal segregation），对"本不该访问 IMS 的进程 UID"到 `169.254.169.254:80` 的连接记 LOG 或 REJECT，误报低且能在凭据被盗用前告警/阻断。需要实例 shell 权限；黑盒虚拟设备上无法配置。
- **主机层 auditd**：`connect()` 系统调用能直接观测到对链路本地地址的连接，`auditctl -a always,exit -F arch=b64 -S connect` 把 socket 连接参数写入 audit.log；`saddr` 以十六进制编码 socket family/port/IP，`169.254.169.254:80` 对应 `02000050A9FEA9FE0000000000000000`。`execve`（SSRF 不产生新进程）、`gethostname`（目标是静态 IP、无域名解析）都不可靠，只有 `connect` 有意义；配合按进程分离的 UID/GID 可降低误报。
- **WAF/CloudFront**：AWS WAF 工作在 HTTP 层，可配置字符串/正则规则匹配 `169.254.169.254` 或 `iam/security-credentials` 路径，作为分层防御；但内置规则不含此类签名，且需经 CloudFront 启用，成本与覆盖面有限。

## 触发条件

- 授权范围内做检测部署：能拿到 VPC Traffic Mirroring 镜像流量并在 target 上部署 Zeek/Suricata，或能登录 EC2 实例配置 iptables/auditd。
- TLS 场景需在负载均衡器上终止 TLS 后镜像明文流量（或 IDS 具备解密能力），否则签名只能匹配明文请求。
- 主机层规则依赖进程按 UID/GID 分离；单一 UID 跑所有服务时误报会显著上升。
- GuardDuty 需启用并监控 `InstanceCredentialExfiltration` 类 finding，只能作为事后补充。

## 检测步骤

1. **流量镜像 + IDS**：为可疑实例 ENI 建镜像会话（traffic filter 可按 0.0.0.0/0），在 target 的第二 ENI 上用 `tcpdump -vi eth1` 验证能看到 VXLAN 封装的外部 HTTP 请求/响应，再部署支持 VXLAN 解封装的 Zeek/Suricata。
2. **Zeek 签名**：匹配请求 payload 中的元数据路径与响应中的凭证字段（见 PoC），`zeek -r request.pcap -s ssrf.sig` 后检查 `signatures.log`。
3. **Suricata 规则**：启用 VXLAN decoder 后加载检测规则（见 PoC），`suricata -r request.pcap` 后检查 `fast.log`。
4. **iptables**：为业务进程分配独立 UID（必要时 `setcap CAP_NET_BIND_SERVICE=+eip` 允许绑定特权端口，或用容器/chroot/端口映射替代），对非 IMS 合法使用者的 UID 加 LOG 规则，观察 dmesg/syslog；确认误报可接受后再加 REJECT 规则阻断，并在应用侧记录连接错误作为二次信号。
5. **auditd**：加载 `connect` 审计规则，按 UID/EUID/PID 与 `saddr=02000050A9FEA9FE...` 过滤，关联出"非预期进程连接 IMS"的审计记录。
6. **补充**：启用 GuardDuty 与 VPC Flow Logs 并监控 `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration`；对 CloudTrail 中 AssumeRole 的实例 IP 与其他 API 调用 IP 做关联（只能定位到实例粒度，容器多 IP 复用场景误报高）。

## PoC

```text
# Zeek 签名（ssrf.sig）：镜像流量经 VXLAN 解封装后匹配
signature aws-ec2-ims-request {
    ip-proto == tcp
    dst-port == 80
    payload /.*meta-data\/iam\/security-credentials/
    event "EC2 Instance Metadata path in request, SSRF attempt"
}
signature aws-ec2-ims-response-access-key {
    ip-proto == tcp
    src-port == 80
    payload /.*\"SecretAccessKey\" :/
    event "Potential AWS IAM temporary credential in HTTP response, successful SSRF exploitation"
}
```

```text
# Suricata 规则（需启用 VXLAN decoder）
alert ip any any -> $HOME_NET 80 (msg:"AWS EC2 IMS Recon"; sid:10000001; rev:001; flow:to_server; content:"/metadata/iam/security-credentials";)
alert ip $HOME_NET 80 -> any any (msg:"AWS EC2 IMS Credential Exfil"; sid:10000003; rev:001; flow:to_client,established; content:"\"SecretAccessKey\" :";)
```

```bash
# iptables：记录/阻断非预期 UID 对 IMS 的访问
sudo iptables -A OUTPUT -p tcp --dport 80 -d 169.254.169.254 -m owner --uid-owner 1001 -j LOG
sudo iptables -A OUTPUT -p tcp --dport 80 -d 169.254.169.254 -m owner --uid-owner 1001 -j REJECT

# auditd：审计 connect() 系统调用
auditctl -a always,exit -F arch=b64 -S connect
# audit.log 中 169.254.169.254:80 的 saddr 编码：
# saddr = 02000050A9FEA9FE0000000000000000
```

## 变体与关联

- 变体（攻击方规避）：用不同进制混淆 IP（如 `169.0xfe.0251.254`）使静态字符串/正则规则失配；请求分割（request splitting）与 HTTP desync 请求走私把 payload 注入到解析边界处，绕过 WAF/IDS 的文本匹配；防御方需用能规范化 URL 的检测引擎，或在 CDN 上做严格 HTTP 解析。
- 关联：攻击链细节见 [[cloud-metadata-ssrf-imdsv1-iam-credential]]；IMDSv2 绕过见 [[cloud-metadata-ssrf-imdsv2-token-credential]]；CloudTrail 侧的凭证滥用取证见 [[defense-forensics-cloudtrail-s3-exfil-identity-trace]]。
- 边界：镜像流量不解 VXLAN 时签名不生效；应用不回显 IMS 响应时响应侧签名失效，只剩请求侧 URL 特征；主机层手段依赖 shell 权限与 UID 分离，黑盒设备不可用。

## 检测与防御（分层建议）

- 阻断优先：强制 IMDSv2 且 `HttpPutResponseHopLimit=1`；不需要 AWS API 的实例不绑 IAM 角色，绑定时最小权限；出站阻断链路本地地址。
- 监控兜底：iptables/auditd 覆盖主机层、Zeek/Suricata 覆盖镜像流量、GuardDuty 的 `InstanceCredentialExfiltration` 覆盖凭证外用，三层互补；单一依赖 GuardDuty 或流量镜像都会漏掉 SSRF 本身。
- 应用侧：URL 抓取接口做目标白名单与协议限制；捕获并记录连接错误日志，作为被阻断 SSRF 的额外信号。
