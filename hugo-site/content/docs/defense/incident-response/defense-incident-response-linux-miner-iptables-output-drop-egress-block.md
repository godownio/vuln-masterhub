---
id: defense-incident-response-linux-miner-iptables-output-drop-egress-block
title: 挖矿应急断网止血：netstat -pantul | grep ESTAB 提取矿工/守护/下载器外联 IP，iptables -A OUTPUT -d <IP> -j DROP 阻断矿池与下载源出站
type: scenario
domain: defense
path: defense/incident-response
technique: linux-miner-iptables-output-drop-egress-block
tags:
- defense
- incident-response
- linux
- mining
- iptables
- egress-block
- containment
- netstat
- triage
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1472
  verified_at: '2026-12-21T13:59:00+08:00'
  notes: '已对照原文与全部14图核对：netstat -pantul | grep ESTAB 提取 wnTKYg / ddg.2021 / curl 的外联 IP，iptables -A OUTPUT -d <IP> -j DROP 逐条阻断，原文对这些 IP 各写一条（图14），以及「禁止服务主动访问互联网」的论证（矿工必须主动外联）均与原文一致。按审核要求三个外联 IP 已去活为 [.] 写法（未原样入卡），并同步 staging 草稿 md。关联卡互链正确；卡内无作者/平台/厂商名。dedup 核对：summary related 2/new 18（xmrig triage 0.8846、kswapd0 0.8848 等非同链），dedup_review 成立。原文无 CVE/受影响版本，cve: []、未设 affected_versions 正确。未实机复现。'
url: /docs/defense/incident-response/defense-incident-response-linux-miner-iptables-output-drop-egress-block/
draft: false
kb_aliases:
- iptables OUTPUT DROP 阻断挖矿外联
- 挖矿应急 断网 止血
- 禁止服务主动访问互联网 挖矿
- netstat ESTAB 提取矿池 IP
- 矿池外联阻断 iptables
---

## 一句话结论

挖矿木马必须主动外联矿池（取任务、交 share）才有收益；用 `netstat -pantul | grep ESTAB` 找出矿工、守护进程与下载器的 ESTABLISHED 外联 IP 后，`iptables -A OUTPUT -d <IP> -j DROP` 逐条阻断出站，即可让矿工立即失去价值并同时掐断 i.sh 的循环下载——原文把它定位为处理挖矿影响“最快、最一劳永逸”的方法，适合无法立刻清进程时先驱止损。

## 原理

- **挖矿依赖主动外联**：矿工（wnTKYg）与矿池之间是主机主动发起的连接（Stratum over 443），任务下发与计算结果（share）提交都走这条出站连接；主机不能主动访问互联网时，矿工既拿不到计算任务，也交不出结果，为其提供算力就失去意义。
- **下载链同样靠出站**：i.sh 每 5 分钟用 curl/wget 拉取自身并下载 ddg.2021（原文 :8443）；矿工、守护、下载器的出站连接都能在 OUTPUT 链逐 IP 拦掉。
- **为什么用 OUTPUT 链**：恶意连接由本机发起（出站），对已确认的恶意 IP 在 OUTPUT 链 DROP，匹配面小、误伤可控，比“整机断网”精准。
- **原文给出的等效/互补做法**：在网络防火墙禁止主机主动外联；或内网出口代理不代理内网服务器。

## 触发条件

- 已确认 Linux 主机存在挖矿木马（高 CPU 进程/路径可疑），能 root 执行 iptables。
- 已通过 netstat/ss 拿到恶意进程的 ESTABLISHED 外联 IP（矿池、下载源）。
- 暂时无法立即完成清除，或需要先止损；规则只针对已确认的恶意 IP。

## 利用步骤

（此处“利用步骤”为排查与处置步骤，按原文顺序整理。）

1. 用 `netstat -pantul | grep ESTAB` 把每条 ESTABLISHED 连接对应到进程名（原文示例：wnTKYg → 矿池 IP 163.172.226[.]120:443；ddg.2021 → 下载源 IP 104.131.231[.]181:8443；curl → i.sh 源 IP 218.248.40[.]228:8443；IP 已去活，按 [.] 还原）。
2. 对每个已确认的恶意 IP 下发出站阻断：`iptables -A OUTPUT -d <IP> -j DROP`（原文对三个 IP 各写一条）。
3. 复查 `netstat -pantul | grep ESTAB`，确认对应连接消失、不再新建。
4. 继续完成清除：清 cron → 杀 ddg.2021 与 wnTKYg 等 → 删文件（见关联卡）；否则出站一旦恢复木马会继续工作。

## PoC

```bash
# 1) 找到恶意进程的 ESTABLISHED 外联
netstat -pantul | grep ESTAB
# tcp 0 0 192.168.31.9:56842  163.172.226[.]120:443   ESTABLISHED 7263/wnTKYg
# tcp 0 0 192.168.31.9:35286  104.131.231[.]181:8443  ESTABLISHED 7193/ddg.2021
# tcp 0 0 192.168.31.9:55200  218.248.40[.]228:8443   ESTABLISHED 6339/curl

# 2) 按外联 IP 下发 OUTPUT 阻断（IOC 已去活，实际使用时把 [.] 还原为 .）
iptables -A OUTPUT -d 163.172.226[.]120 -j DROP
iptables -A OUTPUT -d 104.131.231[.]181 -j DROP
iptables -A OUTPUT -d 218.248.40[.]228 -j DROP
```

## 变体与关联

- 变体：可加 `-p tcp --dport 443` 等缩窄到端口；IP 较多时可用 ipset 维护列表。
- 注意：规则只拦已确认的 IP，矿池/下载源换 IP 后失效，必须配合进程层清除与入口修补；iptables 规则重启后需重新加载（原文未提及持久化，属通用注意）。
- 关联卡片：[[defense-incident-response-linux-miner-ish-ddg-wntkyg-cron-watchdog-cleanup]]（三层组件排查与清除顺序）、[[defense-incident-response-linux-miner-kswapd0-configrc-perl-authorized-keys]]、[[defense-incident-response-windows-xmrig-rdp-bruteforce-triage]]。
- 原文给出的等效/替代手段：网络防火墙禁止主机主动外联、内网出口代理不代理内网服务器。

## 检测与防御

- **检测**：高 CPU 进程的 ESTABLISHED 出站（443/8443 等）；Stratum 协议特征；监控 iptables OUTPUT 规则被清空或改动（木马可能 flush 规则）。
- **防御**：默认拒绝出站的出口策略 + 白名单；统一出口代理；出站 443 审计（SNI/域名）；在边界设备封禁已确认的 IOC。
- **处置顺序**：先 OUTPUT 阻断止血 → 清 cron → 杀进程 → 删文件 → 溯源修补。
