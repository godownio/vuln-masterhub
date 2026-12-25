---
id: cloud-subdomain-takeover-dangling-a-record-provider-ip-reclaim
title: 悬空 A 记录子域接管：开发子域离线后旧 IP 被释放，联系主机商（邮件+电话）重新租回同一 IP 即可接管子域
type: scenario
domain: cloud
path: cloud
technique: subdomain-takeover-dangling-a-record-provider-ip-reclaim
tags:
- cloud
- subdomain-takeover
- dns
- a-record
- ip-reclaim
- social-engineering
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1371
  verified_at: '2026-12-18T17:39:44+08:00'
  notes: 已对照原文核对悬空 A 记录旧 IP 重新租回、邮件+电话联系主机商、约 100 美元、两子域各 7.5k 共 15k 一致；已去除客服个人姓名。
url: /docs/cloud/cloud-subdomain-takeover-dangling-a-record-provider-ip-reclaim/
draft: false
kb_aliases:
- 打个电话就能劫持子域
- 悬空 A 记录 IP 重新分配
- 旧 IP 重新租用子域接管
- hosting provider IP reclaim takeover
- 子域接管 电话社工
---

## 一句话结论

用 AltDNS 等找到的开发/测试子域停止使用后，其 DNS A 记录可能仍指向云主机商（VPS/云服务商）的旧 IP；该 IP 被释放回到地址池后仍可被重新分配。攻击者直接给主机商发邮件、再打电话（客服社工）要求「续费/保留这两个具体 IP」（原文仅花约 100 美元），客服把 IP 预留后在其上部署内容，就接管了仍残留 A 记录的旧子域（原文两个子域，各 $7,500，共 $15,000）。

## 原理

- **悬空 A 记录**：子域 `old-dev.example.com  A  <old-ip>`；开发环境下线后 A 记录没有清理，而该 IP 已被主机商回收进地址池。
- **与 CNAME 云服务接管不同**：CNAME 悬空时攻击者可重新注册同名云主机（trafficmanager.net 等）；A 记录场景下攻击者无法直接「注册」某个 IP，除非让主机商把该 IP 分配给自己——主机商的人工支持渠道正是突破口。
- **客服社工获取旧 IP**：先发支持邮件试探：「我们之前用过 IP x.x.x.x 和 y.y.y.y，看起来现在没人用了，能否用这两个 IP 续费我们的服务？」客服口头先说「无法保证分配特定 IP」；改打电话后，客服同意把这两个 IP 预留（reserve）给请求者。
- **接管过程**：攻击者以该 IP 开实例/续费，在上面部署自己的 Web 内容；由于 DNS 的 A 记录仍属于企业域名并指向该 IP，访问旧子域即显示攻击者内容——「打个电话就能劫持子域」。
- **为什么成立**：DNS 记录归属企业域（访问者走企业域），IP 归属主机商地址池（客服可人工指定分配）；企业下线资产时只停机器、不删 DNS 记录，且主机商侧缺少「被指定 IP 曾属他人/敏感」的校验。

## 触发条件

- 存在指向已释放 IP 的悬空 A/AAAA 记录（开发/测试子域停用后未清理 DNS）。
- 该 IP 属云主机商/IDC 地址池，可再次分配（非企业自持 IP 段）。
- 主机商支持渠道接受「指定/保留具体 IP」的请求（先邮件、后电话跟进）。
- 攻击者能低成本注册/续费一个最小实例（原文 $100）。

## 利用步骤

1. 用 AltDNS 等枚举出曾存在、现已离线的开发/测试子域（原文用 altdns 找到两个开发域并加入监控列表），过约一个月后复查其解析仍在。
2. `dig old-dev.example.com` 确认 A 记录仍指向旧 IP；whois/反向查询该 IP 归属的主机商。
3. 向主机商支持邮箱发邮件：「我们之前有用过 IP x.x.x.x / y.y.y.y，现在似乎没有人在用，能否用这两个 IP 续费服务？」
4. 客服回复「无法保证分到指定 IP」时，打电话跟进；客服同意后按指引开通实例（原文：客服同事已把这两个 IP 预留，暂时不会再被分配）。
5. 在该 IP 上部署自己的内容（如返回一个标记页面）；访问旧子域确认显示攻击者内容 → 子域接管。
6. 按漏洞赏金流程提交（原文两个子域各 $7.5k）。

## PoC

```text
$ dig old-dev.example.com +short
203.0.113.10          # 子域仍解析到已释放的旧 IP（主机商地址池）

# 向 IP 归属主机商申请：邮件 + 电话「续费并保留这两个具体 IP」
# 获批后在 203.0.113.10 上起服务（如 nginx 返回 attacker content）
$ curl http://old-dev.example.com/
attacker content      # 子域已被接管
```

## 变体与关联

- 同族子域接管：[[cloud-subdomain-takeover-dangling-cname-trafficmanager-register]]（悬空 CNAME 重新注册云服务）、[[pentest-initial-access-dns-zombie-ns-delegation-host-reclaim-hijack]]（僵尸 NS 委派）、[[cloud-object-storage-dangling-cname-bucket-takeover]]。
- 变体：悬空 A → 云厂商弹性 IP/EIP 先释放再由攻击者认领；悬空 MX；悬空 NS。
- 边界：IP 必须已回到可分配池且主机商支持指定 IP；若子域 DNS 记录被清理或 IP 被企业买断则失效；依赖客服社工成功（原文有成功案例）。

## 检测与防御

- 检测：资产下线时同步删除 DNS 记录；定期扫描指向已释放/未归属 IP 的悬空记录（aquatone/subjack/dnsReaper 等）。
- 防御：建立子域生命周期管理与变更审计；对主机商侧「保留/指定 IP」的请求做归属校验与审批，避免客服被社工；对遗留子域做监控与告警。
