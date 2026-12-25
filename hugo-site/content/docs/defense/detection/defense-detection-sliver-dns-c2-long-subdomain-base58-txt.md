---
id: defense-detection-sliver-dns-c2-long-subdomain-base58-txt
title: Sliver DNS C2 流量识别：NS 委派子域下超长子域名 Base58/Base32 编码与 TXT 回传
type: scenario
domain: defense
path: defense/detection
technique: sliver-dns-c2-traffic-signatures
tags:
- defense
- detection
- sliver
- c2
- dns
- base58
- base32
- traffic-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1143
  verified_at: '2026-12-13T10:23:02+08:00'
  notes: 已对照原文 DNS 章节与抓包截图核对；NS 委派、254 与 63 字符限制、Base58 优先 Base32 回退、超长子域与 TXT 回传均一致；WireGuard 默认 UDP53 变体已注明；未在真实环境复跑规则
url: /docs/defense/detection/defense-detection-sliver-dns-c2-long-subdomain-base58-txt/
draft: false
kb_aliases:
- Sliver DNS C2
- 长子域名 C2 检测
- Base58 DNS 隧道
- TXT 回传 C2
- 254 字符 DNS 限制
- DNS 子域数据编码
---

## 一句话结论

Sliver DNS C2 依赖把数据编码进子域名、用 TXT 记录回传：攻击者为 `testc2.example.com` 这类子域配置 NS 委派指向自己的服务器，implant 频繁向超长随机子域发起解析，域名总长受 254 字符、单标签受 63 字符限制，编码优先 Base58（大小写敏感但更快）、不可用时回退 Base32（DNS 大小写不敏感）；检测上应以"长子域名/长 TXT + 同一父域海量唯一子域 + 固定周期"为核心特征。

## 原理

- **NS 委派**：攻击者把某个子域（如 `testc2.example.com`）的 NS 记录指向自己的服务器，之后所有 `*.testc2.example.com` 的查询都落到攻击者 DNS 上，形成双向信道。
- **编码限制**：DNS 域名总长 ≤254 字符、每个标签 ≤63 字符；implant 把加密后的数据切块填进子域标签，服务器把响应数据放进 TXT 记录（A 查询可能只用于保活并返回 `No such name`/`Server failure` 等噪声）。
- **Base58/Base32 选择**：Base32 对大小写不敏感，适合 DNS；Base58 对大小写敏感但编码更快，Sliver 默认先尝试 Base58，环境不适用时退回 Base32。因此子域字符集会呈现 Base58 字母表（去掉 0OIl 的字母数字）或 Base32 字母表特征。
- **流量表现**：抓包可见大量形如 `<20+ 位随机串>.<随机串>.<固定父域>` 的 A/TXT 查询，TXT 响应为长 Base58/Base32 串，伴随 `No such name`、`Server failure` 等异常响应；同一受害主机在短时间内产生大量唯一子域。
- **为什么可检测**：正常业务域名通常短、可读、重复解析同一名字；C2 需要把数据塞进名字，必然表现为"长、随机、唯一、高频"，这是编码容量与 DNS 长度限制共同造成的结构性特征。

## 触发条件

- 可获取 DNS 查询日志/PCAP（内部递归解析器、边界 DNS、Zeek `dns.log` 或 Suricata DNS 日志）。
- 目标使用 Sliver DNS C2 或同类"子域编码 + TXT 回传"隧道，且未改造成 DoH/DoT 等加密 DNS。
- 有正常 DNS 基线（域名长度、唯一子域数量、TXT 查询比例）可对比。
- 授权范围内检测与封禁。

## 检测步骤

1. 统计每个客户端到同一父域的**唯一子域数量**与查询频率；短时间大量唯一子域优先排查。
2. 检查查询名长度与标签长度：总长接近 254、单标签接近 63、或明显超过正常业务（如 >200 字符 / 标签 >40）时提高评分。
3. 检查字符集：子域是否符合 Base58（无 `0OIl` 的字母数字）或 Base32（A-Z2-7）分布，随机性与熵是否异常。
4. 检查查询类型与响应：TXT 查询占比、TXT 响应长度、A 查询返回 `NXDOMAIN`/`SERVFAIL` 的比例；大量"长名字 + 短 TTL + 异常响应"是隧道特征。
5. 关联端点告警与威胁情报（父域注册时间短、NS 指向陌生服务器、与已知 Sliver 基础设施重合）。
6. 对确认域名在递归解析器/防火墙做 RPZ 或 NS 委派阻断，并排查受害主机的 implant。

## PoC

```text
# Suricata 示例：超长 DNS 查询名
alert dns any any -> any any (msg:"DNS query name length > 200 (possible DNS C2)";
  dns_query; pcre:"/^.{200,}/"; classtype:attempted-recon; sid:1240709022; rev:1;)
```

```python
# 基于 Zeek dns.log 的简单统计：同一客户端对同一父域的唯一子域数
import collections, csv
stats = collections.defaultdict(set)
for row in csv.DictReader(open("dns.log"), delimiter="\t"):
    if row["query"].startswith("#") or not row["query"]:
        continue
    qname = row["query"].rstrip(".")
    parts = qname.split(".")
    if len(parts) >= 3:
        parent = ".".join(parts[-2:])          # 按实际父域调整
        stats[(row["id.orig_h"], parent)].add(qname)
for (src, parent), names in stats.items():
    long_names = [n for n in names if len(n) > 60]
    if len(names) > 100 or len(long_names) > 20:
        print(src, parent, "unique:", len(names), "long:", len(long_names))
```

说明：阈值需按环境基线调整；规则与脚本为示例，未在真实环境复跑。

## 变体与关联

- 变体：DoH/DoT 或加密 DNS 会隐藏查询内容，只剩流量元数据（连接频率、SNI、IP 情报）。
- 变体：WireGuard C2 默认监听 UDP 53，可与 DNS 流量混淆，但载荷加密、无域名特征，需靠端口/协议/端点行为与情报识别。
- 关联：[[defense-detection-sliver-default-tls-jarm-31337]]（同一工具的 TLS/默认端口指纹）、[[defense-detection-sliver-http-c2-poll-signatures]]（同一工具的 HTTP 通道特征）、[[defense-detection-cobaltstrike-domain-fronting-config]]（其他 C2 域名侧伪装）。
- 边界：低频、短数据、合法父域被攻陷时，长度/唯一性特征会减弱；需结合情报和主机侧证据。

## 检测与防御

- DNS 侧：限制对外 NS 委派到未知服务器，启用 RPZ/威胁情报阻断，监控超长子域与高唯一子域计数。
- 网络侧：限制 UDP 53 只允许可信递归解析器，封禁直连外部 DNS/DoH；对异常 DNS 响应与 TXT 长度告警。
- 端点侧：与 Sliver 行为告警关联，清理 implant 并轮换凭据。
