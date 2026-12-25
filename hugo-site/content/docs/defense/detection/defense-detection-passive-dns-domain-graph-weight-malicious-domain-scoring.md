---
id: defense-detection-passive-dns-domain-graph-weight-malicious-domain-scoring
title: Passive DNS 域名关联图打分识别未知恶意域名：按共享 IP 数定边权 w=1−1/(1+|ip(d1)∩ip(d2)|)，路径关联取最大边权乘积并逐跳打折，按 seed 关联排序的加权 mal(d,S) 判定恶意性，公共云 IP 用阈值/ASN 权重修正
type: scenario
domain: defense
path: defense/detection
technique: passive-dns-domain-graph-malicious-domain-scoring
tags:
- defense
- detection
- passive-dns
- domain-graph
- threat-intelligence
- malicious-domain
- asn
- scoring
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1282
  verified_at: '2026-12-15T03:13:59+08:00'
  notes: 已对照原文全文与 14 个图片核对：w(d1,d2)=1−1/(1+|ip 交集|)、w(P) 连乘、assoc=max 路径、mal(d,S) 加权公式、ASN 权重公式、阈值 t 剔除公共 IP、3322.org 图例与 AS16509/AS14618 例子均与原文/图片一致；原文为综述无产品版本，affected_versions 留空正确。dedup 其余候选均 new，非重复。
url: /docs/defense/detection/defense-detection-passive-dns-domain-graph-weight-malicious-domain-scoring/
draft: false
kb_aliases:
- Passive DNS 恶意域名发现
- 域名解析图关联分析
- domain resolution graph
- 共享 IP 边权
- assoc 路径关联
- mal(d,S) 恶意性打分
- 被动 DNS 威胁情报
---

## 一句话结论

Passive DNS 里有域名↔IP 的历史映射：把域名当节点、按"共享 IP 数"给域名对赋边权 `w(d1,d2)=1−1/(1+|ip(d1)∩ip(d2)|)`，把已知恶意域名当 seed 集合 S，未知域名 d 与 seed 的关联取所有路径中的最大路径权重（边权连乘、逐跳打折），再把与各 seed 的关联降序排列后用 `mal(d,S)=assoc(s1,d)+(1−assoc(s1,d))·Σ_{i≥2} assoc(si,d)/2^{i−1}` 打分，就能用"与某个恶意域名强关联 + 与其他恶意域名有弱关联"两面证据判定未知域名恶意性；公共云共享 IP 造成的误报用"承载域名数超过阈值 t 的 IP 剔除"或"按 ASN 交集重定义边权"解决。

## 原理

- **Passive DNS 的数据特点**：由布置在互联网的流量采集器抓到 DNS 应答后汇总成中央数据库；不只含当前解析记录，还保留**历史上**的域名→IP 映射（同一域名在不同时间段解析到多个 IP、一个 IP 映射到多个域名都保留在历史里）。因此可从历史变更里发现隐藏关系链与未知恶意域名——攻击者能绕过本地 DNS 特征，却很难绕过这种全局 DNS 历史。
- **数据源**：Rapid7 开放数据的 FDNS（Forward DNS）与 RDNS（Reverse DNS）及其 API 可查询；同类还有 DnsDB 等，建议多源交叉使用。
- **域名解析图（Domain Resolution Graph）**：二分图「域名 ↔ IP」的域名侧投影。两域名 d1、d2 的关联权重只看共享 IP 数：
  ```
  w(d1,d2) = 1 − 1/(1 + |ip(d1) ∩ ip(d2)|)   若 d1 ≠ d2
           = 1                               否则
  ```
  共享 1 个 IP → 0.5；2 个 → 0.67；3 个 → 0.75；4 个 → 0.8（原图示 D1↔D4 0.67、D2↔D3 0.75、D4↔D5 0.8 与此式一致）。把该权重画到 `3322.org` 的二级域名集上能看到明显的聚集/团伙结构，可用于区分或深入分析恶意域名的行为。
- **多跳关联**：未知域名与 seed 不一定直接相连，需要沿路径传播关联：
  - 路径权重 `w(P) = Π w(di, di+1)`（边权连乘；原文另说明每经过一个 hop 关联确定性打折一次）；
  - `assoc(d1,d2) = max_{1≤i≤k} w(P_i)`，取所有路径中最大者——强关联（路径上最弱边也强）更能传播"恶意行为"属性；例：D2 到 D6 有四条路径，选 D2-D3-D4-D5-D6。
- **恶意性打分**：把 d 与全部 seed 的 assoc 值降序排成 `(assoc(s1,d),…,assoc(sn,d))`，s1 关联最高：
  ```
  mal(d,S) = assoc(s1,d) + (1 − assoc(s1,d)) · Σ_{i=2..n} (1/2^{i−1}) · assoc(si,d)
  ```
  第一项是与最强恶意 seed 的关联，第二项把其余较弱关联按指数衰减累加，形成"强关联 + 多弱关联"的双面判定。
- **公共云共享 IP 的误报与修正**：云厂商 IP 池有限，不同主机域名可能共享/先后映射同一 IP 但并无恶意关系：
  1. 若某 IP 在一段时间内承载的域名数超过可配置阈值 t，就把它视为公共 IP 并剔除；
  2. 改用 ASN 权重：`w(d1,d2) = 1 − 1/(1 + |asn(ip(d1) ∩ ip(d2))|)`，`asn(I)` 是 IP 集合归属的 AS 编号集合；默认同一服务商的 IP 在同一 AS 内，但同一公司可能持有多个 AS（如 AS16509 和 AS14618 都属 Amazon），需结合 whois 中的提供商记录判断。

## 触发条件

- 有可用的 Passive DNS 数据集（历史域名-IP 映射；Rapid7 FDNS/RDNS、DnsDB 等）与已知恶意域名 seed 集合 S。
- 需要给未知/待判域名算恶意性，或想在恶意域名族里做团伙结构分析。
- 存在阈值 t / ASN 归属数据（whois、ASN 映射）用于公共 IP 过滤。

## 利用步骤

1. 从 Passive DNS 数据源拉取目标时间段内的域名↔IP 映射（多源交叉），建域名集合与 IP 集合。
2. 过滤公共 IP（一 IP 承载域名数 > t 剔除）或改用 ASN 交集公式算边权。
3. 构建域名解析图并按 `w(d1,d2)` 生成域名关联图（边权 = 共享 IP 数换算值）。
4. 对每个候选未知域名 d，用最大权重路径算法求与各 seed 的 `assoc(si,d)`，降序排列。
5. 代入 `mal(d,S)` 得到恶意可能性分值，按阈值挑出疑似恶意域名。
6. 对命中的域名族上画图（如 3322.org 二级域名）看团伙聚集，人工复核并做下轮扩线。

## PoC

核心公式（原文图示）：

```
w(d1,d2) = 1 − 1 / (1 + |ip(d1) ∩ ip(d2)|)      (d1 ≠ d2)
assoc(d1,d2) = max_{1≤i≤k} w(P_i)                w(P) = Π w(d_i, d_{i+1})
mal(d,S) = assoc(s1,d) + (1−assoc(s1,d)) * Σ_{i=2..n} assoc(si,d) / 2^{i−1}
（公共云修正）
w(d1,d2) = 1 − 1 / (1 + |asn(ip(d1) ∩ ip(d2))|)
```

最小化计算示意（伪代码）：

```python
def edge_w(d1, d2, ipmap, asn=False):
    if asn:
        inter = asn_of(ipmap[d1]) & asn_of(ipmap[d2])
    else:
        inter = ipmap[d1] & ipmap[d2]
    return 1 - 1/(1 + len(inter))

def assoc(d1, d2, graph):
    # 所有路径权重 w(P)=Π边权，取最大（可用最大乘积路径搜索）
    return max(path_weight(p, graph) for p in all_simple_paths(graph, d1, d2))

def mal(d, seeds, graph):
    vals = sorted((assoc(s, d, graph) for s in seeds), reverse=True)
    return vals[0] + (1 - vals[0]) * sum(v/(2**(i+1)) for i, v in enumerate(vals[1:]))
```

## 变体与关联

- **同文其他场景**：见 [[web-generic-dns-rebinding-sop-bypass-interactive-cache-flood-websocket]]（同一篇 DNS 安全综述里的 DNS 重绑定）。
- **同族情报卡**：[[defense-detection-apt-domain-infrastructure-pivot-passive-dns-whois]]（被动 DNS 拓线 + whois 富化）是"从一个 IOC 手工扩线"的流程；本条是"图加权打分给未知域名判恶意性"的算法化方法，可作其上游排序。
- **可迁移**：把 IP 交集换成证书/JA3/NS/WHOIS 特征也可构同类图；对云共享 IP 一定要做阈值或 ASN 修正，否则打分被大型云 IP 带偏。
- **边界**：原文为论文综述式介绍（含 3322.org 二级域名群体图示例），未给阈值 t 的具体取值与完整实现；实际使用需按数据集调参。

## 检测与防御

- **防守方用法**：把本方法作为恶意域名发现/告警排序：seed 集（已知 IOC）+ Passive DNS 历史图 → 候选打分 → 高分为可疑，人工复核后回填 seed 迭代。
- **对抗视角**：攻击者想躲这种分析需要避免与已知恶意域名共享 IP/ASN 或其他基础设施，但全局 Passive DNS 历史跨越域名更换，很难完全消除关联。
- **数据卫生**：云共享 IP 误报率高，要用阈值 t 剔除或 ASN/WHOIS 修正；多源交叉（FDNS/RDNS/DnsDB）。
