---
id: blockchain-consensus-merge-attack-partition-delay-reorg-discard
title: 区块链愈合攻击（Merge attack = 分区攻击 + 延迟攻击）：用 BGP 劫持把网络撕裂成两条链，延迟超过确认窗口后愈合，短链及其交易/出块奖励被强制抛弃
type: scenario
domain: blockchain
path: blockchain/consensus
technique: merge-attack-partition-delay-consensus-break
tags:
- blockchain
- consensus
- network-layer
- bgp-hijack
- partition-attack
- delay-attack
- merge-attack
- reorg
- bitcoin
- ethereum
- p2p
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1464
  verified_at: '2026-12-21T08:49:04+08:00'
  notes: 已对照原文核对：愈合攻击(Merge attack=Partition attack+Delay attack)的撕裂→延迟(超过 6 区块约 1 小时确认窗口)→愈合按最长链吞没短链、交易重算/出块奖励作废、可反复实施、以太坊等其它币种同样适用、信道安全前提、网络层比算力更廉价的入口等要点与原文一致；原文为观点/推演性论述(假想断网场景，无实测 PoC)，卡片已如实标注推演性质，与库内既有共识层攻击卡(日蚀/51%/自私挖矿等)同属机制描述型卡片；机构名/厂商名/作者名均未入卡；未设 affected_versions。dedup 唯一 duplicate 为卡片自身，related 为日蚀攻击与硬分叉重放，非同链。
url: /docs/blockchain/consensus/blockchain-consensus-merge-attack-partition-delay-reorg-discard/
draft: false
kb_aliases:
- 愈合攻击
- Merge attack
- 分区攻击 Partition attack
- 延迟攻击 Delay attack
- 区块链网络撕裂
- BGP 劫持撕裂区块链网络
- 比特币网络分区攻击
- 共识阈值撕裂后愈合
- 网络隔断 6 确认
---

## 一句话结论

愈合攻击（原文称 Merge attack）是"分区攻击（Partition attack）+ 延迟攻击（Delay attack）"的连续组合：攻击者用 BGP 劫持等网络层手段把区块链 P2P 网络撕裂成两个各自还能正常通信的子网（其中一侧算力超过共识阈值，如 PoW 的 51%），维持隔离超过交易确认窗口（比特币 6 个区块 ≈ 1 小时）后再"愈合"——两侧复通时按最长链规则，短链上的全部交易与出块奖励被强制抛弃/重新核算；过程可反复实施，直击共识机制的"信道安全"默认前提。

## 原理

- 区块链共识（PoW/PoS/DPoS）都默认"信道安全"前提：节点信任传输中的区块/交易未被中间人隔离、延迟或篡改。共识算法解决的只是一致性与正确性；信道安全前提一旦不成立，二者同时瓦解。
- **撕裂（分区）**：通过 BGP 劫持/路由操纵把全网切成两个互不通联的子网。原文假设场景：某国算力占全网 70%，某日 15:30 海底光缆故障导致该国国际出口被阻断，境内矿池继续挖、境外交易所/矿场继续挖交易，形成两条分链。
- **延迟**：保持隔离超过确认窗口。比特币一笔交易至少 6 个区块确认（每块约 10 分钟，共约 1 小时）；原文推演：17:40（140 分钟后）复通时，境外较短链被境内 70% 算力一侧的更长链吞没，境外这两小时内的交易全部需要重算，记账奖励作废，链上商业活动瘫痪。
- **愈合**：隔离解除后两侧节点重新同步，按最长链规则自动切换到更长的一侧，短链上的区块被 reorg 回滚——"Code is Law" 下被吞没；若人为阻止则需分叉、颠覆信仰（原文语）。撕裂期间两个子网内部节点都能相互通信、无断网感知，不会停摆，也无从采取防范。
- **与 DDoS / 封 IP 不同**：DDoS、封 IP 时被攻击者立即有感知并可换 IP 继续通信，破坏短暂；分区攻击让全网共识本身分裂，破坏力远超 DDoS/封 IP 且可反复进行"分治对冲"。
- **适用面**：原文称同理适用于以太坊等其它币种——以太坊的通讯加密只为保护智能合约，不消除可识别特征（长连接、冗余心跳等数据与行为特征仍可被精准识别并用于隔离）；莱特币、门罗币、比特币现金等山寨币更不能幸免。所有共识算法都依赖传输无干扰。
- **网络层是比算力更廉价的入口**：原文指出"51% 攻击不一定来自生态内"——不必掌握算力，只需控制网络层（BGP 攻击、核心路由器 0day 蠕虫、运营商国际出口故障、国家级防火墙阻断），就能达到撕裂效果。

## 触发条件

- 攻击者能对区块链 P2P 网络的承载网（BGP 路由、主干网络设备、国际出口、海底光缆）实施控制或干扰，把网络切成两个分区；
- 被隔离的一侧算力（或权益）足以在复通时形成吞没另一侧的最长链（原文假设某国算力占 70%）；
- 隔离持续时间超过目标链的交易确认窗口（原文：比特币 6 区块 ≈ 1 小时，隔断越久冲击越大）；
- 目标链的通信流量可被识别定位、且 P2P 连通对路由中断没有自愈/感知机制。

## 利用步骤

原文为推演性描述（无实测 PoC），其描述的流程：

1. 侦察目标链的矿池/节点分布与承载 AS 路径，选定可由 BGP 劫持或路由策略切断的隔离边界（如某国国际出口）。
2. 实施撕裂：借 BGP 劫持/路由操纵隔离该区域，使两侧各自独立出块，形成两条分链。
3. 保持延迟：维持隔断超过 6 个区块确认时间（约 1 小时）以上，让两侧各自积累大量交易。
4. 愈合：解除隔离、两侧重新同步；最长链规则下短链被吞没——其上的交易需重算、出块奖励作废，造成链上商业活动瘫痪与共识破坏。
5. 可反复实施：原文称该手法可高效率地反复进行分治对冲，使区块链网络瘫痪。

## PoC

原文为观点/推演性文章，未给出工具或实测数据（仅给出海底光缆故障 + 某国算力 70% 的假设推演，并引述 2018 年 3 月某非洲国家因海底电缆被切断全国断网 2 天的真实事件）；相关学术工作为原文附录所列《Hijacking Bitcoin: Routing Attacks on Cryptocurrencies》（2017）。

## 变体与关联

- 关联卡：[[blockchain-consensus-eclipse-attack-p2p-connection-slot-address-table-monopoly]]（日蚀攻击占满连接槽隔离单个节点）、[[blockchain-consensus-pow-51-percent-majority-hashpower-reorg-double-spend]]（不依赖网络层的 51% 算力重组双花）、[[blockchain-consensus-selfish-mining-private-chain-withhold-fork]]、[[blockchain-consensus-block-withholding-pool-infiltrate-discard]]。
- 同文另一卡：[[blockchain-consensus-bgp-hijack-mining-pool-traffic-theft]]（BGP 劫持矿机→矿池流量窃取挖矿收益）。
- 变体/延伸：撕裂可源于 BGP 劫持、核心路由器 0day 蠕虫、运营商出口故障、海底电缆、防火墙阻断乃至国家级行为；原文还指出币价/交易所接受的现实后果——隔离期间境外矿场算力成果被销毁、海外交易重算。
- 原文给出的缓解方向：分布式监控节点像"晴雨表"一样反复检测线路健壮性与是否被劫持，在不可逆的 6 区块确认前及时预警；最优策略是故障发生那刻全网立即停摆直到修复，但在去中心化条件下难以协同。

## 检测与防御

- 检测：节点/矿池侧出现大面积对端同时失联且集中同一运营商/地区；分叉率与孤块率突增、两侧各自持续出块、复通瞬间出现深度 reorg；BGP 路由监测（前缀源异常、RPKI 校验失败、出现未知更具体前缀）；分布式探针持续探测线路健壮性与被劫持迹象。
- 防御：对 BGP 做 RPKI/ROA 与路由过滤，减少可被劫持的承载面；通讯层混淆减少流量可识别特征（原文提出的 BSO 协议方向）；P2P 多运营商/多路径接入；交易所侧对异常隔离/重组提高确认数并延迟结算。
- 说明：本卡基于原文观点性文章整理，原文未给出可执行检测规则或实测数据；检测与防御为按原理归纳。
