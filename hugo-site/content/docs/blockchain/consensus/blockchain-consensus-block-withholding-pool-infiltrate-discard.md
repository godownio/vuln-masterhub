---
id: blockchain-consensus-block-withholding-pool-infiltrate-discard
title: 矿池区块截留攻击（Block Withholding）：敌意矿池向目标池注入算力，挖到有效区块解后丢弃只交 share，压低目标池收益；SecretSeed/SecretHash 让矿工无法自验区块
type: scenario
domain: blockchain
path: blockchain/consensus
technique: block-withholding-pool-infiltrate-discard-block
tags:
- blockchain
- pow
- mining-pool
- block-withholding
- game-theory
- consensus
- btc
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1418
  verified_at: '2026-12-20T10:43:59+08:00'
  notes: 已对照原文核对：share 低难度/区块解高难度、单方 BWH 收益公式 Q=(Mb·Ma-x²)/(Mb(1-x))、难度调整周期下吃亏结论与 Eligius 300 BTC 案例、双向攻击囚徒困境与 >80% 算力条件、share 折算算力对照检测、SecretSeed/ExtraHash/SecretHash 防御（BlockHash 前 32n 位为 0 且 SecretHash 前 n 位为 0）均与原文一致；原文为博弈模型无 PoC，卡内已注明；未独立验证模型。
url: /docs/blockchain/consensus/blockchain-consensus-block-withholding-pool-infiltrate-discard/
draft: false
kb_aliases:
- Block Withholding 攻击
- BWH 攻击
- 区块截留
- 矿池间谍矿工
- 丢弃区块攻击
- 矿池派遣恶意矿工
---

## 一句话结论

矿池按矿工提交的 share（低难度份额）计酬，而 share 只能证明“算过”，不能证明“挖到的完整区块解没有被丢掉”；敌意矿池 A 向目标矿池 B 注入算力 x，这些“间谍矿工”照常交 share 领分成，但一旦算出满足比特币难度的区块解就丢弃不报，B 的出块概率从 `Mb` 降为 `(Mb-x)/(1-x)`，A 的收益变为 `Q = (Mb·Ma - x²)/(Mb(1-x))`；原文认为单方 BWH 在真实难度调整周期下总体吃亏（2014 年 Eligius 矿池确认被攻击损失 300 BTC），但双方向互相 BWH 会陷入囚徒困境的纳什均衡，双方都变差。

## 原理

- **share 与区块解的不对称**：矿池给矿工的低难度任务（如 hash 前若干位为 0 即可交 share）与完整区块解（满足全网难度）共用同一搜索，矿工有概率先碰到区块解；区块解只提交给矿池才产生收益，丢弃只有矿池知道（甚至不知道）。
- **单方截留模型（原文）**：设总算力为 1，A 池算力 Ma，B 池算力 Mb，A 派 x 算力“卧底”进 B：
  - B 的出块概率 `Pb = (Mb - x)/(1 - x)`（卧底不交区块，全网其余算力只剩 1-x）；
  - A 从 B 拿到的分成 `Pb · x/Mb`，加上自己诚实挖矿 `(Ma - x)/(1 - x)`；
  - 总收益 `Q = Pb·x/Mb + (Ma-x)/(1-x) = (Mb·Ma - x²)/(Mb(1-x))`；对适当 x，理论上 Q > Ma（未攻击时收益）。
- **修正与现状**：系统总算力因 x 被浪费而下降（1-x），相同时间全网出块更少；难度每 2016 块（约两周）才调整一次，攻击需长期维持才可能回本且极易被发现；原文引用的后续论文认为单纯对 B 截留是吃亏行为，也解释了该攻击报告罕见的现实（2014 年 Eligius 池确认损失 300 BTC，可能是叠加其他攻击或报复）。
- **互相截留 = 囚徒困境**：两池都攻击 → 各自收益都下降但都比单方面挨打时好；单方预判下纳什均衡是“相互攻击”；只有一方算力占全网 >80% 才能在这种博弈里获益（几乎不可能）；还要提防 B 反击时把 A 派来的间谍矿工“派回去”的间谍问题。
- **为什么不能靠审计 share 抓出**：攻击方把算力拆成大量小账号，统计需要足够长的周期；仅能对比“share 折算算力”与“实际发现区块数”的偏离，误报（运气差）难以排除。
- **协议层防御思路（原文）**：给区块加 SecretSeed、ExtraHash、SecretHash 三个字段：`ExtraHash = hash(SecretSeed)` 进 block header 参与 blockhash 计算；`SecretHash = hash(BlockHash + SecretSeed)`；合法性要求 BlockHash 前 32n 位为 0 且 SecretHash 前 n 位为 0。矿工不知道 SecretSeed，无法计算/验证 SecretHash，也就无法判断自己挖到的 BlockHash 是否构成有效区块——只能全部上交 share，由矿池完成验证，从根上消灭“选择性丢弃”。

## 触发条件

- 目标矿池采用“按 share 计酬”（PPS/PPLNS 等）且允许外部矿工自由接入。
- 矿工提交的 share 可由矿池验证算力，但区块解（满足全网难度的解）的丢弃无法即时识别。
- 敌意矿池（或恶意矿工）愿意牺牲部分算力收益打击对手：单方模型需长期维持才可能划算，互相攻击时对双方都是消耗战。
- 目标池缺少对矿工长期统计与验证矿机来源的手段。

## 利用步骤

1. 敌意矿池 A 准备 x 比例算力，作为普通矿工接入目标池 B（拆分多个账号以降低被识别概率）。
2. 卧底矿工正常提交低难度 share 领取分成，维持表面算力记录。
3. 一旦本地搜索得到满足全网难度的 BlockHash，不提交给 B 而直接丢弃（区块奖励地址由矿池预先写入区块头，卧底无法自留，只能损人不利己）。
4. B 的出块概率下降、收益减少；A 仍按算力占比从 B 分走收益，同时己方池正常出块。
5. 若 B 察觉并反击，双方进入互相 BWH 的囚徒困境。

## PoC

无 PoC（原文为博弈模型与经济分析：单方收益公式 `Q = (Mb·Ma - x²)/(Mb(1-x))`、囚徒困境定性推理、2014 年 Eligius 300 BTC 案例与 SecretSeed 防御建议，未提供矿池/矿工实现代码或实测）。

## 变体与关联

- 关联 [[blockchain-consensus-selfish-mining-private-chain-withhold-fork]]：自私挖矿是“挖到块先扣留、择机公布制造分叉”以获取超额收益；本卡 BWH 是“挖到块直接丢弃”以损害目标矿池收益，动机与收益模型不同。
- 关联 [[blockchain-consensus-pow-51-percent-majority-hashpower-reorg-double-spend]]（51% 算力重组）、[[blockchain-consensus-eclipse-attack-p2p-connection-slot-address-table-monopoly]]（日蚀隔离，可放大各类 withholding 策略）。
- 相关概念：Pool hopping（针对 Proportional 结算模式的跳池策略，随 PPLNS/Geometric 等结算方式引入已被遏制，本卡不展开）；矿工的恶意破坏（同一矿工丢弃区块仍交 share——损人不利己，模型同 BWH）。
- 边界：按 share 计酬且矿池可自验区块解时成立；采用 SecretSeed/SecretHash 这类“矿工无法自验区块”的协议改造后失效。

## 检测与防御

- 检测：由矿工 share 数折算其理论算力，与同期该矿工（或小组）实际发现的区块数对照；同一矿工/矿池出块率长期显著低于其 share 份额；注意攻击者拆分小号会稀释信号，需长统计周期。
- 防御（协议）：引入 SecretSeed/ExtraHash/SecretHash 使矿工无法判断区块解是否有效（必须全部提交）；或类似“隐藏区块验证”的挖矿算法改造。
- 防御（矿池运营）：自有“亲兵”矿机/验证过的忠诚矿工，防止被反击时出现间谍矿工循环；对可疑来源矿工做长期账龄与出块统计；选择不易被截留利用的结算/分配方式。
