# 共识

## 这层是什么

共识攻击、分叉与网络层。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [BGP 劫持矿机→矿池流量：广播更具体前缀（/24 对 /16）或更短 AS 路径把矿机连接重路由到攻击者矿池，窃取矿工挖矿收益（2014 年案例两月约 8.3 万美元）](blockchain-consensus-bgp-hijack-mining-pool-traffic-theft.md) | verified | medium | 2026-12-21 |
| [Bitcoin Core CVE-2018-17144：CheckBlock 以 false 跳过重复输入检查，恶意区块重复花费同一 UTXO](blockchain-consensus-bitcoin-cve-2018-17144-checkblock-duplicate-input-skip.md) | verified | high | 2026-11-12 |
| [Bitcoin CVE-2010-5141 任意盗币：scriptSig 注入 OP_PUSHDATA4 把 scriptPubKey 与 OP_CHECKSIG 整段当数据压栈，EvalScript 栈顶非零即通过，绕过签名验证](blockchain-consensus-bitcoin-cve-2010-5141-pushdata4-scriptsig-swallow-checksig-bypass.md) | verified | medium | 2026-12-18 |
| [DPoS 确定性洗牌 + DDoS 中间委托人：恶意节点连续出块制造 6 确认双花](blockchain-consensus-dpos-deterministic-shuffle-ddos-consecutive-fork-double-spend.md) | verified | high | 2026-11-12 |
| [Filecoin 共识罚没条件取反：time-offset fault 误判正常出块并漏判真实故障](blockchain-consensus-filecoin-slashing-time-offset-condition-inversion.md) | verified | high | 2026-11-12 |
| [PoW 51% 算力攻击（多数算力重组双花）：掌握 >50% 算力的攻击者私挖更长的分叉链，使已确认付款交易被孤立作废；6 确认下 51% 算力连续出块概率约 0.51^6≈0.018](blockchain-consensus-pow-51-percent-majority-hashpower-reorg-double-spend.md) | verified | medium | 2026-12-20 |
| [PoW 时间戳前移攻击（time warp / timejacking）：持续提交时间戳超前的块占据过去 11 块中位数，诚实矿工块因早于中位数被拒，难度连降后用少量算力收割出块奖励](blockchain-consensus-pow-timestamp-forward-shift-median-difficulty-warp.md) | verified | medium | 2026-12-20 |
| [PoW 自私挖矿（Selfish Mining）：矿工挖到块先不广播、维护公开链与私密链并行私挖，择机公布私链制造分叉，借传播时延让诚实矿工在其长链尾部继续挖矿从而获得超额优势](blockchain-consensus-selfish-mining-private-chain-withhold-fork.md) | verified | medium | 2026-12-20 |
| [UTXO 交易签名只签 input utxo id、不绑定 outputs 与 tx hash：链上已公开的合法签名可原样重放，重新组装 input/outputs 把该 UTXO 花到攻击者指定地址](blockchain-consensus-utxo-tx-signature-not-bind-outputs-replay-spend.md) | verified | high | 2026-12-21 |
| [公链节点 RPC setMinerCoinbase 未校验地址格式：非法 coinbase 被接受导致挖矿收益损失](blockchain-consensus-rpc-setminercoinbase-address-validation-missing.md) | verified | high | 2026-11-12 |
| [区块链 P2P 日蚀攻击（Eclipse Attack）：占满受害节点出站连接槽（比特币 8 / 以太坊 13）并刷新 tried/new 地址表，配合 DDoS 重启隔离节点，40% 算力可达 51% 攻击效果](blockchain-consensus-eclipse-attack-p2p-connection-slot-address-table-monopoly.md) | verified | medium | 2026-12-20 |
| [区块链愈合攻击（Merge attack = 分区攻击 + 延迟攻击）：用 BGP 劫持把网络撕裂成两条链，延迟超过确认窗口后愈合，短链及其交易/出块奖励被强制抛弃](blockchain-consensus-merge-attack-partition-delay-reorg-discard.md) | verified | medium | 2026-12-21 |
| [应用自实现的 UTXO 区块链（账本存 session、低难度 PoW、按最高 height 取主链）上的最长链分叉双花：从创世块/早期块分叉自挖更高链让原主链后续块作废，同一 UTXO 反复触发「余额达标即发奖」状态机](blockchain-consensus-app-chain-longest-chain-fork-reorg-reward-double-spend.md) | verified | high | 2026-12-21 |
| [矿池区块截留攻击（Block Withholding）：敌意矿池向目标池注入算力，挖到有效区块解后丢弃只交 share，压低目标池收益；SecretSeed/SecretHash 让矿工无法自验区块](blockchain-consensus-block-withholding-pool-infiltrate-discard.md) | verified | medium | 2026-12-20 |
| [硬分叉双链交易重放攻击：分叉出的两条链地址/私钥推导与交易格式相同，一条链上合法的交易原样到另一条链重新广播也会被确认，产生同一笔钱被支付两次的效果](blockchain-consensus-hardfork-transaction-replay-double-spend.md) | verified | medium | 2026-12-20 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
