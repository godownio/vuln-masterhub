---
id: blockchain-solidity-frontrunning-gas-price-oracle-pending
title: 竞猜/彩票合约 Gas 抢跑（Front-running）：观察 pending 池的 oracle 开奖交易，用更高 gas price 抢先执行下注/申领
type: scenario
domain: blockchain
path: blockchain/solidity
technique: gas-price-frontrunning-oracle-pending-pool
tags:
- blockchain
- ethereum
- evm
- solidity
- front-running
- mev
- gas-price
- mempool
- lottery
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1299
  verified_at: '2026-12-15T08:43:51+08:00'
  notes: 已对照原文全文与 6 张图核对：矿工按 gas price 排序、oracle 开奖交易在 pending 池可见→高 gas 抢先执行、Last is me! 与 Fomo3D 案例均与原文第六节一致；原文无 PoC，卡内已标注示意为非原文代码；原文无版本，affected_versions 留空正确；未实测
url: /docs/blockchain/solidity/blockchain-solidity-frontrunning-gas-price-oracle-pending/
draft: false
kb_aliases:
- 以太坊抢跑
- Front-running
- gas price 排序抢跑
- pending 交易池观察
- 最后一个买票者抢跑
---

## 一句话结论

当合约的开奖/获奖依赖一个外部 oracle 交易给出的未加密随机数，或依赖区块内交易的先后顺序（如“最后一个买票者倒计时获奖”）时，攻击者盯住公开的 pending 交易池：看到 oracle 的开奖交易或竞争者交易出现后，立刻用更高的 gas price 发出自己的下注/申领交易，矿工按 gas 价格排序打包会让攻击者交易先执行，从而提前押中号码或抢走奖金（Front-running）。

## 原理

- **矿工按 gas price 选择与排序交易**：原文指出矿工根据每笔交易使用的累计 gas 选择交易来创建新区块，区块中交易执行的顺序由 gas 价格决定，gas 价格最高的交易将首先执行；因此操纵 gas 价格可以在当前区块中所有其他交易之前执行自己的交易。
- **当合约执行流程取决于其在一个区块中的位置时**就可能构成安全问题——通常称为 Front-running。
- **彩票/oracle 场景**：彩票使用外部函数（oracle）获得伪随机数决定投注者中的获胜者，这些号码未加密地先上链；攻击者观察待处理事务池，等 oracle 的交易出现后，立即以更高 gas 价格下注。攻击者的下注交易因 gas 更高而先于 oracle 交易执行，随后 oracle 的交易给出（已可预知的）号码，攻击者获胜。
- **“Last is me!” 场景**：玩家买票即成为最后一个座位并开始倒计时，若一定区块内无人再买票则最后一位得奖。一轮快结束时，攻击者观察交易池中其他参赛者的交易，用更高 gas price 抢先买入成为“最后一位”，拿走累积奖金。
- **为什么成立**：未加密的开奖数据在 pending 池中先行可见 + 交易排序按 gas 定价 + 合约用“交易在区块中的位置/先后”决定收益，三者叠加即可被抢跑。
- 原文提到同类问题也存在于 Fomo3D 等许多游戏合约，以及某 ICO 黑客竞赛中的任务。

## 触发条件

- 合约结果依赖外部 oracle 交易的公开/未加密数据，或依赖区块内交易先后（最后一人、先到先得、先买先得）。
- 攻击者能观测 mempool/pending 交易池（公共 RPC 的 `eth_subscribe newPendingTransactions` / txpool 接口或自建节点）。
- 攻击者能发出比目标交易更高 gas price 的交易；打包方按 gas price 排序（典型公链默认）。
- 没有 commit-reveal、私有交易通道或防抢跑机制。

## 利用步骤

1. 分析合约找出竞争点：oracle 公布开奖号的交易、倒计时“最后一人”赔付、限量抢购等。
2. 订阅/轮询节点 pending 池，等待目标交易出现（oracle 开奖或对手下注）。
3. 解析该交易内容：拿到未加密的随机数/号码，或确认自己可成为“最后一个”。
4. 立即以更高 gas price 发送自己的下注/申领交易（或使用抢跑机器人/Flashbots 类工具）。
5. 矿工排序使自己的交易先执行，从而按已知结果下注或抢先占位，获胜获利。

## PoC

原文无 PoC（叙述性描述）。机制示意（非原文代码）：

```js
// 监听 pending 交易，看到 oracle/目标交易即用更高 gas 抢先下注
web3.eth.subscribe('newPendingTransactions', async (hash) => {
  const tx = await web3.eth.getTransaction(hash);
  if (tx && tx.to && tx.to.toLowerCase() === lotteryAddress) {
    // 已知中奖号码（oracle 交易未加密可见）
    await lottery.methods.bet(winningNumber).send({
      from: attacker,
      gasPrice: web3.utils.toWei('500', 'gwei')   // 高于目标交易的 gas price
    });
  }
});
```

## 变体与关联

- 关联：[[blockchain-solidity-evm-guess-honeypot-detection]]（蜜罐合约管理员抢跑改哈希的变体）；[[blockchain-solidity-uninitialized-uups-proxy-initialize-frontrun]]（初始化函数抢跑）；[[blockchain-solidity-blockhash-prev-block-randomness-predict]]（区块哈希预测）。
- 变体：除 oracle 抢跑外，同区块 MEV 还有 sandwich（夹子）、清算抢跑等；用“最后一人”这类时间窗设计的游戏同样可被抢跑。
- 防御/正确方案：commit-reveal（先提交哈希后揭示，并绑定发送者防抄袭）、Chainlink VRF 直接回调、私有/加密 mempool、限制 gas 竞价、给下注设置锁定期/最短间隔。
- 边界：需能看见 pending 池交易；若目标交易走私有通道或 VRF 直接回调则抢跑不成立。

## 检测与防御

- 检测：同一区块内目标交易之前紧邻一笔 gasPrice 异常高的同类交易；监控同一地址对开奖合约的连续抢跑行为。
- 防御：commit-reveal、VRF 回调、私有 mempool、时间锁/最短锁定期；避免用“区块内位置”作为胜负依据。
